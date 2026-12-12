import "server-only";
import { createHash, randomBytes } from "node:crypto";
import { and, eq, inArray, sql } from "drizzle-orm";
import { db } from "@/db";
import { account, user, verification } from "@/db/schema";
import { errorCode, logAuthEvent } from "./auth-log";
import { sendEmail } from "./email";
import { existingAccountMessage, verifyEmailMessage } from "./email/templates";

// Email verification tokens. Better Auth's own tokens are stateless JWTs
// (reusable until expiry, older links stay valid after a resend), so we keep
// our own in Better Auth's `verification` table:
//
// - link token: "<userId>.<secret>", secret = 32 random bytes (base64url);
// - stored: identifier "email-verification:<userId>" (indexed), value =
//   SHA-256 of the secret (a database leak exposes no usable link);
// - lifetime 24 hours; one live link per user (issuing replaces the old one);
// - single-use: consumed by one atomic DELETE ... RETURNING.
//
// Lifetime reasoning: email delivery can be delayed and customers often open
// it hours later, so 1 hour (Better Auth's default) causes failed attempts and
// resends. The link alone grants little: confirming also requires the
// account password, and the link is single-use, replaced by newer links and
// stored hashed. Unverified accounts are pruned after 7 days.
//
// `verification.expires_at` and `user.created_at` are `timestamp` without
// time zone holding UTC wall time (Drizzle writes ISO strings), so SQL
// comparisons use `now() at time zone 'utc'`.

export const VERIFICATION_TTL_HOURS = 24;
const UNVERIFIED_MAX_AGE_DAYS = 7;
const PRUNE_PROBABILITY = 0.01;
const IDENTIFIER_PREFIX = "email-verification:";

function hashSecret(secret: string): string {
  return createHash("sha256").update(secret, "utf8").digest("hex");
}

function identifierFor(userId: string): string {
  return `${IDENTIFIER_PREFIX}${userId}`;
}

/**
 * Issues a new single-use link for the user (replacing any previous one) and
 * emails it. Never throws: it runs after the response.
 */
export async function issueVerificationLink(target: { id: string; email: string }): Promise<void> {
  try {
    const secret = randomBytes(32).toString("base64url");
    const identifier = identifierFor(target.id);
    // Delete-then-insert in one statement, so two concurrent resends can't
    // leave two live links.
    await db.execute(sql`
      with removed as (delete from verification where identifier = ${identifier})
      insert into verification (id, identifier, value, expires_at, created_at, updated_at)
      values (
        ${randomBytes(16).toString("base64url")},
        ${identifier},
        ${hashSecret(secret)},
        (now() at time zone 'utc') + ${VERIFICATION_TTL_HOURS}::integer * interval '1 hour',
        now() at time zone 'utc',
        now() at time zone 'utc'
      )`);
    logAuthEvent("auth.verification.issued", { userId: target.id });
    await sendEmail(verifyEmailMessage(target.email, `${target.id}.${secret}`, VERIFICATION_TTL_HOURS));
  } catch (error) {
    logAuthEvent("auth.error", { flow: "email", reason: "unexpected", code: errorCode(error), userId: target.id });
  }
}

/** Tells the owner of an existing account that someone tried to sign up with it. Never throws. */
export async function sendExistingAccountNotice(email: string): Promise<void> {
  try {
    await sendEmail(existingAccountMessage(email));
  } catch (error) {
    logAuthEvent("auth.error", { flow: "email", reason: "unexpected", code: errorCode(error) });
  }
}

/**
 * Resend: issues a fresh link only when the address belongs to an unverified
 * account; otherwise does nothing. The caller answers identically either way
 * and runs this after the response. Never throws.
 */
export async function resendVerificationFor(email: string): Promise<void> {
  try {
    const [row] = await db
      .select({ id: user.id, email: user.email, emailVerified: user.emailVerified })
      .from(user)
      .where(eq(user.email, email))
      .limit(1);
    if (row && !row.emailVerified) await issueVerificationLink({ id: row.id, email: row.email });
  } catch (error) {
    logAuthEvent("auth.error", { flow: "resend_verification", reason: "unexpected", code: errorCode(error) });
  }
}

export type PendingUser = { id: string; email: string };

/** The unverified user a link points to, or null (unknown or already verified). */
export async function findPendingUser(userId: string): Promise<PendingUser | null> {
  const [row] = await db
    .select({ id: user.id, email: user.email, emailVerified: user.emailVerified })
    .from(user)
    .where(eq(user.id, userId))
    .limit(1);
  return row && !row.emailVerified ? { id: row.id, email: row.email } : null;
}

/** Whether the link is currently valid, without using it up. */
export async function isVerificationTokenValid(userId: string, secret: string): Promise<boolean> {
  const result = await db.execute(sql`
    select 1 from verification
    where identifier = ${identifierFor(userId)}
      and value = ${hashSecret(secret)}
      and expires_at > (now() at time zone 'utc')
    limit 1`);
  return result.rows.length > 0;
}

/** Uses the link up. True for exactly one caller, even under concurrent submits. */
export async function consumeVerificationToken(userId: string, secret: string): Promise<boolean> {
  const result = await db.execute(sql`
    delete from verification
    where identifier = ${identifierFor(userId)}
      and value = ${hashSecret(secret)}
      and expires_at > (now() at time zone 'utc')
    returning id`);
  return result.rows.length > 0;
}

/** The stored credential hash for the user's email/password account. */
export async function credentialHash(userId: string): Promise<string | null> {
  const [row] = await db
    .select({ password: account.password })
    .from(account)
    .where(and(eq(account.userId, userId), eq(account.providerId, "credential")))
    .limit(1);
  return row?.password ?? null;
}

/** Marks the email verified (only if it isn't already). */
export async function markEmailVerified(userId: string): Promise<void> {
  await db
    .update(user)
    .set({ emailVerified: true, updatedAt: new Date() })
    .where(and(eq(user.id, userId), eq(user.emailVerified, false)));
}

/**
 * Deletes an unverified account for this email (sessions and accounts
 * cascade) and its link, so a new sign-up replaces it. Whoever controls the
 * inbox and knows the latest password is then the only one who can activate
 * the account (anti pre-account-takeover). Returns whether one was deleted.
 */
export async function deleteUnverifiedUser(email: string): Promise<boolean> {
  const deleted = await db
    .delete(user)
    .where(and(eq(user.email, email), eq(user.emailVerified, false)))
    .returning({ id: user.id });
  for (const { id } of deleted) {
    await db.delete(verification).where(eq(verification.identifier, identifierFor(id)));
  }
  return deleted.length > 0;
}

/** Occasionally deletes unverified accounts older than 7 days and expired links. */
export function maybePruneUnverified(): void {
  if (Math.random() >= PRUNE_PROBABILITY) return;
  void (async () => {
    try {
      const pruned = await db.execute<{ id: string }>(sql`
        delete from "user"
        where email_verified = false
          and created_at < (now() at time zone 'utc') - ${UNVERIFIED_MAX_AGE_DAYS}::integer * interval '1 day'
        returning id`);
      const identifiers = pruned.rows.map((row) => identifierFor(row.id));
      if (identifiers.length > 0) {
        await db.delete(verification).where(inArray(verification.identifier, identifiers));
      }
      await db.execute(sql`
        delete from verification
        where identifier like ${`${IDENTIFIER_PREFIX}%`}
          and expires_at <= (now() at time zone 'utc')`);
      if (pruned.rows.length > 0) logAuthEvent("auth.unverified_pruned", { count: pruned.rows.length });
    } catch (error) {
      logAuthEvent("auth.error", { flow: "sign_up", reason: "unexpected", code: errorCode(error) });
    }
  })();
}
