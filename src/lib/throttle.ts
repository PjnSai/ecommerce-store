import "server-only";
import { sql } from "drizzle-orm";
import { db } from "@/db";
import { keyedRef } from "./auth-keys";

// Database-backed throttling for auth Server Actions (shared across server
// instances, unlike src/lib/rate-limit.ts). Stored in `auth_throttle`, not
// Better Auth's `rate_limit`, which Better Auth prunes after 300 s.
//
// Keys are "<scope>:<HMAC of the IP or normalised email>", so no raw emails or
// IPs are stored. Every limit applies whether or not an account exists, so a
// "too many attempts" answer reveals nothing about accounts.
//
// Errors propagate: callers must fail closed (generic error), never skip the
// check (OWASP A10:2025).

export type ThrottleScope =
  | "signin:ip"
  | "signin:acct"
  | "signup:ip"
  | "signup:acct"
  | "verify:ip"
  | "resend:ip"
  | "resend:acct"
  | "email:rcpt";

type Rule = { max: number; windowSec: number };

export const THROTTLE_RULES: Record<ThrottleScope, Rule> = {
  "signin:ip": { max: 10, windowSec: 5 * 60 },
  // Throttling per account is what NCSC prefers over lockout.
  "signin:acct": { max: 10, windowSec: 15 * 60 },
  "signup:ip": { max: 5, windowSec: 60 * 60 },
  "signup:acct": { max: 3, windowSec: 60 * 60 },
  "verify:ip": { max: 10, windowSec: 15 * 60 },
  "resend:ip": { max: 5, windowSec: 60 * 60 },
  "resend:acct": { max: 3, windowSec: 60 * 60 },
  // Per-recipient cap on auth emails (anti email-bombing, API6:2023).
  "email:rcpt": { max: 5, windowSec: 60 * 60 },
};

/**
 * Without a trusted client IP (development, or TRUSTED_IP_HEADERS unset), all
 * requests share one bucket per scope. Keep it generous so one client can't
 * lock everyone out; production requires TRUSTED_IP_HEADERS anyway.
 */
const SHARED_MULTIPLIER = 20;

/** NIST SP 800-63B-4 3.2.2: no more than 100 consecutive failures per account. */
export const LOCK_THRESHOLD = 100;
/** Unlocked failure counters are forgotten 30 days after the last failure. */
const FAILURE_TTL_SECONDS = 30 * 24 * 60 * 60;
const SWEEP_PROBABILITY = 0.01;

function subjectKey(scope: string, subject: string): string {
  return `${scope}:${keyedRef("throttle", subject)}`;
}

/** Occasionally deletes expired windows. Locked rows (NULL expiry) are kept. */
function maybeSweep() {
  if (Math.random() >= SWEEP_PROBABILITY) return;
  void db
    .execute(sql`delete from auth_throttle where expires_at is not null and expires_at <= now()`)
    .catch(() => {});
}

/**
 * Counts one attempt in a fixed window and returns whether it is allowed.
 * `subject` is the client IP or the normalised email; `null` means "no trusted
 * IP" and uses the shared bucket.
 */
export async function consumeThrottle(scope: ThrottleScope, subject: string | null): Promise<boolean> {
  const rule = THROTTLE_RULES[scope];
  const key = subject === null ? `${scope}:shared` : subjectKey(scope, subject);
  const max = subject === null ? rule.max * SHARED_MULTIPLIER : rule.max;
  const result = await db.execute<{ count: number }>(sql`
    insert into auth_throttle (key, count, window_start, expires_at)
    values (${key}, 1, now(), now() + ${rule.windowSec}::integer * interval '1 second')
    on conflict (key) do update set
      count = case when auth_throttle.expires_at <= now() then 1 else auth_throttle.count + 1 end,
      window_start = case when auth_throttle.expires_at <= now() then now() else auth_throttle.window_start end,
      expires_at = case when auth_throttle.expires_at <= now()
        then now() + ${rule.windowSec}::integer * interval '1 second'
        else auth_throttle.expires_at end
    returning count`);
  maybeSweep();
  const count = Number(result.rows[0]?.count);
  return Number.isFinite(count) && count <= max;
}

function failureKey(email: string): string {
  return subjectKey("signin:fail", email);
}

/** True when the account has reached the consecutive-failure lock. */
export async function isLocked(email: string): Promise<boolean> {
  const result = await db.execute<{ count: number }>(sql`
    select count from auth_throttle
    where key = ${failureKey(email)} and (expires_at is null or expires_at > now())`);
  return Number(result.rows[0]?.count ?? 0) >= LOCK_THRESHOLD;
}

/**
 * Records one failed password check for the account and returns the new
 * consecutive count. At LOCK_THRESHOLD the row stops expiring: the account
 * stays locked until an admin clears it (or, later, a password reset does).
 */
export async function recordFailure(email: string): Promise<{ count: number; locked: boolean }> {
  const result = await db.execute<{ count: number }>(sql`
    insert into auth_throttle (key, count, window_start, expires_at)
    values (${failureKey(email)}, 1, now(), now() + ${FAILURE_TTL_SECONDS}::integer * interval '1 second')
    on conflict (key) do update set
      count = case when auth_throttle.expires_at <= now() then 1 else auth_throttle.count + 1 end,
      window_start = case when auth_throttle.expires_at <= now() then now() else auth_throttle.window_start end,
      expires_at = case
        when (case when auth_throttle.expires_at <= now() then 1 else auth_throttle.count + 1 end) >= ${LOCK_THRESHOLD}::integer
          then null
        else now() + ${FAILURE_TTL_SECONDS}::integer * interval '1 second' end
    returning count`);
  const count = Number(result.rows[0]?.count ?? 0);
  return { count, locked: count >= LOCK_THRESHOLD };
}

/** Successful authentication resets the consecutive-failure count (NIST 3.2.2). */
export async function clearFailures(email: string): Promise<void> {
  await db.execute(sql`delete from auth_throttle where key = ${failureKey(email)}`);
}
