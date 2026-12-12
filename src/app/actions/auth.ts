"use server";

import { eq } from "drizzle-orm";
import { isAPIError } from "better-auth/api";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { after } from "next/server";
import { db } from "@/db";
import { session as sessionTable } from "@/db/schema";
import { auth } from "@/lib/auth";
import { errorCode, logAuthEvent, type AuthFlow } from "@/lib/auth-log";
import { clientIp } from "@/lib/client-ip";
import { emailConfigured } from "@/lib/email";
import {
  consumeVerificationToken,
  credentialHash,
  deleteUnverifiedUser,
  findPendingUser,
  isVerificationTokenValid,
  markEmailVerified,
  maybePruneUnverified,
  resendVerificationFor,
} from "@/lib/email-verification";
import { verifyPassword } from "@/lib/password-hash";
import { checkNewPassword, type PasswordRejection } from "@/lib/password-policy";
import { rateLimit } from "@/lib/rate-limit";
import {
  clearFailures,
  consumeThrottle,
  isLocked,
  recordFailure,
  THROTTLE_RULES,
  type ThrottleScope,
} from "@/lib/throttle";
import {
  parseCheckbox,
  parseCurrentPassword,
  parseEmail,
  parseName,
  parseNewPassword,
  parseVerificationToken,
} from "@/lib/validation";

// Auth Server Actions: the only entry points for sign-up, email
// verification, sign-in and sign-out (the /api/auth HTTP surface is closed).
//
// - POST only: Server Actions reject other methods and check Origin against
//   Host (CSRF), so fields never appear in URLs.
// - Every field is validated here; HTML constraints are only hints.
// - Throttled per IP and per account in the database (src/lib/throttle.ts),
//   after a cheap per-instance in-memory gate (src/lib/rate-limit.ts).
// - Responses never echo input and never reveal whether an account exists.
//   Emails go out after the response (after()), and sign-up/resend answer no
//   sooner than a fixed floor, so timing doesn't reveal it either.
// - Throttle or database errors fail closed with a generic error.
// - Events go to logAuthEvent (no passwords, plain emails or tokens).

// ---- Shared helpers ---------------------------------------------------------

type RequestContext = { requestHeaders: Headers; ip: string | null };

async function requestContext(): Promise<RequestContext> {
  const requestHeaders = await headers();
  return { requestHeaders, ip: clientIp(requestHeaders) };
}

/** Per-instance first gate, mirroring the database rule (shared bucket ×20 without an IP). */
function memoryAllowed(scope: ThrottleScope, ip: string | null): boolean {
  const rule = THROTTLE_RULES[scope];
  return ip
    ? rateLimit(`auth:${scope}:${ip}`, rule.max, rule.windowSec * 1000)
    : rateLimit(`auth:${scope}:shared`, rule.max * 20, rule.windowSec * 1000);
}

type ThrottleOutcome = "allowed" | "limited" | "error";

/** Applies a throttle; logs hits and fails closed on storage errors. */
async function throttle(
  scope: ThrottleScope,
  subject: string | null,
  flow: AuthFlow,
  ip: string | null,
): Promise<ThrottleOutcome> {
  try {
    if (await consumeThrottle(scope, subject)) return "allowed";
  } catch (error) {
    logAuthEvent("auth.error", { flow, reason: "throttle_store", code: errorCode(error), ip });
    return "error";
  }
  logAuthEvent("auth.rate_limited", { flow, scope: subject === null ? `${scope}:shared` : scope, ip });
  return "limited";
}

/** IP gate for a flow: in-memory first, then the database. */
async function ipGate(scope: ThrottleScope, flow: AuthFlow, ip: string | null): Promise<ThrottleOutcome> {
  if (!memoryAllowed(scope, ip)) {
    logAuthEvent("auth.rate_limited", { flow, scope: `${scope}:memory`, ip });
    return "limited";
  }
  return throttle(scope, ip, flow, ip);
}

/** Waits until at least `ms` have passed since `started` (uniform response time). */
async function responseFloor(started: number, ms: number): Promise<void> {
  const remaining = ms - (Date.now() - started);
  if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
}

const RESPONSE_FLOOR_MS = 1000;

function apiErrorCode(error: unknown): string | undefined {
  if (!isAPIError(error)) return undefined;
  const code = (error.body as { code?: unknown } | undefined)?.code;
  return typeof code === "string" ? code : undefined;
}

// ---- Sign-up ----------------------------------------------------------------

export type SignUpFieldErrors = {
  name?: true;
  email?: true;
  password?: "too_short" | "too_long" | "invalid" | PasswordRejection;
};

export type SignUpState =
  | { status: "idle" }
  | { status: "submitted" }
  | { status: "invalid"; errors: SignUpFieldErrors }
  | { status: "limited" }
  | { status: "unavailable" }
  | { status: "error" };

/**
 * Creates an unverified account and emails a confirmation link. The same
 * "submitted" answer is returned for a new email, an existing verified one
 * (whose owner gets a notice instead) and an existing unverified one (which
 * is replaced).
 */
export async function signUp(_previous: SignUpState, formData: FormData): Promise<SignUpState> {
  const started = Date.now();
  const { requestHeaders, ip } = await requestContext();

  const ipOutcome = await ipGate("signup:ip", "sign_up", ip);
  if (ipOutcome !== "allowed") return { status: ipOutcome === "limited" ? "limited" : "error" };

  // Honeypot: people never see or fill this field. Pretend success for bots.
  const trap = formData.get("company");
  if (typeof trap === "string" && trap.length > 0) {
    logAuthEvent("auth.sign_up.rejected", { reason: "honeypot", ip });
    await responseFloor(started, RESPONSE_FLOOR_MS);
    return { status: "submitted" };
  }

  const email = parseEmail(formData.get("email"));
  const name = parseName(formData.get("name"));
  const password = parseNewPassword(formData.get("password"));
  if (!email.ok || !name.ok || !password.ok) {
    logAuthEvent("auth.sign_up.rejected", { reason: "invalid_input", ip });
    return {
      status: "invalid",
      errors: {
        ...(name.ok ? {} : { name: true as const }),
        ...(email.ok ? {} : { email: true as const }),
        ...(password.ok ? {} : { password: password.reason }),
      },
    };
  }

  const accountOutcome = await throttle("signup:acct", email.email, "sign_up", ip);
  if (accountOutcome !== "allowed") return { status: accountOutcome === "limited" ? "limited" : "error" };

  let policy: Awaited<ReturnType<typeof checkNewPassword>>;
  try {
    policy = await checkNewPassword(password.password, { email: email.email, name: name.name, ip });
  } catch (error) {
    logAuthEvent("auth.error", { flow: "sign_up", reason: "unexpected", code: errorCode(error), ip });
    return { status: "error" };
  }
  if (!policy.ok) {
    logAuthEvent("auth.sign_up.rejected", { reason: policy.reason, ip });
    return { status: "invalid", errors: { password: policy.reason } };
  }

  // Without a way to deliver the confirmation link, nobody could finish
  // signing up: fail closed for this feature only.
  if (!emailConfigured()) {
    logAuthEvent("auth.sign_up.unavailable", { reason: "no_transport", ip });
    return { status: "unavailable" };
  }

  try {
    if (await deleteUnverifiedUser(email.email)) {
      logAuthEvent("auth.sign_up.replaced_unverified", { email: email.email, ip });
    }
    maybePruneUnverified();
    // The body is an explicit allowlist (API3:2023): Better Auth would accept
    // extra user fields such as emailVerified or image.
    await auth.api.signUpEmail({
      body: { name: name.name, email: email.email, password: password.password },
      headers: requestHeaders,
    });
  } catch (error) {
    logAuthEvent("auth.error", { flow: "sign_up", reason: "unexpected", code: apiErrorCode(error) ?? errorCode(error), ip });
    return { status: "error" };
  }

  await responseFloor(started, RESPONSE_FLOOR_MS);
  return { status: "submitted" };
}

// ---- Confirm email ----------------------------------------------------------

export type ConfirmEmailState =
  | { status: "idle" }
  | { status: "invalid_link" }
  | { status: "wrong_password" }
  | { status: "confirmed" }
  | { status: "limited" }
  | { status: "error" };

/**
 * Confirms an email address. Needs the link and the account password, so a
 * victim clicking an attacker's link can't activate an account the attacker
 * pre-registered with the victim's address. Signs in on success.
 */
export async function confirmEmail(_previous: ConfirmEmailState, formData: FormData): Promise<ConfirmEmailState> {
  const { requestHeaders, ip } = await requestContext();

  const ipOutcome = await ipGate("verify:ip", "confirm_email", ip);
  if (ipOutcome !== "allowed") return { status: ipOutcome === "limited" ? "limited" : "error" };

  const token = parseVerificationToken(formData.get("token"));
  if (!token.ok) {
    logAuthEvent("auth.verification.failed", { reason: "invalid_or_expired", ip });
    return { status: "invalid_link" };
  }
  const password = parseCurrentPassword(formData.get("password"));
  if (!password.ok) return { status: "wrong_password" };

  let email: string;
  try {
    // Check the link before the password, so this form can't be used to test
    // passwords without a valid link.
    const pending = await findPendingUser(token.userId);
    if (!pending || !(await isVerificationTokenValid(pending.id, token.secret))) {
      logAuthEvent("auth.verification.failed", { reason: "invalid_or_expired", ip });
      return { status: "invalid_link" };
    }
    email = pending.email;

    if (await isLocked(email)) {
      logAuthEvent("auth.sign_in.locked", { flow: "confirm_email", email, ip });
      return { status: "limited" };
    }
    const accountOutcome = await throttle("signin:acct", email, "confirm_email", ip);
    if (accountOutcome !== "allowed") return { status: accountOutcome === "limited" ? "limited" : "error" };

    const hash = await credentialHash(pending.id);
    if (!hash || !(await verifyPassword({ hash, password: password.password }))) {
      const failure = await recordFailure(email);
      if (failure.locked) logAuthEvent("auth.sign_in.locked", { flow: "confirm_email", email, ip });
      logAuthEvent("auth.verification.failed", { reason: "wrong_password", email, ip });
      return { status: "wrong_password" };
    }

    if (!(await consumeVerificationToken(pending.id, token.secret))) {
      // Used or expired between the check and now (e.g. a double submit).
      logAuthEvent("auth.verification.failed", { reason: "invalid_or_expired", ip });
      return { status: "invalid_link" };
    }
    await markEmailVerified(pending.id);
    await clearFailures(email);
    logAuthEvent("auth.verification.confirmed", { userId: pending.id, ip });
  } catch (error) {
    logAuthEvent("auth.error", { flow: "confirm_email", reason: "unexpected", code: errorCode(error), ip });
    return { status: "error" };
  }

  try {
    // Browser-session sign-in (no "keep me signed in" on this form).
    const result = await auth.api.signInEmail({
      body: { email, password: password.password, rememberMe: false },
      headers: requestHeaders,
    });
    logAuthEvent("auth.sign_in.success", { userId: result.user.id, ip });
  } catch (error) {
    // Verified, but the automatic sign-in failed: ask them to sign in.
    logAuthEvent("auth.error", { flow: "confirm_email", reason: "unexpected", code: apiErrorCode(error) ?? errorCode(error), ip });
    return { status: "confirmed" };
  }
  redirect("/");
}

// ---- Resend verification ----------------------------------------------------

export type ResendVerificationState =
  | { status: "idle" }
  | { status: "sent" }
  | { status: "invalid" }
  | { status: "limited" }
  | { status: "unavailable" }
  | { status: "error" };

/**
 * Sends a new confirmation link if the address belongs to an unverified
 * account. Always answers the same way, after the same minimum time; the
 * lookup and email happen after the response.
 */
export async function resendVerification(
  _previous: ResendVerificationState,
  formData: FormData,
): Promise<ResendVerificationState> {
  const started = Date.now();
  const { ip } = await requestContext();

  const ipOutcome = await ipGate("resend:ip", "resend_verification", ip);
  if (ipOutcome !== "allowed") return { status: ipOutcome === "limited" ? "limited" : "error" };

  const email = parseEmail(formData.get("email"));
  if (!email.ok) return { status: "invalid" };

  const accountOutcome = await throttle("resend:acct", email.email, "resend_verification", ip);
  if (accountOutcome !== "allowed") return { status: accountOutcome === "limited" ? "limited" : "error" };

  if (!emailConfigured()) {
    logAuthEvent("auth.sign_up.unavailable", { flow: "resend_verification", reason: "no_transport", ip });
    return { status: "unavailable" };
  }

  logAuthEvent("auth.verification.resend_requested", { email: email.email, ip });
  after(() => resendVerificationFor(email.email));
  await responseFloor(started, RESPONSE_FLOOR_MS);
  return { status: "sent" };
}

// ---- Sign-in ----------------------------------------------------------------

export type SignInState = { status: "idle" } | { status: "failed" } | { status: "limited" } | { status: "error" };

/**
 * Signs in with email and password. Unknown email, wrong password and an
 * unconfirmed account all get the same "failed" answer, so signing up then
 * signing in can't reveal whether an address was free.
 */
export async function signIn(_previous: SignInState, formData: FormData): Promise<SignInState> {
  const { requestHeaders, ip } = await requestContext();

  const ipOutcome = await ipGate("signin:ip", "sign_in", ip);
  if (ipOutcome !== "allowed") return { status: ipOutcome === "limited" ? "limited" : "error" };

  const email = parseEmail(formData.get("email"));
  const password = parseCurrentPassword(formData.get("password"));
  if (!email.ok || !password.ok) {
    logAuthEvent("auth.sign_in.failure", { reason: "invalid_input", ip });
    return { status: "failed" };
  }
  const rememberMe = parseCheckbox(formData.get("remember"));

  // Per-account throttling and the lock apply whether or not the account exists.
  const accountOutcome = await throttle("signin:acct", email.email, "sign_in", ip);
  if (accountOutcome !== "allowed") return { status: accountOutcome === "limited" ? "limited" : "error" };
  try {
    if (await isLocked(email.email)) {
      logAuthEvent("auth.sign_in.locked", { flow: "sign_in", email: email.email, ip });
      return { status: "limited" };
    }
  } catch (error) {
    logAuthEvent("auth.error", { flow: "sign_in", reason: "throttle_store", code: errorCode(error), ip });
    return { status: "error" };
  }

  // Remember any existing session, to revoke it once the new one exists
  // (session fixation). disableRefresh: don't touch its cookie now.
  let previousSessionId: string | undefined;
  try {
    const previous = await auth.api.getSession({ headers: requestHeaders, query: { disableRefresh: true } });
    previousSessionId = previous?.session.id;
  } catch {
    // No readable session: nothing to revoke.
  }

  let outcome: "success" | "invalid" | "unverified";
  let userId: string | undefined;
  try {
    const result = await auth.api.signInEmail({
      body: { email: email.email, password: password.password, rememberMe },
      headers: requestHeaders,
    });
    outcome = "success";
    userId = result.user.id;
  } catch (error) {
    const code = apiErrorCode(error);
    if (code === "INVALID_EMAIL_OR_PASSWORD") outcome = "invalid";
    else if (code === "EMAIL_NOT_VERIFIED") outcome = "unverified";
    else {
      logAuthEvent("auth.error", { flow: "sign_in", reason: "unexpected", code: code ?? errorCode(error), ip });
      return { status: "error" };
    }
  }

  try {
    if (outcome === "invalid") {
      const failure = await recordFailure(email.email);
      if (failure.locked) logAuthEvent("auth.sign_in.locked", { flow: "sign_in", email: email.email, ip });
      logAuthEvent("auth.sign_in.failure", { reason: "invalid_credentials", email: email.email, ip });
      return { status: "failed" };
    }

    // The password was right in both remaining cases.
    await clearFailures(email.email);

    if (outcome === "unverified") {
      logAuthEvent("auth.sign_in.unverified", { email: email.email, ip });
      // A fresh link, after the response (subject to the per-recipient cap).
      after(() => resendVerificationFor(email.email));
      return { status: "failed" };
    }

    if (previousSessionId) {
      await db.delete(sessionTable).where(eq(sessionTable.id, previousSessionId));
    }
    logAuthEvent("auth.sign_in.success", { userId, ip });
  } catch (error) {
    logAuthEvent("auth.error", { flow: "sign_in", reason: "unexpected", code: errorCode(error), ip });
    // Failed attempts still answer "failed"; a successful sign-in stands even
    // if the bookkeeping after it failed.
    if (outcome !== "success") return { status: "failed" };
  }
  redirect("/");
}

// ---- Sign-out ---------------------------------------------------------------

/** Ends the caller's own session (row deleted, cookies cleared), then goes home. */
export async function signOut(): Promise<void> {
  const { requestHeaders, ip } = await requestContext();
  try {
    const current = await auth.api.getSession({ headers: requestHeaders, query: { disableRefresh: true } });
    if (current) {
      await auth.api.signOut({ headers: requestHeaders });
      logAuthEvent("auth.sign_out", { userId: current.user.id, ip });
    }
  } catch (error) {
    logAuthEvent("auth.error", { flow: "sign_out", reason: "unexpected", code: apiErrorCode(error) ?? errorCode(error), ip });
  }
  redirect("/");
}
