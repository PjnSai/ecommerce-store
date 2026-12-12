// Structured auth event logging (OWASP A09:2025, NCSC monitoring).
//
// One JSON line per event on stdout, for the host's log drain. Fields are an
// allowlist of typed values: never passwords, plain-text emails, names, tokens,
// verification secrets, cookies or raw error objects (Drizzle errors embed
// query parameters, i.e. emails). Emails are turned into a keyed reference
// (see auth-keys.ts) before anything is written. JSON encoding prevents log
// injection.
//
// `ip` is the trusted client IP from clientIp(): personal data, so give the
// log drain a retention period (90 days suggested).
//
// No `import "server-only"`: auth.ts imports this and the Better Auth CLI
// refuses configs that use it. ESLint keeps it out of src/components.
import { emailRef } from "./auth-keys";

export type AuthEvent =
  | "auth.sign_up.created"
  | "auth.sign_up.existing_email"
  | "auth.sign_up.replaced_unverified"
  | "auth.sign_up.rejected"
  | "auth.sign_up.unavailable"
  | "auth.verification.issued"
  | "auth.verification.confirmed"
  | "auth.verification.failed"
  | "auth.verification.resend_requested"
  | "auth.sign_in.success"
  | "auth.sign_in.failure"
  | "auth.sign_in.unverified"
  | "auth.sign_in.locked"
  | "auth.rate_limited"
  | "auth.sign_out"
  | "auth.session.absolute_expired"
  | "auth.email.sent"
  | "auth.email.failed"
  | "auth.email.suppressed"
  | "auth.breach_check.unavailable"
  | "auth.unverified_pruned"
  | "auth.error"
  | "auth.library";

export type AuthFlow = "sign_up" | "sign_in" | "sign_out" | "confirm_email" | "resend_verification" | "session" | "email";

export type AuthReason =
  | "invalid_input"
  | "common_password"
  | "breached_password"
  | "context_password"
  | "honeypot"
  | "invalid_credentials"
  | "invalid_or_expired"
  | "wrong_password"
  | "timeout"
  | "http_error"
  | "bad_response"
  | "no_transport"
  | "transport_error"
  | "throttle_store"
  | "unexpected";

export type AuthLogFields = {
  ip?: string | null;
  /** Raw email: converted to a keyed reference, never written as-is. */
  email?: string;
  userId?: string;
  flow?: AuthFlow;
  reason?: AuthReason;
  /** Throttle scope that was hit, e.g. "signin:acct" (key prefixes only). */
  scope?: string;
  template?: string;
  count?: number;
  /** Error class name or an UPPER_SNAKE error code; never a message. */
  code?: string;
};

type Level = "info" | "warn" | "error";

const LEVELS: Partial<Record<AuthEvent, Level>> = {
  "auth.sign_in.locked": "warn",
  "auth.rate_limited": "warn",
  "auth.breach_check.unavailable": "warn",
  "auth.email.failed": "error",
  "auth.email.suppressed": "warn",
  "auth.sign_up.unavailable": "error",
  "auth.error": "error",
};

const IP_PATTERN = /^[0-9a-f.:]{2,45}$/i;
const CODE_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const SCOPE_PATTERN = /^[a-z_]+(?::[a-z_]+)*$/;
const ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

function write(level: Level, line: Record<string, unknown>) {
  const text = JSON.stringify(line);
  if (level === "error") console.error(text);
  else if (level === "warn") console.warn(text);
  else console.info(text);
}

export function logAuthEvent(event: AuthEvent, fields: AuthLogFields = {}): void {
  try {
    const line: Record<string, unknown> = { type: "auth", event, at: new Date().toISOString() };
    if (fields.ip && IP_PATTERN.test(fields.ip)) line.ip = fields.ip;
    if (fields.email) line.account = emailRef("log", fields.email);
    if (fields.userId && ID_PATTERN.test(fields.userId)) line.userId = fields.userId;
    if (fields.flow) line.flow = fields.flow;
    if (fields.reason) line.reason = fields.reason;
    if (fields.scope && SCOPE_PATTERN.test(fields.scope)) line.scope = fields.scope;
    if (fields.template && CODE_PATTERN.test(fields.template.replace(/-/g, "_"))) line.template = fields.template;
    if (typeof fields.count === "number" && Number.isFinite(fields.count)) line.count = fields.count;
    if (fields.code && CODE_PATTERN.test(fields.code)) line.code = fields.code;
    write(LEVELS[event] ?? "info", line);
  } catch {
    // Logging must never break an auth flow.
  }
}

/** Name and code of an error, safe to log (no message, no stack, no query params). */
export function errorCode(error: unknown): string | undefined {
  if (!error || typeof error !== "object") return undefined;
  const record = error as { name?: unknown; code?: unknown; body?: { code?: unknown } };
  for (const candidate of [record.body?.code, record.code, record.name]) {
    if (typeof candidate === "string" && CODE_PATTERN.test(candidate)) return candidate;
  }
  return undefined;
}

const EMAIL_IN_TEXT = /[^\s@"'<>()]+@[^\s@"'<>()]+\.[^\s@"'<>()]+/g;
// Long opaque strings (tokens, hashes, secrets).
const TOKEN_IN_TEXT = /[A-Za-z0-9_\-.+/=]{24,}/g;

function redact(message: string): string {
  return message.replace(EMAIL_IN_TEXT, "[email]").replace(TOKEN_IN_TEXT, "[redacted]").slice(0, 300);
}

type LibraryLevel = "debug" | "info" | "success" | "warn" | "error";

/**
 * Better Auth logger: warn and above only (its info level logs plain-text
 * emails, e.g. sign-up.mjs:194), routed through redaction. Extra arguments
 * are reduced to error names/codes because they can carry query parameters.
 */
export const betterAuthLogger = {
  level: "warn" as const,
  log(level: LibraryLevel, message: string, ...args: unknown[]) {
    if (level !== "warn" && level !== "error") return;
    try {
      const codes = args.map(errorCode).filter((code): code is string => Boolean(code));
      write(level, {
        type: "auth",
        event: "auth.library",
        at: new Date().toISOString(),
        level,
        message: redact(String(message)),
        ...(codes.length > 0 ? { codes: codes.slice(0, 5) } : {}),
      });
    } catch {
      // Never let logging break auth.
    }
  },
};
