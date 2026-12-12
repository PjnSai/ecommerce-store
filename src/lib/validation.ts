// Server-side input validation. Never trust client-side `type="email"` or
// `required`: requests can be sent without the browser.

/** RFC 5321 limit for a whole address. */
export const MAX_EMAIL_LENGTH = 254;
const MAX_LOCAL_PART_LENGTH = 64;

// Pragmatic address shape: local@domain.tld, no spaces, quotes, angle brackets
// or control characters. Full RFC 5322 parsing is deliberately not attempted.
const EMAIL_PATTERN =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;

export type EmailResult = { ok: true; email: string } | { ok: false };

/** Validates and normalises an email from untrusted form input. */
export function parseEmail(input: FormDataEntryValue | null): EmailResult {
  if (typeof input !== "string") return { ok: false };
  // Check length before any regex work, so huge inputs can't cause slow matching.
  if (input.length > MAX_EMAIL_LENGTH + 2) return { ok: false };
  const email = input.trim().toLowerCase();
  if (email.length === 0 || email.length > MAX_EMAIL_LENGTH) return { ok: false };
  const at = email.lastIndexOf("@");
  if (at < 1 || at > MAX_LOCAL_PART_LENGTH) return { ok: false };
  if (email.includes("..") || email.startsWith(".") || email.slice(0, at).endsWith(".")) {
    return { ok: false };
  }
  return EMAIL_PATTERN.test(email) ? { ok: true, email } : { ok: false };
}

/** Counts Unicode code points (NIST SP 800-63B-4: each code point is one character). */
export function codePointLength(value: string): number {
  return Array.from(value).length;
}

// Control characters, plus bidi overrides/isolates that can disguise text.
const CONTROL_OR_BIDI = /[\p{Cc}\u202A-\u202E\u2066-\u2069]/u;

export const MAX_NAME_LENGTH = 100;

export type NameResult = { ok: true; name: string } | { ok: false };

/** Display name for sign-up: 1–100 characters, no control or bidi-override characters. */
export function parseName(input: FormDataEntryValue | null): NameResult {
  if (typeof input !== "string" || input.length > MAX_NAME_LENGTH * 4) return { ok: false };
  const name = input.normalize("NFC").trim();
  const length = codePointLength(name);
  if (length === 0 || length > MAX_NAME_LENGTH || CONTROL_OR_BIDI.test(name)) return { ok: false };
  return { ok: true, name };
}

// Passwords (NIST SP 800-63B-4 3.1.1). 8 is a recorded deviation from NIST's
// 15 for single-factor passwords; see docs/security/security-review.md.
// No composition rules. The maximum bounds hashing cost (API4:2023).
export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 128;
/** Raw input cap (UTF-16 units) checked before any normalisation or hashing. */
const MAX_PASSWORD_INPUT = 1024;

export type NewPasswordResult =
  | { ok: true; password: string }
  | { ok: false; reason: "too_short" | "too_long" | "invalid" };

/** New password at sign-up: NFC-normalised, 8–128 code points, no control characters. */
export function parseNewPassword(input: FormDataEntryValue | null): NewPasswordResult {
  if (typeof input !== "string") return { ok: false, reason: "invalid" };
  if (input.length > MAX_PASSWORD_INPUT) return { ok: false, reason: "too_long" };
  const password = input.normalize("NFC");
  const length = codePointLength(password);
  if (length < MIN_PASSWORD_LENGTH) return { ok: false, reason: "too_short" };
  if (length > MAX_PASSWORD_LENGTH) return { ok: false, reason: "too_long" };
  if (/\p{Cc}/u.test(password)) return { ok: false, reason: "invalid" };
  return { ok: true, password };
}

export type PasswordResult = { ok: true; password: string } | { ok: false };

/** Password at sign-in/confirm: only bounded, never policy-checked (that would leak the policy per account). */
export function parseCurrentPassword(input: FormDataEntryValue | null): PasswordResult {
  if (typeof input !== "string" || input.length === 0 || input.length > MAX_PASSWORD_INPUT) return { ok: false };
  const password = input.normalize("NFC");
  if (codePointLength(password) > MAX_PASSWORD_LENGTH) return { ok: false };
  return { ok: true, password };
}

/** Checkbox: present with value "on" means checked; anything else is unchecked. */
export function parseCheckbox(input: FormDataEntryValue | null): boolean {
  return input === "on";
}

export type VerificationTokenResult = { ok: true; userId: string; secret: string } | { ok: false };

// "<userId>.<secret>": Better Auth ids are URL-safe; the secret is 32 random
// bytes in base64url (43 characters).
const VERIFICATION_TOKEN = /^([A-Za-z0-9_-]{16,64})\.([A-Za-z0-9_-]{43})$/;

/** Email verification link token, checked for shape before any use. */
export function parseVerificationToken(input: FormDataEntryValue | string | null | undefined): VerificationTokenResult {
  if (typeof input !== "string" || input.length > 120) return { ok: false };
  const match = VERIFICATION_TOKEN.exec(input);
  return match ? { ok: true, userId: match[1], secret: match[2] } : { ok: false };
}
