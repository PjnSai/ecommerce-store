// Keyed references (HMAC-SHA256) for values we must correlate but never store
// or log in clear: emails and IPs in throttle keys, account refs in auth logs.
//
// Keys are derived with HKDF from the Better Auth secret, one per purpose, so a
// throttle key can't be matched against a log reference. An analyst who knows
// an email can compute its reference to search the logs; the logs alone don't
// reveal it.
//
// No `import "server-only"`: auth.ts imports this (via auth-log.ts) and the
// Better Auth CLI refuses configs that use it. The ESLint no-restricted-imports
// rule keeps it out of src/components.
import { createHmac, hkdfSync } from "node:crypto";

export type KeyPurpose = "throttle" | "log";

const SALT = "halden-auth-keys-v1";
const DEV_FALLBACK_SECRET = "dev-only-insecure-auth-keys-secret";

/** The current Better Auth secret: BETTER_AUTH_SECRET, AUTH_SECRET, or the newest BETTER_AUTH_SECRETS version. */
function currentSecret(): string | null {
  const direct = process.env.BETTER_AUTH_SECRET || process.env.AUTH_SECRET;
  if (direct) return direct;
  const rotation = process.env.BETTER_AUTH_SECRETS;
  if (!rotation) return null;
  let newest: { version: number; secret: string } | null = null;
  for (const entry of rotation.split(",")) {
    const colon = entry.indexOf(":");
    if (colon === -1) continue;
    const version = Number(entry.slice(0, colon).trim());
    const secret = entry.slice(colon + 1).trim();
    if (!Number.isInteger(version) || !secret) continue;
    if (!newest || version > newest.version) newest = { version, secret };
  }
  return newest?.secret ?? null;
}

const keys = new Map<KeyPurpose, Buffer>();

function keyFor(purpose: KeyPurpose): Buffer {
  const cached = keys.get(purpose);
  if (cached) return cached;
  let secret = currentSecret();
  if (!secret) {
    // auth.ts already refuses to serve in production without a secret; this
    // guards any other entry point.
    if (process.env.NODE_ENV === "production") {
      throw new Error("BETTER_AUTH_SECRET must be set in production.");
    }
    secret = DEV_FALLBACK_SECRET;
  }
  const key = Buffer.from(hkdfSync("sha256", secret, SALT, `auth-ref:${purpose}`, 32));
  keys.set(purpose, key);
  return key;
}

/** Hex HMAC of `value` under the purpose's key. Emails should be normalised first. */
export function keyedRef(purpose: KeyPurpose, value: string, hexLength = 32): string {
  return createHmac("sha256", keyFor(purpose)).update(value, "utf8").digest("hex").slice(0, hexLength);
}

/** Normalises an email for keyed references (same form as parseEmail returns). */
export function emailRef(purpose: KeyPurpose, email: string): string {
  return keyedRef(purpose, email.trim().toLowerCase());
}
