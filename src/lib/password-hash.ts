// Password hashing for Better Auth (emailAndPassword.password.hash/verify).
//
// - scrypt via node:crypto (libuv thread pool, non-blocking) with
//   N=2^15, r=8, p=3 (32 MiB, 3 passes): one of the OWASP Password Storage Cheat Sheet
//   settings. Measured locally (median of 6, interleaved): this setting
//   ~290 ms, N=2^16/r=8/p=2 ~400 ms (at the ~400 ms budget, so not used),
//   Better Auth's default N=2^14/r=16/p=1 ~100 ms. Re-measure on the host and
//   raise the cost as hardware allows: the format records it, so older hashes
//   keep verifying.
// - NFC normalisation before hashing and verifying (NIST SP 800-63B-4 3.1.1),
//   so the same password typed with composed or decomposed characters matches.
// - Self-describing format that records the scheme and cost
//   (NIST 3.1.1.2), so parameters can be raised later and old hashes still verify:
//     $scrypt$v=1$N=32768,r=8,p=3$<salt base64url>$<key base64url>
//
// No `import "server-only"`: auth.ts imports this and the Better Auth CLI
// refuses configs that use it. ESLint keeps it out of src/components.
import { randomBytes, scrypt, timingSafeEqual, type ScryptOptions } from "node:crypto";

const VERSION = 1;
const DEFAULT_PARAMS = { N: 2 ** 15, r: 8, p: 3 } as const;
const SALT_BYTES = 16;
const KEY_BYTES = 64;
/** Refuse to verify hashes whose cost would exhaust memory (bad or tampered rows). */
const MAX_N = 2 ** 20;
const MAX_R = 16;
const MAX_P = 16;

const FORMAT = /^\$scrypt\$v=(\d+)\$N=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9_-]+)\$([A-Za-z0-9_-]+)$/;

type Params = { N: number; r: number; p: number };

function derive(password: string, salt: Buffer, params: Params, keyLength: number): Promise<Buffer> {
  const options: ScryptOptions = {
    N: params.N,
    r: params.r,
    p: params.p,
    // Node's default maxmem (32 MiB) is too small for N=2^15, r=8 plus overhead.
    maxmem: 128 * params.N * params.r * 2,
  };
  return new Promise((resolve, reject) => {
    scrypt(password.normalize("NFC"), salt, keyLength, options, (error, key) => {
      if (error) reject(error);
      else resolve(key);
    });
  });
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const key = await derive(password, salt, DEFAULT_PARAMS, KEY_BYTES);
  const { N, r, p } = DEFAULT_PARAMS;
  return `$scrypt$v=${VERSION}$N=${N},r=${r},p=${p}$${salt.toString("base64url")}$${key.toString("base64url")}`;
}

export async function verifyPassword({ hash, password }: { hash: string; password: string }): Promise<boolean> {
  const match = FORMAT.exec(hash);
  if (!match) return false;
  const [, version, n, r, p, saltText, keyText] = match;
  const params = { N: Number(n), r: Number(r), p: Number(p) };
  if (
    Number(version) !== VERSION ||
    !Number.isSafeInteger(params.N) ||
    params.N < 2 ||
    params.N > MAX_N ||
    (params.N & (params.N - 1)) !== 0 ||
    params.r < 1 ||
    params.r > MAX_R ||
    params.p < 1 ||
    params.p > MAX_P
  ) {
    return false;
  }
  const salt = Buffer.from(saltText, "base64url");
  const expected = Buffer.from(keyText, "base64url");
  if (salt.length < 8 || expected.length < 32) return false;
  const actual = await derive(password, salt, params, expected.length);
  return timingSafeEqual(actual, expected);
}
