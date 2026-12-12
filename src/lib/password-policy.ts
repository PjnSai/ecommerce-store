import "server-only";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { logAuthEvent } from "./auth-log";
import { site } from "./content";

// Password blocklist for new passwords (NIST SP 800-63B-4 3.1.1 SHALL; NCSC
// deny list; OWASP A07:2025). Run on the NFC-normalised password from
// parseNewPassword(). Three layers:
//   1. a local list of common passwords (NCSC top 100k, see the data file
//      header for source, licence and checksum), matched with simple
//      derivatives (case, leading/trailing digits or symbols, repeats, leet);
//   2. context words: the store name, the email and the user's name, plus
//      trivial patterns (few distinct characters, sequences, keyboard runs);
//   3. Have I Been Pwned's Pwned Passwords range API (k-anonymity: only the
//      first 5 hex characters of the SHA-1 hash leave the server).
// If HIBP is unavailable the local layers still apply and the outage is
// logged (an explicit fail-open for that one layer, OWASP A10:2025). If the
// local list can't be read, the check throws: callers fail closed.

export type PasswordRejection = "common_password" | "context_password" | "breached_password";
export type PolicyResult = { ok: true } | { ok: false; reason: PasswordRejection };

const LIST_PATH = path.join(process.cwd(), "src", "lib", "data", "common-passwords.txt");

let commonPasswords: Promise<Set<string>> | null = null;

function loadCommonPasswords(): Promise<Set<string>> {
  commonPasswords ??= readFile(LIST_PATH, "utf8")
    .then((text) => {
      const set = new Set<string>();
      for (const line of text.split("\n")) {
        if (line && !line.startsWith("#!")) set.add(line);
      }
      if (set.size < 1000) throw new Error("Common-password list is missing or truncated");
      return set;
    })
    .catch((error: unknown) => {
      commonPasswords = null; // retry on the next call
      throw error;
    });
  return commonPasswords;
}

const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", $: "s", "!": "i" };

/** Lowercase forms of the password that attackers' wordlists also try. */
function variants(password: string): Set<string> {
  const base = password.toLowerCase();
  const out = new Set<string>([base]);
  const add = (value: string) => {
    if (value.length === 0) return;
    out.add(value);
    const repeated = /^(.+?)\1+$/u.exec(value); // "abcabc" -> "abc"
    if (repeated) out.add(repeated[1]);
  };
  add(base);
  add(base.replace(/[^\p{L}]+$/u, "")); // trailing digits/symbols: "summer2024!" -> "summer"
  add(base.replace(/^[^\p{L}]+|[^\p{L}]+$/gu, "")); // both ends: "1summer!" -> "summer"
  add([...base].map((ch) => LEET[ch] ?? ch).join("")); // "p@ssw0rd" -> "password"
  add(
    [...base]
      .map((ch) => LEET[ch] ?? ch)
      .join("")
      .replace(/[^\p{L}]+$/u, ""),
  );
  return out;
}

const SEQUENCES = [
  "abcdefghijklmnopqrstuvwxyz",
  "01234567890",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
];

function isTrivial(password: string): boolean {
  const lower = password.toLowerCase();
  if (new Set(lower).size < 4) return true; // "aaaaaaaa", "abababab"
  const compact = lower.replace(/[^\p{L}\p{N}]/gu, "");
  if (compact.length < 6) return false;
  return SEQUENCES.some((sequence) => {
    const reversed = [...sequence].reverse().join("");
    // A run of the sequence, possibly repeated: "abcdefgh", "12345678", "qwertyuiop"
    return (sequence + sequence).includes(compact) || (reversed + reversed).includes(compact);
  });
}

function contextWords(email: string, name: string | undefined): string[] {
  const words = new Set<string>([site.name.toLowerCase()]);
  const lowerEmail = email.toLowerCase();
  const local = lowerEmail.split("@")[0] ?? "";
  words.add(lowerEmail.replace(/[^\p{L}\p{N}]/gu, ""));
  words.add(local.replace(/[^\p{L}\p{N}]/gu, ""));
  for (const part of local.split(/[._+-]+/)) words.add(part);
  for (const part of local.split(/[^\p{L}]+/u)) words.add(part); // "jane2024" -> "jane"
  if (name) {
    const lowerName = name.toLowerCase();
    words.add(lowerName.replace(/[^\p{L}\p{N}]/gu, ""));
    for (const part of lowerName.split(/\s+/)) words.add(part.replace(/[^\p{L}\p{N}]/gu, ""));
  }
  return [...words].filter((word) => word.length >= 3);
}

/** Fewer than this many characters left after removing context words = derived. */
const CONTEXT_REMAINDER = 6;

/**
 * True when the password is mostly context words ("Halden2024!", "jane.doe1",
 * "Marsh-Quillon!" for Quillon Marsh): remove every context word it contains
 * and see how little is left.
 *
 * Checked in plain and leet-mapped form, with the context words mapped the
 * same way: otherwise "quillonmarsh199!" (leet: "quillonmarshi99i") would no
 * longer contain the email's local part "quillonmarsh1".
 */
function isContextDerived(password: string, email: string, name: string | undefined): boolean {
  const leet = (value: string) => [...value].map((ch) => LEET[ch] ?? ch).join("");
  const strip = (value: string) => value.replace(/[^\p{L}\p{N}]/gu, "");
  const plainWords = contextWords(email, name);
  const words = [...new Set([...plainWords, ...plainWords.map(leet)])].sort((a, b) => b.length - a.length);
  const lower = password.toLowerCase();
  return [strip(lower), strip(leet(lower))].some((compact) => {
    let rest = compact;
    for (const word of words) rest = rest.split(word).join("");
    return rest.length < compact.length && rest.length < CONTEXT_REMAINDER;
  });
}

const HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/";
const HIBP_TIMEOUT_MS = 3000;
const HIBP_MAX_BYTES = 256 * 1024;
const HIBP_LINE = /^[0-9A-F]{35}:\d+$/;

type BreachCheck = { status: "ok"; breached: boolean } | { status: "unavailable"; reason: "timeout" | "http_error" | "bad_response" };

async function readCapped(response: Response, maxBytes: number): Promise<string | null> {
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Pwned Passwords range query with padding; validates every response line (API10:2023). */
async function checkBreached(password: string): Promise<BreachCheck> {
  const sha1 = createHash("sha1").update(password, "utf8").digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  let response: Response;
  try {
    response = await fetch(HIBP_RANGE_URL + prefix, {
      headers: { "Add-Padding": "true", "User-Agent": "storefront-password-check" },
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(HIBP_TIMEOUT_MS),
    });
  } catch (error) {
    const timedOut = error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
    return { status: "unavailable", reason: timedOut ? "timeout" : "http_error" };
  }
  if (!response.ok) return { status: "unavailable", reason: "http_error" };
  let text: string | null;
  try {
    text = await readCapped(response, HIBP_MAX_BYTES);
  } catch {
    return { status: "unavailable", reason: "timeout" };
  }
  if (text === null) return { status: "unavailable", reason: "bad_response" };
  let breached = false;
  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (line === "") continue;
    if (!HIBP_LINE.test(line)) return { status: "unavailable", reason: "bad_response" };
    const [hashSuffix, count] = line.split(":");
    if (hashSuffix === suffix && Number(count) > 0) breached = true; // padding rows have count 0
  }
  return { status: "ok", breached };
}

/**
 * Checks a new password (already NFC-normalised and length-checked) against
 * the blocklist. The rejection reason is shown to the user, as NIST requires;
 * it says nothing about whether an account exists.
 */
export async function checkNewPassword(
  password: string,
  context: { email: string; name?: string; ip?: string | null },
): Promise<PolicyResult> {
  const list = await loadCommonPasswords();
  for (const candidate of variants(password)) {
    if (list.has(candidate)) return { ok: false, reason: "common_password" };
  }
  if (isTrivial(password)) return { ok: false, reason: "common_password" };
  if (isContextDerived(password, context.email, context.name)) return { ok: false, reason: "context_password" };

  const breach = await checkBreached(password);
  if (breach.status === "unavailable") {
    logAuthEvent("auth.breach_check.unavailable", { flow: "sign_up", reason: breach.reason, ip: context.ip });
    return { ok: true };
  }
  return breach.breached ? { ok: false, reason: "breached_password" } : { ok: true };
}
