# Security review and remediation

- **Reviewed:** `main` @ `90510ca` (2026-11-14)
- **Fixed on branch:** `security-hardening`
- **Related:** [`database-roles.md`](./database-roles.md), [`../reviews/catalog-database-review.md`](../reviews/catalog-database-review.md)

## Results

| # | Finding | Severity | Status |
|---|---|---|---|
| 1 | `@better-auth/cli` bundled old copies of `better-auth` (1.4.22, critical advisories), `drizzle-orm` (0.41, SQL injection through identifiers) and `lodash` (high) | High (dev tools) | ✅ Replaced with the `auth` CLI 1.7.23. Critical and high advisories went from 1 and 7 to **0** |
| 2 | No HTTP security headers; `X-Powered-By` sent | Medium | ✅ CSP (`frame-ancestors`, `base-uri`, `form-action`, `object-src`), `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy` and HSTS on every route; `poweredByHeader: false` |
| 3 | Any `/products/<slug>` triggered a DB query and a cache entry | Medium | ✅ `isValidSlug()` (lowercase, hyphenated, ≤80 chars) runs before the cached query in the page and inside the queries. Unknown slugs now return a real **HTTP 404** |
| 4 | The app connects to the DB with the owner role | Medium | 🟡 Code ready: migrations and seed use `DATABASE_URL_ADMIN` when set. **You still need to** create a restricted role in Neon ([guide](./database-roles.md)) and add `DATABASE_URL_ADMIN` to `.env.example`, which tool permissions blocked me from editing |
| 5 | The seed overwrites data and has no guard | Medium | ✅ Refuses in production; asks you to type `seed` (showing the target host), or needs `ALLOW_SEED=1` when non-interactive |
| 6 | `BETTER_AUTH_SECRET` unset; trusted origins not explicit | Medium | ✅ Explicit `secret`, `baseURL` and `trustedOrigins`. Production refuses to serve auth without a 32+ character secret and `BETTER_AUTH_URL` (skipped during `next build`). **You still need to** set the secret with `npx auth secret` |
| 7 | Auth rate-limit counts kept in each server's memory | Low | ✅ `rateLimit.storage: "database"`, with stricter rules for sign-in, sign-up and password reset. **Needs** migration `0001_auth` applied |
| 8 | `auth.ts` not protected from client imports | Low | ✅ An ESLint `no-restricted-imports` rule blocks `@/db`, `@/lib/auth` and `@/lib/queries` in `src/components/**`. `server-only` can't be used in `auth.ts`, because the Better Auth CLI refuses to load configs that import it |
| 9 | Empty or invalid image `src` crashed pages | Low | ✅ `safeImages()` keeps only allowed Unsplash photo URLs and falls back to `/placeholder-product.svg` |
| 10 | Dev-tool advisories (esbuild through drizzle-kit, typescript-eslint/minimatch) | Low | ⏸ Accepted. No upstream fix yet: latest `drizzle-kit` 0.31.11 and `typescript-eslint` 8.72.2 are still affected. Dev-only, never shipped. Don't run `npm audit fix --force`, which would downgrade drizzle-kit to 0.18 |
| 11 | `better-auth` patch update | Info | ✅ 1.7.18 → 1.7.23 |
| 12 | Future cart and checkout must re-check price and stock on the server | Info | 📝 Design note, below |
| 13 | Image optimizer allowed all of `images.unsplash.com` | Info | ✅ Limited to `pathname: "/photo-**"` |
| 14 | Any explicitly set `BETTER_AUTH_SECRET` was accepted (only length checked, only in production). Better Auth itself just **warns** about short or low-entropy secrets, and also reads `AUTH_SECRET` and the `BETTER_AUTH_SECRETS` rotation list. The secret signs HS256 tokens (email verification), signed cookies and OAuth state, so a guessable one allows forgery | High | ✅ `src/lib/auth-secret.ts` rejects secrets that are short, the default, placeholder or dictionary values, keyboard walks, repetitive, sequential or low-entropy (<128 bits). It checks `BETTER_AUTH_SECRET`, `AUTH_SECRET` and **every** `BETTER_AUTH_SECRETS` version, in all environments including `next build`, and never prints the secret. Tested: 0 false positives in 60,000 generated secrets, 15/15 weak values rejected |

## Verification (production build, `next start`)

- Every response sends the six security headers, and `X-Powered-By` is absent.
- `/`, `/products/tailored-wool-suit`, `/products/brushed-cotton-shirt` and `/products/top-handle-bag` return 200. In Chrome, all images load with no script errors.
- `/products/does-not-exist`, an SQL-injection-style slug, a 200-character slug and `/products/UPPER_case` all return **404** with the not-found page and `noindex`.
- Image optimizer: an allowed photo returns 200. A non-`/photo-` path, another host and quality 100 each return 400.
- `/api/auth/ok` without a secret returns 500 with `BETTER_AUTH_SECRET must be set…`, so it fails closed.
- `npm audit`: 0 critical, 0 high, 11 moderate (all dev-only, item 10).
- `npm run typecheck` and `npm run lint` are clean. A probe component importing `@/db` or `@/lib/auth` fails lint.
- Secret strength:
  - A build with `BETTER_AUTH_SECRET=passwordpassword…` **fails** with "too weak".
  - At runtime a weak secret makes `/api/auth/*` return 500 while the shop pages still return 200, and the value never appears in the response or the logs.
  - A generated secret is accepted. Auth then needs the `rate_limit` table, which arrives with migration `0001_auth`.
- `npm run db:seed` run non-interactively without `ALLOW_SEED` refuses before touching the DB.

## Remaining actions for you
1. Set `BETTER_AUTH_SECRET`: `npx auth secret`, then add it to `.env.local` and the host's environment.
2. Apply migration `0001_auth` (Better Auth tables plus `rate_limit`) with `npm run db:migrate`.
3. Create the least-privilege role ([guide](./database-roles.md)) and split `DATABASE_URL` / `DATABASE_URL_ADMIN`.
4. Add `DATABASE_URL_ADMIN=` (optional) to `.env.example`.

## Design notes for the cart and checkout (item 12)
- Recalculate price and stock on the server; never trust a price or quantity sent from the browser.
- Decrement stock with a guarded update, such as `UPDATE product_stock SET quantity = quantity - $n WHERE id = $id AND quantity >= $n`, and treat 0 updated rows as "sold out".
- Call `revalidateTag("product:<slug>")` after each stock change.
- Give server actions and route handlers input validation (e.g. zod) and rate limits. Validate the newsletter form on the server too.

## OWASP Top 10 and common-vulnerability pass (round 3)

### Fixed

| # | Finding | Fix |
|---|---|---|
| 15 | **Newsletter form leaked email addresses into URLs.** It had no `method` or `action`, only a JS `onSubmit`, so before hydration, with JS blocked or after a script error, the browser sent `GET /?email=…`. The address then reached the address bar, history, server and proxy logs, and the `Referer` header. Reproduced: `GET http://localhost:3100/?email=jane.doe%40example.com` | The form posts to a Server Action (`src/app/actions/newsletter.ts`) through `useActionState`, so it submits as **POST** with or without JS. Verified with JS disabled: `POST /`, the URL stays clean and the confirmation shows |
| 16 | Newsletter input was only validated in the browser | Server-side `parseEmail()` (`src/lib/validation.ts`): length-capped before any regex, rejects header injection (newline + `Bcc:`), quotes, angle brackets and `..`. 16/16 malicious inputs rejected; ReDoS probes take ≤0.03 ms, even at 1 MB |
| 17 | Newsletter had no abuse protection | Per-IP rate limit (5 per 10 min) with a memory-bounded store (`src/lib/rate-limit.ts`), a shared fallback bucket when no trusted IP exists, a honeypot field, and a 16 kb Server Action body limit |
| 18 | Newsletter responses could enable enumeration or reflection | One generic success message for every valid address. Input is never echoed back |
| 19 | **Better Auth rate limiting could become a sign-in lockout.** With no resolvable client IP, it falls back to one shared bucket (`rate-limiter/index.mjs:245`), so a single attacker could block sign-in for everyone. Default `x-forwarded-for` is also client-spoofable | `TRUSTED_IP_HEADERS` (e.g. `x-real-ip` on Vercel, `cf-connecting-ip` on Cloudflare) feeds both Better Auth's `ipAddressHeaders` and the newsletter limiter (`src/lib/client-ip.ts`). Only single, well-formed IPs are trusted, and production refuses to serve auth without it |
| 20 | **Account enumeration at sign-up.** Better Auth answers `USER_ALREADY_EXISTS` unless verification is required (`sign-up.mjs:155,210`) | Email/password is now **enabled** (auth, 2026-12) with `requireEmailVerification`, `autoSignIn: false` and the same answer, after the same ~1 s floor, for new, unverified and verified addresses. A verified owner gets an "existing account" notice instead. Passwords: 8–128 code points plus a blocklist (see **Authentication** below; the earlier 12-character setting was replaced). Reset settings (30-minute tokens, `revokeSessionsOnPasswordReset`) stay configured, but password reset isn't built and its endpoints are closed |
| 21 | Session-hijacking hardening | `useSecureCookies` in production (Secure + `__Secure-` prefix, on top of the HttpOnly/SameSite=Lax defaults), 7-day sessions refreshed daily, `freshAge` 10 min for sensitive actions, and CSRF/origin checks left on |
| 22 | CSP covered framing only | Full policy: `default-src 'self'`, scripts from self only (+ SRI hashes on every Next.js chunk), `script-src-attr 'none'`, `object-src`/`frame-src 'none'`, `base-uri`/`form-action 'self'`, `frame-ancestors 'none'`, and `upgrade-insecure-requests` on HTTPS. Added `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin` |

### Verified (production build, browser and crafted requests)
- **CSRF:** a page on another origin that auto-submits a copy of the form is aborted ("origin … does not match … Aborting the action"), as are replays with `Origin: https://evil.example` and `Origin: null`. Same-origin submissions work.
- **DoS:** a 60 KB body returns 413 ("Body exceeded 16kb limit"). The 6th newsletter attempt from one IP is limited, and other visitors are unaffected.
- **XSS:** an `<img onerror>` payload in the email field is rejected, and `?email=<script>` / `?q="><svg onload>` are never reflected. 0 CSP violations and 0 page errors with hydration working.
- **Clickjacking:** `frame-ancestors 'none'` + `X-Frame-Options: DENY`.
- **Host header:** `Host: evil.example` is never echoed. PUT/DELETE/PATCH/TRACE return 405.
- **Secrets:** no DB URL or secret appears in `.next/static` client bundles.

### Accepted / not applicable

| Item | Reason |
|---|---|
| `script-src 'unsafe-inline'` | The App Router streams page data in inline scripts. A fully strict CSP needs per-request nonces (Next's CSP guide), which force dynamic rendering of every page and lose the static/cached catalog. Risk is low: React escapes all output and there is no `dangerouslySetInnerHTML`. Revisit if the site renders user HTML |
| Trusted Types (`require-trusted-types-for 'script'`) | Tested: it breaks Next.js' chunk loader (`TrustedScriptURL` assignment), so it's not enabled |
| Newsletter persistence and double opt-in | No email provider yet. The action is the integration point and its comments describe the double opt-in requirement |
| Per-instance newsletter rate limiting | Fine for a no-op form. Move to a shared store (DB or Redis) when it writes data or sends email |
| A09 Logging & monitoring | ~~No security event logging yet.~~ Auth events are logged since the auth feature (see **Authentication → Event catalogue**). Alerting rules and CSP reports are still open |

### OWASP Top 10:2025 status (re-keyed from 2021, updated for auth)

| Category | Status |
|---|---|
| A01:2025 Broken Access Control | `/api/auth/*` is default-deny (only `GET /ok`); all auth flows are Server Actions that check the session themselves; CSRF: Server Actions are POST-only with an Origin check, `SameSite=Lax` cookies, CSP `form-action 'self'`. No other protected data yet |
| A02:2025 Security Misconfiguration | Security headers, CSP, COOP/CORP, no `X-Powered-By`, body limit, image allowlist; `/verify-email` sends `Referrer-Policy: no-referrer` and `X-Robots-Tag: noindex`; auth pages are `noindex`. Email links are built from configured URLs, never request headers |
| A03:2025 Software Supply Chain Failures | No new dependencies for auth. The common-password list is vendored with its source, licence and SHA-256. `npm audit`: 0 critical / 0 high (item 10). SRI on Next.js chunks, committed lockfile |
| A04:2025 Cryptographic Failures | Secret strength enforced; scrypt (N=2^15, r=8, p=3, self-describing format); verification secrets stored as SHA-256; HMAC (HKDF-derived keys) for throttle keys and log references; HSTS, Secure cookies in production, TLS to Neon |
| A05:2025 Injection | Drizzle parameterises every query; the hand-written throttle and verification SQL uses `sql` tagged templates (parameters, no string building). React escaping + CSP. Email header injection rejected; no user text in emails |
| A06:2025 Insecure Design | Enumeration-safe responses and timing on sign-up, sign-in and resend; confirm needs link **and** password (anti pre-account-takeover); per-IP, per-account and per-recipient limits. Price and stock re-checks required at checkout (design notes above) |
| A07:2025 Authentication Failures | See **Authentication** below: password policy with blocklist and HIBP, throttling plus a lock at 100, verification required, session timeouts (24 h / 7 d idle / 30 d absolute), new session at sign-in, revocation on sign-out |
| A08:2025 Software or Data Integrity Failures | SRI on all Next.js script chunks, committed lockfile, pinned password list. HIBP responses are validated line by line |
| A09:2025 Security Logging and Alerting Failures | Structured auth events (`logAuthEvent`) with no passwords, plain emails, names or tokens; Better Auth's logger redacted. **Alerting is not set up yet** (open item) |
| A10:2025 Mishandling of Exceptional Conditions | Throttle and database errors fail closed with a generic error; no email transport in production = sign-up and resend fail closed (rest of the site works); HIBP outage falls back to local checks and is logged; `getCurrentUser()` treats an unreadable session as signed out |

### OWASP API Security Top 10:2023 status

| Category | Status |
|---|---|
| API1 Broken Object Level Authorization | No per-user objects yet. `getCurrentUser()` returns only `{ name, email }` for the caller's own session |
| API2 Broken Authentication | Same controls as A07:2025 |
| API3 Broken Object Property Level Authorization | Sign-up body is an explicit allowlist (`name`, `email`, `password`); Better Auth would otherwise accept fields like `emailVerified`. Session helper output is narrow |
| API4 Unrestricted Resource Consumption | Input length caps before hashing (1024 UTF-16 units raw, 128 code points); scrypt `maxmem`; HIBP 3 s timeout and 256 KB cap; 16 kb Server Action body limit |
| API5 Broken Function Level Authorization | Better Auth's own endpoints (update user, change password, sessions…) are unreachable (404) |
| API6 Unrestricted Access to Sensitive Business Flows | Throttles on sign-up, sign-in, confirm and resend; per-recipient email cap (5/h) against email bombing; honeypot. No bot challenge yet (open item) |
| API7 Server Side Request Forgery | The only outbound request is HIBP: fixed URL, 5 hex characters of a hash, `redirect: "error"` |
| API8 Security Misconfiguration | As A02:2025 |
| API9 Improper Inventory Management | The HTTP auth surface is an explicit allowlist in `src/app/api/auth/[...all]/route.ts`; `auth-client.ts` deleted |
| API10 Unsafe Consumption of APIs | HIBP responses validated (`^[0-9A-F]{35}:\d+$` per line), size-capped and time-limited; failure falls back to local checks |

### New action for you
- Set `TRUSTED_IP_HEADERS` on the host (and in `.env.example`, which tool permissions block me from editing): `x-real-ip` on Vercel, `cf-connecting-ip` behind Cloudflare, or the header your proxy overwrites.

## Authentication (email + password, 2026-12)

- **Plan:** [`../plans/auth.md`](../plans/auth.md) (design, phases, verification results in its Progress section).
- **Standards checked:** OWASP Top 10:2025, OWASP API Security Top 10:2023, NIST SP 800-63B-4 (July 2025), NCSC "Password policy: updating your approach" and "Authentication methods: choosing the right type".
- **Scope:** sign-up, email verification, sign-in, sign-out, header account state. Not in scope: OAuth, password reset, 2FA/passkeys, a real email provider.

### Control mapping

| Control | OWASP 2025 | API 2023 | NIST 800-63B-4 | NCSC |
|---|---|---|---|---|
| 8–128 code points (**deviation**, below), NFC, no composition rules, paste and password managers allowed, show toggle, no hints or expiry | A07 | API2 | 3.1.1 (deviation: 15 for single-factor) | Minimum length + deny list, no complexity, managers and paste, no expiry |
| Common (NCSC top-100k), breached (HIBP) and context blocklist, with the reason and guidance shown | A07 | API2 | 3.1.1 | Deny list |
| Per-IP and per-account throttling, lock at 100 consecutive failures, reset on success | A07, A06 | API2, API4, API6 | 3.2.2 | Throttling preferred |
| Same responses on sign-up, sign-in and resend; ~1 s floor; emails sent in `after()` | A07, A06 | API2 | — | — |
| Email verification required before sign-in | A07 | API2, API6 | — | — |
| Verification token: 256-bit, stored as SHA-256, 24 h, single-use (atomic `DELETE … RETURNING`), replaced by newer links | A07, A04 | API2 | 3.1.1.2 (hash secrets at rest, by analogy) | — |
| Confirm needs link **and** password; signing up again replaces an unverified account; unverified accounts pruned after 7 days (anti pre-account-takeover) | A07, A06 | API2 | — | — |
| scrypt N=2^15, r=8, p=3 (32 MiB), self-describing format, `timingSafeEqual` | A04 | — | 3.1.1.2 | — |
| Default-deny `/api/auth/*`; explicit sign-up body; narrow session helper output | A01, A02 | API3, API5, API8, API9 | — | — |
| Length caps before hashing; HIBP timeout and size cap; scrypt `maxmem`; per-recipient email cap | A06 | API4, API6 | — | — |
| HIBP: fixed URL, k-anonymity (5 hex), padding, validated, no redirects | A08, A10 | API7, API10 | 3.1.1 | — |
| Email links from configured URLs only; no user text in emails | A02, A05 | API8 | — | — |
| Sessions: 24 h / 7 d idle / 30 d absolute; fresh window 10 min; revoke on sign-out; new token and previous session revoked at sign-in; Secure/HttpOnly/SameSite=Lax cookies; no PII in cookies (cookie cache off) | A07 | API2 | 2.1.3, 5.1, 5.2 | Step-up for high-impact actions |
| Origin check, SameSite=Lax, CSP `form-action`, POST-only; GET `/verify-email` never touches the database | A01, A02 | API8 | 5.1 (CSRF) | — |
| Structured events with no PII, secrets or tokens; Better Auth logs redacted | A09 | API2 | — | Monitor brute force and spraying |
| Fail closed on throttle/database errors and on missing email transport; explicit HIBP fallback; generic errors | A10 | — | — | — |
| No new dependencies; vendored list pinned with source, licence and SHA-256 | A03 | — | — | — |

### Recorded deviation: 8-character minimum

NIST SP 800-63B-4 §3.1.1 requires at least 15 characters for passwords used as a single factor. Halden uses **8 code points** for usability and accessibility on a retail store: customers sign in occasionally, often on phones, and some use assistive technology. Compensating controls:
- the common (NCSC top-100k), breached (HIBP) and context blocklist, with the reason shown;
- per-IP and per-account throttling, plus the lock at 100 consecutive failures;
- email verification and short-lived, single-use links.

This follows NCSC's password-policy guidance (a minimum length plus a deny list and throttling, not long minimums or complexity). NCSC's Cyber Essentials also lists "at least 8 characters plus automatic deny-list blocking" as an option for organisational IT; **that wording has not yet been checked against the current official requirements document** (the PDF couldn't be read in this environment). NIST allows 8 for passwords used with a second factor, so customers who turn on the planned optional 2FA or passkeys meet NIST in full.

**Owner:** store owner. **Review:** when 2FA/passkeys ship, or if NCSC guidance changes.

### Session values

| Setting | Value |
|---|---|
| "Keep me signed in" off (default) | Browser-session cookie (no `Max-Age`), 24 h server session, no refresh |
| "Keep me signed in" on | `Max-Age` 7 days, sliding (`expiresIn` 7 d, `updateAge` 1 d) |
| Absolute timeout | 30 days from sign-in, enforced in `getCurrentUser()` (row deleted, `auth.session.absolute_expired` logged) |
| Fresh-session window | 10 min (`freshAge`) for future high-impact actions |
| Cookie | `HttpOnly`, `SameSite=Lax`, host-only, `Path=/`; production adds `Secure` and the `__Secure-` prefix. Cookie cache off |
| Fixation | New token at sign-in; the previous session row is deleted |

### Verification-token design

- Link: `/verify-email?token=<userId>.<secret>`, secret = 32 random bytes (base64url).
- Stored in `verification`: `identifier = email-verification:<userId>`, `value = SHA-256(secret)`, `expires_at = now + 24 h`. Issuing a new link replaces the old one in one statement.
- Consumed atomically (`DELETE … WHERE … AND expires_at > now() RETURNING`), so two parallel submits can't both succeed.
- **Lifetime 24 h:** email can be delayed and customers often open it later; the link alone grants nothing (the password is also required), is single-use, replaced by newer links and stored hashed. Unverified accounts are pruned after 7 days.
- GET only shows a form (link scanners and prefetchers can't use it up); POST confirms.

### Event catalogue

One JSON line per event on stdout (`src/lib/auth-log.ts`). Allowed fields: `event`, `at`, `ip`, `account` (HMAC of the email), `userId`, `flow`, `reason`, `scope`, `template`, `code`, `count`. **Never logged:** passwords, plain-text emails, names, tokens, cookies, raw error objects. `ip` is personal data: give the log drain a retention period (90 days suggested). The development-only `[dev-email]` console line is the one deliberate exception and refuses to run outside development.

`auth.sign_up.created`, `auth.sign_up.existing_email`, `auth.sign_up.replaced_unverified`, `auth.sign_up.rejected` (`invalid_input` | `common_password` | `breached_password` | `context_password` | `honeypot`), `auth.sign_up.unavailable`, `auth.verification.issued`, `auth.verification.confirmed`, `auth.verification.failed` (`invalid_or_expired` | `wrong_password`), `auth.verification.resend_requested`, `auth.sign_in.success`, `auth.sign_in.failure` (`invalid_credentials` | `invalid_input`), `auth.sign_in.unverified`, `auth.sign_in.locked`, `auth.rate_limited`, `auth.sign_out`, `auth.session.absolute_expired`, `auth.email.sent`, `auth.email.failed`, `auth.email.suppressed`, `auth.breach_check.unavailable`, `auth.unverified_pruned`, `auth.error`, `auth.library` (Better Auth's own warnings, redacted).

### Runbook: unlock an account (until password reset exists)

An account locks after 100 consecutive failed passwords (NIST 3.2.2). Locked rows never expire.
1. Confirm the request comes from the account owner through client services (not just the email address).
2. Compute the key in a trusted shell with the app's secret loaded: `signin:fail:<HMAC>`, where the HMAC is `keyedRef("throttle", <normalised email>)` from `src/lib/auth-keys.ts`.
3. As the owner role: `DELETE FROM auth_throttle WHERE key = 'signin:fail:<HMAC>';`
4. Note the unlock (date, who asked, who did it) outside the database.

### Open items

- **Optional customer 2FA and passkeys** (OWASP A07; NIST: 8-character passwords comply with MFA; NCSC). Better Auth `twoFactor` and passkey plugins.
- **Mandatory admin 2FA** as soon as any admin or staff role exists (NIST AAL2+, NCSC).
- **A real email provider** (Brevo or Resend) plus SPF, DKIM and DMARC. **Blocks production:** without it, sign-up and resend fail closed (verified).
- **Password reset.** Needed to unlock accounts properly (NIST 3.2.2) and to force a change after compromise. Until then: the runbook above.
- **Forced change for a breached password found at sign-in** (NIST 3.1.1). Needs a change-password UI.
- **Change-email flow:** verify the new address, notify the old one. Better Auth's endpoint is closed.
- **Alerting** (A09:2025) on the log drain: any `sign_in.locked`; more than 50 `sign_in.failure` per 5 min; `rate_limited` spikes; `email.failed` / `email.suppressed` spikes; `breach_check.unavailable`. Plus log retention and integrity.
- **Bot challenge** for sign-up, sign-in and resend (API6; NIST 3.2.2 optional). Needs a CSP review.
- **Lockout denial of service:** an attacker with many IPs can lock a known email after at least ~2.5 h of attempts. Properly fixed by password reset.
- **Password pepper** (NIST SHOULD). Needs separate key storage and a rotation plan.
- **`__Host-` cookie prefix** (NIST SHOULD). Not supported in Better Auth 1.7; the cookie is already host-only with `Path=/`.
- **Session list and "sign out everywhere".**
- **128-character maximum** (NCSC says avoid maximums). Deliberate cap on hashing cost (API4), well above NIST's 64.
- **Verification tokens in access logs** (the token is a query parameter; seen in Next's dev request log). Mitigated: single-use, 24 h, stored hashed, useless without the password.
- **No-JS feedback in production** (found in Phase 4): with JavaScript off, auth forms still POST and act correctly (sign-in success redirects), but the response is the prerendered page, so error and "check your email" messages aren't shown. With JS they are. Fixing it means rendering the auth pages at request time; decide when convenient.
- **App role grant on `auth_throttle`:** see [`database-roles.md`](./database-roles.md); not yet confirmed applied.
- **Cyber Essentials wording** for the 8-character deviation: confirm against the current official requirements document.
