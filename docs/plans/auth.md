# Plan: email + password sign-up, sign-in, sign-out and email verification (standards-checked)

## Context

Better Auth 1.7.23 is installed, but email and password sign-in is `enabled: false`, there are no auth pages, and the header's account icon links to `/account`, which doesn't exist.

This plan adds:
- **sign-up**, **email verification**, **sign-in** and **sign-out**, all as Server Action forms;
- the signed-in state in the header.

Out of scope: OAuth, password reset and email providers. Email goes through a `sendEmail()` interface; in development it writes links to the server console.

The plan has been checked, for this scope, against:
- **OWASP Top 10:2025**
- **OWASP API Security Top 10:2023**
- **NIST SP 800-63B-4** (final, July 2025)
- **NCSC** "Password policy: updating your approach"
- **NCSC** "Authentication methods: choosing the right type" (v2.0, 2025)

## What the standards review changed (summary)

| Finding | Source | Change |
|---|---|---|
| Blocklist of common, breached and context-specific passwords, with the reason given and guidance offered | NIST 3.1.1 (SHALL), NCSC deny list, OWASP A07 | Local NCSC top-100k list, plus HIBP, plus context words |
| **Minimum length** | NIST 3.1.1: 15 for single-factor | **8 code points, a deliberate deviation** (see below). Compensated by the blocklist, HIBP and throttling, and in line with NCSC |
| A definite overall session timeout, at most 30 days at AAL1 | NIST 2.1.3, 5.2 | Absolute 30-day cap enforced in `getCurrentUser()` |
| At most 100 consecutive failures, then disable the password; throttling preferred | NIST 3.2.2, NCSC | Per-account throttle, plus a lock at 100. New `auth_throttle` table |
| NFC normalization; store scheme and cost; cost "as high as practical" | NIST 3.1.1, 3.1.1.2 | Custom scrypt with N=2^16, r=8, p=2 and a self-describing format. Better Auth's default is about 4× below OWASP's minimum |
| Better Auth logs the plain-text email on a duplicate sign-up (`sign-up.mjs:194`), and Drizzle errors carry query parameters | OWASP A09 | Redacting Better Auth logger, plus allowlisted structured events |
| Unused HTTP endpoints; sign-up accepts arbitrary extra fields | API9, API3 | `/api/auth/*` is default-deny (only `GET /ok`); sign-up body is an explicit allowlist; `auth-client.ts` deleted |
| Bearer sessions SHOULD NOT outlive a browser restart | NIST 5.1 | "Keep me signed in" **off by default** |
| Better Auth's verification tokens are **stateless 1 h JWTs**. Not single-use: a replay succeeds (`email-verification.mjs:279`), and older links stay valid after a resend | user requirement, OWASP A07 | Own tokens: random, hashed in `verification`, consumed atomically, replaced when a new one is issued |
| A link alone activating an account allows **pre-account-takeover**: an attacker registers the victim's email, then the victim clicks the attacker's link | OWASP A07 / A06 | Confirming requires the link **and** the password. Signing up again over an unverified account replaces it. Unverified accounts are pruned |

## Design

### Entry points (API9, API3, API5)
- `src/app/api/auth/[...all]/route.ts` wraps `toNextJsHandler(auth)` with an allowlist: only `GET /api/auth/ok`. Everything else returns 404, including Better Auth's own `/verify-email` and `/send-verification-email`.
- All flows are Server Actions that call `auth.api.*` in-process. `nextCookies()` stays last in `plugins`.
- Delete `src/lib/auth-client.ts`, which has no importers.
- CSRF: Server Actions are POST-only and check Origin against Host; cookies are `SameSite=Lax`; the CSP has `form-action 'self'`.

### Password policy (`src/lib/validation.ts`, `src/lib/password-policy.ts`)
- **Length: 8 to 128 code points, counted after NFC normalization.** Raw input is capped at 1024 UTF-16 units before any work. No composition rules, hints, KBA or expiry.
- **Blocklist at sign-up.** A failure returns a specific reason, as NIST requires. These reasons don't reveal whether an account exists.
  1. **Local list:** NCSC's top-100k (from HIBP, vendored from SecLists as `100k-most-used-passwords-NCSC.txt`), stored in `src/lib/data/common-passwords.txt`. The file header records the source URL, licence (checked when building) and SHA-256.
     - Matching ignores case, repeats and trailing digits or symbols, so derivatives like `password123!` and `passwordpassword` are caught.
     - It loads once through `fs`, and `outputFileTracingIncludes` ships it.
  2. **Context checks:**
     - the store name, the email, the email's local part and the user's name;
     - fewer than 4 distinct characters;
     - alphabetic, numeric or keyboard runs.
  3. **HIBP Pwned Passwords** (free, no key), sending only the first 5 characters of the password's SHA-1 hash:
     - URL `https://api.pwnedpasswords.com/range/<5 hex>`, with `Add-Padding: true` and a generic User-Agent;
     - 3 s timeout, `redirect: "error"`, 256 KB cap;
     - each line must match `^[0-9A-F]{35}:\d+$`;
     - if HIBP is unavailable, the local and context checks still apply and `auth.breach_check.unavailable` is logged (A10).
- **UI:**
  - paste allowed;
  - `autoComplete="new-password"` or `"current-password"`;
  - a show/hide toggle;
  - the hint *"Use at least 8 characters. Three random words make a strong, memorable password."*
- **Storage:**
  - `emailAndPassword.password.{hash, verify}` uses `node:crypto` scrypt with N=2^16, r=8, p=2, a 16-byte salt, a 64-byte key and an explicit `maxmem`;
  - format: `$scrypt$v=1$N=65536,r=8,p=2$<salt>$<key>`;
  - NFC is applied in both hash and verify, and comparison uses `timingSafeEqual`.

  Verification measures the time per hash; the fallback is N=2^15, r=8, p=3 if a hash takes more than about 400 ms.
- **Better Auth settings:** `minPasswordLength: 8`, `maxPasswordLength: 256`. Better Auth counts UTF-16 units, which leaves headroom; our code-point check is the one that applies.

**Recorded deviation (`security-review.md`).** NIST 800-63B-4 §3.1.1 requires at least 15 characters for single-factor passwords. We use 8 for usability and accessibility on a retail store: customers sign in occasionally, often on phones, and some use assistive technology. The risk is offset by:
- the common, breached and context blocklist;
- HIBP;
- per-IP and per-account throttling, plus the 100-failure lock.

This matches NCSC's password-policy guidance, which asks for a minimum length plus a deny list and throttling, not long minimums or complexity. It also matches the NCSC Cyber Essentials option of "at least 8 characters plus automatic deny-list blocking". That option is aimed at organisational IT, and I'll confirm its wording against the official requirements document when writing the review. NIST already allows 8 for passwords used with MFA, so customers who later turn on optional 2FA or passkeys will meet NIST in full.

### Email sending (`src/lib/email/`)
- `types.ts`:
  - `EmailMessage { to; template: "verify-email" | "existing-account"; subject; text; html }`
  - `EmailTransport { name; send(msg): Promise<void> }`
- `index.ts`, `sendEmail(msg)`:
  1. picks the transport;
  2. applies a **per-recipient cap of 5 auth emails per hour** (a throttle key on the recipient's HMAC). Above the cap the email is silently skipped and `auth.email.suppressed` is logged;
  3. logs `auth.email.sent` or `auth.email.failed` with the recipient's HMAC and the template, never the address.
- `transports/dev-console.ts`: works **only when `NODE_ENV === "development"`**. It prints `[dev-email] to=… subject=… link=…` to the **server console** and never to an HTTP response or the UI. It refuses to run in any other environment.
- `transports/index.ts`, `getTransport()`, is **the single place to add a real provider**. A comment block describes how:
  - implement `EmailTransport` with `fetch` to the provider's HTTPS API (Brevo or Resend free tier), reading `EMAIL_PROVIDER`, `EMAIL_API_KEY` and `EMAIL_FROM`;
  - set up SPF, DKIM and DMARC on the sending domain.

  No provider code, no keys. `.env.example` gets only commented placeholder names with no values.
- `emailConfigured()`: in production with no transport, sign-up and resend fail closed for this feature only. They show *"Account creation is temporarily unavailable"* and log it. The rest of the site keeps working (A10).
- `templates.ts`: fixed copy in plain text plus minimal HTML. Emails contain **no user-supplied text**: no name, so no content injection. Links are built only from the configured `BETTER_AUTH_URL` / `NEXT_PUBLIC_APP_URL`, **never from request headers**, so a forged Host header can't redirect them (A05, A02). No tracking pixels.
- `advanced.backgroundTasks.handler` is set to Next's `after()`, so every email send runs after the response. That keeps response time independent of whether an email was sent.

### Email verification
**Better Auth settings:**
- `requireEmailVerification: true`, `autoSignIn: false`
- `emailVerification`: `sendOnSignUp: true`, `sendOnSignIn: false`, `autoSignInAfterVerification: false`
- `sendVerificationEmail` **ignores Better Auth's JWT `url` and `token`** and calls our `issueVerificationLink(user)`. Better Auth's `/verify-email` endpoint is unreachable anyway.

**Tokens** (`src/lib/email-verification.ts`):
- **Secret:** 32 random bytes in base64url (256 bits). The link is `/verify-email?token=<userId>.<secret>`.
- **Storage:** the existing `verification` table:
  - `identifier`: `email-verification:<userId>` (indexed);
  - `value`: **SHA-256 of the secret**, so a database leak exposes no usable link;
  - `expiresAt`: now + 24 h.
- **One live link per user.** Issuing a new link deletes the old one and inserts the new one in a single SQL statement (`WITH … DELETE … INSERT`), so a resend replaces the previous link.
- **Single-use.** Consuming is one atomic statement: `DELETE … WHERE identifier=$1 AND value=$2 AND expires_at > now() RETURNING id`. Concurrent double submits can't both succeed.

**Lifetime: 24 hours.** Why:
- Delivery can be delayed, and customers often open the email hours later or the next day. A 1-hour link (Better Auth's default) would cause many failed attempts and resends.
- The link alone grants very little: confirming also needs the account password, and doesn't sign anyone in without it.
- It's single-use, replaced by any newer link, and stored only as a hash.

24 hours is the usual window for consumer email confirmation. Unverified accounts are **pruned after 7 days**, opportunistically on about 1% of sign-ups, which limits the pre-takeover window and keeps no unneeded data.

**The confirm step requires both the link and the password** (`/verify-email` page and `confirmEmail` action):
- **GET** shows a "Confirm your email address" form: a password field and a hidden token. GET never touches the database, so email link scanners and prefetchers can't use up the token. The token format is checked before it goes into the hidden field.
- **POST** (`confirmEmail` action):
  1. rate limit: 10 per 15 min per IP;
  2. validate the token format and the password;
  3. load the user, who must still be unverified, and check the password with our verify function. A wrong password counts toward that account's **consecutive-failure counter**, which feeds the NIST lock;
  4. consume the token atomically and set `emailVerified = true`;
  5. call `auth.api.signInEmail`, which creates the session, then `redirect("/")`.

  A wrong, expired or used link gives *"This link is invalid or has expired."* plus the resend form.
- `/verify-email` sends these headers (set in `next.config.ts` `headers()`): `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Robots-Tag: noindex`.

**Resend** (`resendVerification` action, on `/verify-email` with no token, linked from the sign-up and sign-in messages):
- rate limits: **5 per hour per IP** and **3 per hour per address** (address HMAC);
- validates the email;
- **always returns** *"If an account with this address still needs confirming, we've sent a new link."*;
- the lookup and send run in `after()`: only an existing **unverified** user gets a new link, which replaces the old one;
- a ~1 s response floor;
- the per-recipient cap prevents email bombing (API6).

### Sign-up (`signUp` action)
1. **Rate limits:** in-memory `rateLimit()` first, then the database: **5 per hour per IP** and **3 per hour per address**. They apply whether or not the account exists.
2. **Honeypot:** if filled, return the generic response.
3. **Validation:** `parseEmail`, `parseName`, `parseNewPassword`, then the blocklist.
4. **Feature check:** if `emailConfigured()` is false, sign-up fails closed with the "unavailable" message.
5. **Existing unverified account with this email: delete it** (cascades to `account` and `session`, and removes its verification row), then continue as a new sign-up. Whoever controls the inbox and knows the most recent password is the only one who can activate the account. An attacker's pre-registration is replaced, and their link stops working.
6. Call `auth.api.signUpEmail({ body: { name, email, password }, headers })`. The body is an explicit allowlist (API3).
   - **New email:** Better Auth calls `sendVerificationEmail`, which issues our link.
   - **Verified duplicate:** Better Auth returns its generic response and hashes the password to even out timing (`sign-up.mjs:155,200`). `onExistingUserSignUp` sends an **"existing account" notice** to the owner: *"Someone tried to create an account with this address. If it was you, sign in. If you've forgotten your password, contact client services."*
7. Every path returns the same response, *"Check your email. If this address can be used for a new account, we've sent a link to confirm it."*, plus a resend link. With the ~1 s floor and all emails sent in `after()`, timing matches across new, unverified-replaced and verified-duplicate.

### Sign-in (`signIn` action)
1. **Rate limits:** in memory, then the database: **10 per 5 min per IP**, **10 per 15 min per account** (email HMAC, whether or not the account exists).
2. **Lock:** refuse if the consecutive-failure counter is 100 or more.
3. **Validation:** a malformed email or a password outside 1 to 128 code points gives the same generic failure.
4. If a session cookie is present, revoke it. Then call `auth.api.signInEmail({ body: { email, password, rememberMe }, headers })`.
5. Results:
   - **Success:** clear the failure counter, then `redirect("/")`, called outside the `try`.
   - **`INVALID_EMAIL_OR_PASSWORD`:** increment the counter.
   - **`EMAIL_NOT_VERIFIED`:** the password was correct, so clear the counter, and in `after()` issue a fresh link, subject to the per-recipient cap.
6. Both failure kinds get **the same message**, so a sign-up followed by a sign-in can't be used to find out whether an address was free:
   > *"We couldn't sign you in. Check your email and password. If you've just created an account, confirm your email address first using the link we sent."*

   The message includes a "Resend confirmation email" link.
7. Rate-limited and locked attempts get *"Too many attempts. Please try again later or contact client services."*, which doesn't depend on whether the account exists.

### Sign-out (`signOut` action)
`auth.api.signOut({ headers })` deletes the session row and clears the cookies (NIST 5.1). If there's no session, it does nothing. Then `redirect("/")`.

### Sessions: values and reasoning (password-only = AAL1)

| Setting | Value | Why |
|---|---|---|
| Default ("Keep me signed in" off) | Browser-session cookie, **24 h** server session, no refresh | Better Auth's `dontRememberMe` (`internal-adapter.mjs:300`, `session.mjs:172`). Meets NIST 5.1 (SHOULD NOT persist across a restart) by default, and suits shared computers |
| Inactivity timeout ("Keep me signed in" on) | **7 days**, sliding (`expiresIn` 7 d, `updateAge` 1 d) | Optional at AAL1. OWASP A07 asks for idle invalidation. Balances retail convenience against abandoned sessions |
| Overall (absolute) timeout | **30 days** from sign-in, checked against `session.createdAt` in `getCurrentUser()`. An expired row is deleted and logged | NIST 2.1.3: SHALL establish one, SHOULD be at most 30 days at AAL1. Better Auth has no absolute cap, and because of the default-deny route every session read goes through this helper |
| Fresh-session window | **10 min** (`freshAge`) | Future high-impact actions need a recent sign-in. NCSC's customer guidance asks for step-up on high-impact actions |
| Token | 32 characters from `[A-Za-z0-9]`, about 190 bits | NIST 5.1 requires at least 64 bits |
| Cookie | HttpOnly, SameSite=Lax, host-only, `Path=/`. In production also `Secure` with `__Secure-`. **Cookie cache off** | NIST 5.1: no cleartext personal data in cookies |
| Session fixation | A new token at sign-in, and the previous session is revoked | OWASP A07 |
| Unverified users | No session can exist for them | Better Auth enforces this at sign-in (`sign-in.mjs:33`) |

### Throttle storage: new table `auth_throttle`
Better Auth deletes `rate_limit` rows older than 300 s (`rate-limiter/index.mjs:174`), so that table can't hold hour-long windows or locks.

| Column | Type | Notes |
|---|---|---|
| `key` | `text`, primary key | |
| `count` | `integer`, not null | |
| `window_start` | `timestamptz`, not null | |
| `expires_at` | `timestamptz`, null means never | indexed |

- `consumeThrottle(key, max, windowSec)` is one atomic `INSERT … ON CONFLICT DO UPDATE … RETURNING count`.
- **Keys:** `signin:ip:`, `signin:acct:`, `signin:fail:`, `signup:ip:`, `signup:acct:`, `verify:ip:`, `resend:ip:`, `resend:acct:` and `email:rcpt:`. Each is followed by an **HMAC-SHA256**, with the key derived from `BETTER_AUTH_SECRET` by HKDF. No raw emails or IPs are stored.
- **Failure counters:**
  - expire 30 days after the last failure, **unless locked** (count of 100 or more);
  - locked rows never expire. Until password reset exists, an admin clears them; the runbook goes in `security-review.md`.
- Expired rows are swept on about 1% of calls.
- A database error **fails closed** with a generic error, and is logged.

### Auth event logging (OWASP A09:2025, NCSC monitoring)
`src/lib/auth-log.ts`, `logAuthEvent(event, fields)`, writes one JSON line to stdout.

**Allowed fields:** `event`, `at`, `ip`, `account`, `userId`, `flow`, `reason`, `scope`, `template`.
- `account` is an HMAC of the email.
- `ip` is the trusted IP, which is personal data: set a retention period on the log drain, 90 days suggested.
- `reason`, `scope` and `template` are enum codes.

**Never logged:** passwords, plain-text emails, names, tokens or verification secrets, cookies, or raw error objects. JSON encoding prevents log injection. The dev-console email transport is the one deliberate exception: it is development-only, writes to the console, and is not an audit event.

**Events:**

| Event | Notes |
|---|---|
| `auth.sign_up.created` | Logged from `databaseHooks.user.create.after` |
| `auth.sign_up.existing_email` | |
| `auth.sign_up.replaced_unverified` | |
| `auth.sign_up.rejected` | `reason`: `invalid_input` \| `common_password` \| `breached_password` \| `context_password` \| `honeypot` |
| `auth.sign_up.unavailable` | |
| `auth.verification.issued` | |
| `auth.verification.confirmed` | |
| `auth.verification.failed` | `reason`: `invalid_or_expired` \| `wrong_password` |
| `auth.verification.resend_requested` | |
| `auth.sign_in.success` | |
| `auth.sign_in.failure` | `reason`: `invalid_credentials` \| `invalid_input` |
| `auth.sign_in.unverified` | |
| `auth.sign_in.locked` | |
| `auth.rate_limited` | |
| `auth.sign_out` | |
| `auth.session.absolute_expired` | |
| `auth.email.sent` / `auth.email.failed` / `auth.email.suppressed` | |
| `auth.breach_check.unavailable` | |
| `auth.unverified_pruned` | carries a count |
| `auth.error` | |

Better Auth's own logger is set to `level: "warn"` and routed through a redactor that keeps only the message (emails masked) and `error.name` or `code`.

### Header and pages (UI, using the build-ui checklist)
**Header slots.** `SiteHeader` (a client component) gets slot props `account` and `mobileAccount`. `layout.tsx` fills each with `<Suspense fallback={signed-out placeholder}>` around a server component that calls `getCurrentUser()`. That helper is memoized per request with `react/cache` and returns only `{ name, email }`.
- **Signed out:**
  - desktop: a `link-nav` "Sign in";
  - drawer: "Sign in" and "Create account" links.
- **Signed in:** a `btn-icon` `UserIcon` with `popoverTarget` opens a native `popover` panel fixed under the header:
  - styling: `bg-paper border border-line`;
  - content: name, email, a `divider`, and a "Sign out" form (`btn btn-secondary btn-sm btn-block`).

  The popover works without JavaScript and gives Esc, light dismiss and focus return. The drawer shows the name and "Sign out", and it closes when a link inside it is clicked.

**Pages:** `/sign-in`, `/sign-up` and `/verify-email`:
- `container-narrow`, `heading-page`, `noindex`;
- `field` inputs with visible labels, `autoComplete`, the show-password toggle and the hint;
- errors shown with `text-danger` and `role="alert"`, with `aria-invalid` on the field;
- a "Keep me signed in" checkbox on sign-in;
- a honeypot on sign-up.

Responses never echo input back. The email field keeps its value in client state, and the password field is cleared.

## Files

**Changed**
- `src/lib/auth.ts`
  - `emailAndPassword`: `enabled: true`, `requireEmailVerification: true`, `autoSignIn: false`, `minPasswordLength: 8`, `maxPasswordLength: 256`, custom `password` functions, `onExistingUserSignUp`;
  - `emailVerification` block;
  - `databaseHooks.user.create.after`;
  - redacting `logger`;
  - `advanced.backgroundTasks.handler: after`;
  - make sure `npm run auth:generate` still loads it.
- `src/app/api/auth/[...all]/route.ts`: the default-deny allowlist.
- `src/lib/validation.ts`: `parseName`, `parseNewPassword`, `parseSignInPassword`, `parseVerificationToken`.
- `src/components/site-header.tsx`: slots, removing the `/account` link, and drawer close on link click.
- `src/app/layout.tsx`: the 2 Suspense session slots.
- `src/db/index.ts` and `drizzle.config.ts`: register `security-schema.ts`.
- `next.config.ts`:
  - `outputFileTracingIncludes` for the blocklist;
  - headers for `/verify-email`.
- `eslint.config.mjs`: `src/components/**` may not import `@/lib/session`, `throttle`, `password-policy`, `password-hash`, `auth-log`, `auth-keys`, `email`, `email/*` or `email-verification`.
- `.env.example`: commented-out `EMAIL_PROVIDER`, `EMAIL_FROM` and `EMAIL_API_KEY` names with no values, plus a note pointing to `src/lib/email/transports/index.ts`.
- `docs/security/database-roles.md`: grant `SELECT, INSERT, UPDATE, DELETE ON auth_throttle`.
- `docs/security/security-review.md`:
  - re-key the OWASP table to the 2025 IDs and add the API 2023 table;
  - new **Authentication** section: the control mapping, session values, verification-token design and lifetime, the event catalogue, the unlock runbook, and the **8-character deviation record**;
  - **Open items**;
  - update row 20.
- `CLAUDE.md` security rules. New lines:
  - *"Check every new feature against OWASP Top 10:2025, OWASP API Security Top 10:2023, NIST SP 800-63B and NCSC guidance, and update `docs/security/security-review.md`."*
  - *"`/api/auth/*` is default-deny (allowlist in its route handler). Auth flows are Server Actions calling `auth.api.*`."*
  - *"Read sessions only through `src/lib/session.ts`, which enforces the 30-day absolute timeout."*
  - *"Log auth events only with `logAuthEvent`. Never log passwords, plain-text emails, tokens or raw error objects."*
  - *"Auth throttles live in `auth_throttle`, not Better Auth's `rate_limit`."*
  - *"Send email only through `sendEmail()` (`src/lib/email`). Build links from configured URLs, never request headers, and put no user-supplied text in emails."*

**New**
- `src/app/actions/auth.ts`: `signUp`, `signIn`, `signOut`, `confirmEmail` and `resendVerification`.
- `src/lib/session.ts`: `getCurrentUser()` with the absolute timeout.
- `src/lib/throttle.ts`: throttle, failure counter and lock helpers.
- `src/lib/password-hash.ts`: scrypt with NFC.
- `src/lib/password-policy.ts`: the blocklist, context checks and HIBP.
- `src/lib/data/common-passwords.txt`.
- `src/lib/auth-log.ts`: events and the Better Auth logger adapter.
- `src/lib/auth-keys.ts`: HKDF-derived HMAC keys.
- `src/lib/email-verification.ts`: issue, consume, and prune unverified accounts.
- `src/lib/email/`:
  - `types.ts`, `index.ts`, `templates.ts`;
  - `transports/index.ts`, the provider plug-in point;
  - `transports/dev-console.ts`.
- `src/db/security-schema.ts`, and `drizzle/0002_auth_throttle.sql` plus its meta, generated.
- `src/app/sign-in/page.tsx`, `src/app/sign-up/page.tsx` and `src/app/verify-email/page.tsx`.
- `src/components/auth/`:
  - `sign-in-form.tsx`, `sign-up-form.tsx`;
  - `confirm-email-form.tsx`, `resend-verification-form.tsx`;
  - `password-field.tsx`, `account-menu.tsx`.

**Deleted:** `src/lib/auth-client.ts`.

**Reused:** `clientIp()`/`trustedIpHeaders()`, `rateLimit()`, `parseEmail`/`MAX_EMAIL_LENGTH`, `validateAuthSecrets`, the newsletter honeypot and state pattern, `UserIcon`, `site.name`, and the `globals.css` utilities. No new npm dependencies.

## Schema changes
- **New table `auth_throttle`** in a new `src/db/security-schema.ts`. App tables can't go in `schema.ts`, which the generator overwrites. Migration `0002_auth_throttle`, plus a grant for the app role.
- **Better Auth tables: no change.**
  - Verification tokens use the existing `verification` table and its `identifier` index.
  - `user.email_verified` already exists.
  - The custom hash changes only the format of the value stored in `account.password` (text). No users exist yet.

## Control mapping (goes into security-review.md)

| Control | OWASP 2025 | API 2023 | NIST 800-63B-4 | NCSC |
|---|---|---|---|---|
| 8–128 code points (**deviation**), NFC, no composition rules, paste and password managers allowed, show toggle, no hints or expiry | A07 | API2 | 3.1.1 (deviation: 15 for single-factor) | Minimum length + deny list, no complexity, managers and paste, no expiry |
| Common, breached and context blocklist with a stated reason and guidance | A07 | API2 | 3.1.1 | Deny list |
| Per-IP and per-account throttling, lock at 100, reset on success | A07, A06 | API2, API4, API6 | 3.2.2 | Throttling preferred |
| Same responses on sign-up, sign-in and resend; timing floor; sends in `after()` | A07, A06 | API2 | — | — |
| Email verification required before sign-in | A07 | API2, API6 | — | — |
| Verification token: 256-bit, stored hashed, 24 h, single-use (atomic), replaced by newer links | A07, A04 | API2 | 3.1.1.2 (hash secrets at rest, by analogy) | — |
| Confirm needs link and password; re-sign-up replaces unverified accounts; unverified accounts pruned (anti pre-takeover) | A07, A06 | API2 | — | — |
| scrypt (64 MiB) with self-describing parameters | A04 | — | 3.1.1.2 | — |
| Default-deny `/api/auth/*`; explicit sign-up body; narrow DAL output | A01, A02 | API3, API5, API8, API9 | — | — |
| Length caps before hashing; HIBP timeout and cap; scrypt `maxmem`; per-recipient email cap | A06 | API4, API6 | — | — |
| HIBP: fixed URL, k-anonymity, validated, no redirects | A08, A10 | API7, API10 | 3.1.1 | — |
| Email links built from configured URLs only; no user text in emails | A05, A02 | API8 | — | — |
| Sessions: 24 h / 7 d idle / 30 d absolute; fresh window 10 min; revoke on sign-out; new token at sign-in; secure cookies; no PII in cookies | A07 | API2 | 2.1.3, 5.1, 5.2 | Step-up for high-impact actions |
| Origin check, SameSite=Lax, CSP `form-action`, POST-only; GET `/verify-email` doesn't change anything | A01, A02 | API8 | 5.1 (CSRF) | — |
| Structured events with no PII, secrets or tokens; Better Auth logs redacted | A09 | API2 | — | Monitor brute force and spraying |
| Fail closed on throttle or database errors and on missing email transport; explicit HIBP fallback; generic errors | A10 | — | — | — |
| No new dependencies; vendored list pinned with source, licence and SHA-256 | A03 | — | — | — |

## Still open (recorded in security-review.md)
- **Optional customer 2FA and passkeys.** OWASP A07; NIST (8-character passwords are compliant with MFA); NCSC ("adding any" second factor significantly increases security). Better Auth has `twoFactor` and passkey plugins.
- **Mandatory admin 2FA**, required as soon as any admin or staff role exists (NIST AAL2+, NCSC).
- **A real email provider** (Brevo or Resend) plus SPF, DKIM and DMARC. **This blocks production:** without it, sign-up and resend fail closed.
- **Password reset.** Needed to unlock locked accounts (NIST 3.2.2) and to force a change after compromise. Until then, unlocking is a manual runbook step.
- **Forced change for a breached password found at sign-in** (NIST 3.1.1). Needs a change-password UI.
- **Change-email flow.** It must verify the new address and notify the old one. Not built; Better Auth's endpoint is closed.
- **Alerting** (A09:2025). Suggested log-drain rules:
  - any `sign_in.locked`;
  - more than 50 `sign_in.failure` per 5 min;
  - `rate_limited` spikes;
  - `email.failed` or `email.suppressed` spikes;
  - `breach_check.unavailable`.

  Also log retention and integrity.
- **Bot challenge** for sign-up, sign-in and resend (API6, NIST 3.2.2 optional). Needs a CSP review.
- **Lockout denial of service.** An attacker with many IPs can lock a known email after at least 2.5 h of attempts. Fixed properly by password reset.
- **Password pepper** (NIST SHOULD). Needs separate key storage and a rotation plan.
- **`__Host-` cookie prefix** (NIST SHOULD). Not supported in Better Auth 1.7. The cookie is already host-only with `Path=/`.
- **Session list and "sign out everywhere."**
- **128-character maximum** (NCSC says avoid maximums). A deliberate cap on hashing cost (API4), well above NIST's 64.
- **Verification tokens appear in host access logs** as a query parameter. Mitigated: single-use, 24 h, stored hashed, and useless without the password.

## Build phases (approved)
Step 0: save this full plan to `docs/plans/auth.md`.

Then build in 4 phases and **stop after each one** so it can be reviewed and committed. At the end of each phase, add or update a short **"Progress"** section at the bottom of `docs/plans/auth.md`, so a new session can pick up from there. It covers what's done, what's next, and anything that failed or was deferred, with the command output.

1. **Foundations.** Typecheck and lint must pass.
   - `src/db/security-schema.ts`, registered in `drizzle.config.ts` and `src/db/index.ts`, plus `drizzle/0002_auth_throttle.sql`.
   - `throttle.ts`, `password-hash.ts`, `password-policy.ts` with `data/common-passwords.txt`, and `auth-keys.ts`.
   - `auth-log.ts`, `session.ts`, `email/` (interface, templates, the dev-console transport and the provider plug-in point), and the `validation.ts` additions.
   - The ESLint restrictions for the new modules.
2. **Server side.**
   - The `auth.ts` config.
   - The `/api/auth` allowlist route, and deleting `auth-client.ts`.
   - `email-verification.ts`, and `src/app/actions/auth.ts` with `signUp`, `confirmEmail`, `resendVerification`, `signIn` and `signOut`.
   - The `next.config.ts` changes: tracing include and `/verify-email` headers.
   - Typecheck, lint and an `auth:generate` drift check.
3. **UI.**
   - The `/sign-in`, `/sign-up` and `/verify-email` pages and the `src/components/auth/*` forms.
   - The header account slots, the popover and the drawer changes in `layout.tsx` and `site-header.tsx`.
   - Typecheck, lint, and a visual check with the build-ui checklist.
4. **Docs and full verification.**
   - `security-review.md`, `database-roles.md`, `CLAUDE.md` and `.env.example`.
   - Then run the full verification list below and record the results in Progress.

## Verification
1. Run `npm run typecheck` and `npm run lint`. A probe component that imports `@/lib/session` or `@/lib/email` must fail lint.
2. Check the schema:
   - `npm run auth:generate`, then `git diff --exit-code src/db/schema.ts`: no drift, and the CLI still loads `auth.ts`.
   - `npm run db:generate` produces only `0002_auth_throttle`.
   - `npm run db:migrate` applies it.
   - Grant the app role access.
3. `npm run build` passes, with no Suspense or blocking-route errors.
4. **HTTP surface.** `GET /api/auth/ok` returns 200. Every other path returns **404**: the `sign-in` and `sign-up` email paths, `/sign-out`, `/get-session`, `/verify-email`, `/send-verification-email`, `/update-user` and `/change-password`.
5. **Password policy.** Strip the HTML constraints first.
   - 7 code points is rejected and 8 is accepted.
   - 128 emoji is accepted and 129 is rejected.
   - `password123!` is rejected as common.
   - A password derived from `Halden` or the email is rejected for context.
   - `correcthorsebatterystaple` is rejected as breached.
   - With the HIBP host blocked, the local checks still apply and the unavailable event is logged.
   - `account.password` starts with `$scrypt$v=1$N=65536,r=8,p=2$`; record the time per hash.
   - NFC: a password set with precomposed `é` signs in with the decomposed form.
6. **Verification flow**, with links taken from the `[dev-email]` server console line. They never appear in any response or in `logAuthEvent` output.
   - Signing up creates an unverified user and a `verification` row whose value is a hash.
   - Signing in before confirming gives the unified message, and a new link replaces the old one; the old link then fails.
   - `curl` GET on the link leaves the database unchanged.
   - Confirming with the wrong password fails and counts as a failure. The right password verifies and signs in.
   - Reusing the link fails, and so does an expired one (set `expires_at` in the past).
   - Two parallel POSTs: only one succeeds.
7. **Enumeration and pre-takeover.**
   - Sign-up for new, unverified-existing and verified-existing emails: identical markup and similar server times over 10 runs each. A verified duplicate gets the notice email.
   - Resend for unknown, verified and unverified addresses: identical responses, and only the unverified one gets a console email.
   - Sign-in with an unknown email, a wrong password, and as an unverified user with the correct password: identical message.
   - **Pre-takeover:** sign up X with P1, then X with P2. P1's link no longer works; P2's link with P2 activates the account; P1 can't sign in.
8. **Throttles.**
   - Per-account sign-in: the 11th attempt in 15 min is refused.
   - Lock: set the counter to 99, one more failure locks; the correct password is then refused; deleting the row clears it.
   - Resend and sign-up per-address limits.
   - Per-recipient email cap: the 6th email in an hour is suppressed and logged.
9. **Sessions.**
   - Box unchecked: no `Max-Age` on the cookie, about 24 h session. Box checked: 7 d.
   - Setting `created_at` to 31 days ago signs the user out and logs the event.
   - Sign-out deletes the row and the cookie.
   - The cookie is `HttpOnly` and `SameSite=Lax`.
10. **Production without a provider:** run `next start` with no transport. Sign-up and resend show "unavailable", and the rest of the site works. The dev-console transport refuses to run.
11. **Logs.** Search the server output, leaving out the `[dev-email]` lines, for the test email, the password, the token and the name: **0 matches**.
12. **UI**, at 375 px and 1440 px:
    - the header is transparent over the hero;
    - the drawer closes on a link click;
    - the popover works with the keyboard and Esc;
    - with JavaScript disabled, all flows still POST and the URL never contains form fields.

I'll report what passed and anything that didn't. Steps 5–9 can become `/test` suites once a test framework is chosen.

---

## Progress

### Phase 1: Foundations (done, 2026-12-12; awaiting review and commit)

**Done**
- `auth_throttle` table: `src/db/security-schema.ts`, registered in `drizzle.config.ts` and `src/db/index.ts`. Migration `drizzle/0002_auth_throttle.sql` and its meta generated. It contains only this table, which confirms no drift elsewhere. **Not applied yet** (no local database, see below).
- `src/lib/throttle.ts`:
  - `consumeThrottle(scope, subject | null)` with the rules from the plan, a shared bucket (×20) when there's no IP, and a ~1% sweep;
  - consecutive-failure helpers `isLocked`, `recordFailure` (locks at 100; locked rows never expire) and `clearFailures`.
- `src/lib/password-hash.ts`: scrypt with NFC, self-describing format, `timingSafeEqual`, and cost bounds on verify.
- `src/lib/password-policy.ts` with `src/lib/data/common-passwords.txt`:
  - the list: NCSC top-100k via SecLists, MIT, 97,745 entries, with the upstream SHA-256 and licence text in the file header;
  - variant matching, context words, trivial patterns;
  - HIBP range API (padding, 3 s timeout, 256 KB cap, line validation), falling back to the local checks and logging `auth.breach_check.unavailable`.
- `src/lib/auth-keys.ts`: HKDF-derived HMAC keys per purpose (`throttle`, `log`).
- `src/lib/auth-log.ts`:
  - `logAuthEvent`, an allowlist of typed fields; email becomes an `account` HMAC;
  - `errorCode()`;
  - `betterAuthLogger`: warn and above only, with emails and tokens redacted.
- `src/lib/session.ts`: `getCurrentUser()`, memoized per request, 30-day absolute timeout (deletes the row and logs), returns only `{ name, email }`.
- `src/lib/email/`:
  - `types.ts`;
  - `templates.ts`: fixed copy, links from config only, HTML-escaped;
  - `index.ts`: `sendEmail()`, which never throws, has a per-recipient cap of 5 per hour, and logs by HMAC; plus `emailConfigured()`;
  - `transports/index.ts`: the provider plug-in point, documented;
  - `transports/dev-console.ts`: development only.
- `src/lib/validation.ts`: `codePointLength`, `parseName`, `parseNewPassword` (8–128 code points), `parseCurrentPassword`, `parseCheckbox`, `parseVerificationToken`.
- `eslint.config.mjs`: `src/components/**` may not import the new auth modules.

**Changes from the plan text**
- **scrypt cost is N=2^15, r=8, p=3**, the plan's fallback, not N=2^16, r=8, p=2. Interleaved local medians: 2^15/8/3 about 287 ms, 2^16/8/2 about 399 ms (at the about-400 ms budget), and Better Auth's default about 103 ms. Stored format: `$scrypt$v=1$N=32768,r=8,p=3$…`. Step 5 of the verification list should expect this prefix.
- `parseSignInPassword` is named **`parseCurrentPassword`**, because sign-in and confirm-email both use it.
- The context rule removes every context word, then rejects if fewer than 6 characters are left. The first version let `Marsh-Quillon!` through for "Quillon Marsh".
- `password-hash.ts`, `auth-log.ts` and `auth-keys.ts` don't `import "server-only"`. `auth.ts` imports them, and the Better Auth CLI refuses that import. They are guarded by the ESLint rule instead. All other new modules import `server-only`. Phase 2: `auth.ts` should load `email-verification.ts` lazily, with a dynamic `import()` inside the callbacks, so the CLI never loads the server-only email and throttle modules.

**Checks run**
- `npm run typecheck`: pass. `npm run lint`: pass, 0 problems.
- Lint probe: a component importing `@/lib/session`, `@/lib/email`, `@/lib/password-hash` and `@/lib/email/transports/dev-console` fails with 4 `no-restricted-imports` errors. The probe file was then deleted.
- Scratch script (`tsx --conditions=react-server`), all pass:
  - hash format and round trip;
  - NFD input verifies against an NFC hash;
  - wrong password, garbage hash and absurd cost are all rejected;
  - 7 code points rejected, 8 accepted;
  - 128 emoji accepted, 129 rejected;
  - control characters and 5000-character input rejected;
  - name and bidi checks; token format;
  - HMAC references are stable, differ per purpose, and normalize email.
- Policy checks, all pass:
  - `password123!`, `passwordpassword`, `p@ssw0rd2024`, `aaaaaaaaaa`, `abcdefghij` and `qwertyuiop` are rejected as common;
  - `Halden2024!`, `quillonmarsh99` and `Marsh-Quillon!` are rejected for context;
  - `correcthorsebatterystaple` is rejected as breached (live HIBP);
  - `violet kettle orbit ninety` and `MyHaldenWardrobeIsLovely` are accepted.
- Logging: an `auth.sign_in.failure` event contains no email, only an `account` HMAC. A Better Auth warn line has its email and token redacted, and the info line is dropped.

**Not verified yet (needs a database)**
- The throttle SQL (`consumeThrottle`, `recordFailure`, `isLocked`, `clearFailures`) and `sendEmail`'s recipient cap: no `DATABASE_URL` locally.
- `getCurrentUser()`: needs Phase 2's `auth.ts` and a database.

**Blockers and notes for the next session**
- **There's no `.env.local`.** Before Phase 2's `npm run auth:generate` drift check and any runtime check, create it with:
  - `DATABASE_URL` (and optionally `DATABASE_URL_ADMIN`);
  - `BETTER_AUTH_SECRET` (`npx auth secret`);
  - `BETTER_AUTH_URL` and `NEXT_PUBLIC_APP_URL` (`http://localhost:3000`).

  Then run `npm run db:migrate`. The Better Auth CLI loads `auth.ts`, which imports `db`, and that throws without `DATABASE_URL`.
- **`.env.example` can't be read** because of a permission deny rule in this environment. Phase 4 has to edit it (commented `EMAIL_PROVIDER`, `EMAIL_FROM` and `EMAIL_API_KEY` names), so either allow that or make the edit by hand.

**Next: Phase 2 (server side)**
- `auth.ts` config:
  - `emailAndPassword` and `emailVerification`;
  - custom `password` hash and verify, the redacting `logger`, `backgroundTasks: after`;
  - `onExistingUserSignUp` and `databaseHooks`;
  - lazy import of email verification.
- The `/api/auth` allowlist route, and deleting `src/lib/auth-client.ts`.
- `src/lib/email-verification.ts`.
- `src/app/actions/auth.ts`.
- `next.config.ts`: tracing include for `src/lib/data/common-passwords.txt` and `/verify-email` headers.
- Typecheck, lint, and the `auth:generate` drift check (needs `.env.local`).

### Phase 2: Server side (done, 2026-12-12; awaiting review and commit)

**Done**
- `src/lib/auth.ts`:
  - `emailAndPassword`: `enabled`, `requireEmailVerification: true`, `autoSignIn: false`, min 8 and max 256 (UTF-16 units; our code-point check is the one that applies), custom scrypt `password.hash`/`verify`, and `onExistingUserSignUp` (logs, and emails the owner of a verified account);
  - `emailVerification`: `sendOnSignUp: true`, `sendOnSignIn: false`, `autoSignInAfterVerification: false`. `sendVerificationEmail` ignores Better Auth's JWT and calls our `issueVerificationLink`;
  - `databaseHooks.user.create.after` logging, `logger: betterAuthLogger`, `advanced.backgroundTasks.handler: after`;
  - the email and verification modules (which import `server-only`) are loaded with dynamic `import()` inside callbacks, so the CLI never loads them;
  - session values unchanged (7 d sliding, daily refresh, 10 min fresh window). Comments note that the cookie cache stays off and the 30-day cap lives in `session.ts`.
- `src/app/api/auth/[...all]/route.ts`: default-deny. Only `GET /api/auth/ok` reaches Better Auth; everything else is a 404 with `no-store`, matched on exact paths.
- `src/lib/auth-client.ts` deleted. Nothing imported it.
- `src/lib/email-verification.ts`:
  - `issueVerificationLink`: 256-bit secret, SHA-256 stored in `verification`, 24 h, replaces the previous link in one statement, never throws;
  - `sendExistingAccountNotice`, `resendVerificationFor` (only unverified accounts get a link);
  - `findPendingUser`, `isVerificationTokenValid`, `consumeVerificationToken` (atomic `DELETE … RETURNING`), `credentialHash`, `markEmailVerified`;
  - `deleteUnverifiedUser`, used when signing up over an unverified account; `maybePruneUnverified` (about 1%, more than 7 days old, plus expired links).
- `src/app/actions/auth.ts`, with `signUp`, `confirmEmail`, `resendVerification`, `signIn` and `signOut`, as designed:
  - in-memory gate, then database throttles; throttle errors fail closed;
  - honeypot; explicit sign-up body (API3);
  - the same answer on every path, with a 1 s floor for sign-up and resend; emails sent in `after()`;
  - confirm checks the link before the password, and wrong passwords count toward the lock;
  - unknown email, wrong password and an unconfirmed account all get "failed"; an unconfirmed account also gets a fresh link via `after()`;
  - the previous session is revoked after a successful sign-in;
  - `redirect` is always called outside `try`.
- `next.config.ts`:
  - `outputFileTracingIncludes` for `/sign-up` covers the blocklist file;
  - `/verify-email` gets `Referrer-Policy: no-referrer` and `X-Robots-Tag: noindex, nofollow`.

**Changes from the plan text**
- **No `Cache-Control: no-store` header for `/verify-email` in `next.config.ts`.** Next's docs say `next.config` can't set `Cache-Control` for pages; production overwrites it. The token-reading part of the page renders dynamically, which Next serves as non-cacheable. Check the response headers in Phase 4.
- Better Auth's built-in rate-limit rules were kept, not removed. They guard whatever the allowlist exposes, and a comment explains that Server Actions use `throttle.ts`.

**Checks run**
- `npm run typecheck`: pass. `npm run lint`: pass, 0 problems.
- **Drift check.** `auth generate --config src/lib/auth.ts --output src/db/schema.ts --yes` ran with a dummy, unreachable `DATABASE_URL`, because generation doesn't query the database.
  - The CLI loaded the new `auth.ts`, with `next/server` and the lazy imports.
  - The only diff was the hand-written 3-line header comment the generator drops. No table or column changes. The file was restored with `git checkout`.
  - `drizzle-kit generate`: "No schema changes, nothing to migrate".
- Runtime script (calls the route handler directly):
  - `APIError` `body.code` is `EMAIL_NOT_VERIFIED` / `INVALID_EMAIL_OR_PASSWORD`, as `signIn` expects;
  - `GET /ok` returns 200 `{"ok":true}`;
  - these GETs return 404: `/get-session`, `/verify-email?token=x`, `/ok/`, `//ok`, `/%6Fk`, `/list-sessions`;
  - these POSTs return 404 with `no-store`: `/sign-in/email`, `/sign-up/email`, `/sign-out`, `/send-verification-email`, `/update-user`, `/change-password`, `/ok`;
  - Better Auth's own warning ("Base URL is not set", expected without env) came out through the redacting logger as an `auth.library` JSON line.

**Not verified yet (needs a database, Phase 4)**
- Every flow end to end: the actions, throttle SQL, verification-token SQL, the lock, and pruning.
- Whether Better Auth's `runWithTransaction` works with the `neon-http` driver during sign-up. It has no interactive transactions; check the first real sign-up.

**Blockers and notes for the next session**
- **`.env.local` still isn't in the project root.** There's a `.env.local` in the parent folder (`Coding Practice/.env.local`, last modified 14 Nov). It wasn't read, used or moved. Next.js and `drizzle.config.ts` only load `.env.local` from the project root, and none of the variables are set in the shell either. If that is the intended file, move it into the project root (and check it has `BETTER_AUTH_URL`, `NEXT_PUBLIC_APP_URL` and `BETTER_AUTH_SECRET`). Then confirm that `npm run db:migrate` reports `0002_auth_throttle` as applied. Phase 3's visual check and Phase 4's verification need it.

**Next: Phase 3 (UI)**
- `/sign-in`, `/sign-up` and `/verify-email` pages and the `src/components/auth/*` forms: password field with show/hide, honeypot, "Keep me signed in", resend form, confirm form.
- Header account slots, popover and drawer changes in `layout.tsx` and `site-header.tsx`.
- Typecheck, lint, and a visual check with the build-ui checklist (needs `.env.local`).

### Phase 3: UI (done, 2026-12-12; awaiting review and commit)

**Done**
- Pages, each `container-narrow section-xl` with a `max-w-prose-sm` column, `heading-page`, and `robots: noindex, nofollow`:
  - `src/app/sign-in/page.tsx`, `src/app/sign-up/page.tsx`;
  - `src/app/verify-email/page.tsx`: reads `searchParams` inside `<Suspense>` (Cache Components). No token: the resend form. A well-formed token: the confirm form, with the token re-serialized from the parsed parts. A malformed token: "This link is invalid or has expired." plus the resend form. GET never touches the database.
- `src/components/auth/`:
  - `password-field.tsx`: uncontrolled (cleared after every submit), show/hide toggle (`aria-pressed`, `aria-controls`), paste allowed, `autoComplete`, optional hint, and an error wired up with `aria-invalid` and `aria-describedby`;
  - `sign-up-form.tsx`: name, email, password with the NIST hint, honeypot. Each policy rejection gets its own reason and guidance. `limited`, `unavailable` and `error` messages. The "Check your email" result links to `/verify-email`;
  - `sign-in-form.tsx`: the unified failure message from the plan with a "Resend confirmation email" link, "Keep me signed in" (unchecked by default, `name="remember"`), `limited` and `error` messages;
  - `confirm-email-form.tsx`: hidden token plus password; `invalid_link` falls back to `InvalidLink` (message plus resend form); `confirmed` (signed in automatically failed) links to sign-in;
  - `resend-verification-form.tsx`: always the same "If an account … still needs confirming" answer;
  - `account-menu.tsx`: `AccountMenu` (desktop: signed out, a `link-nav` "Sign in"; signed in, a `btn-icon` `UserIcon` with `popoverTarget` and a native `popover="auto"` panel fixed under the header, showing name, email, a divider and a "Sign out" form) and `MobileAccountLinks` (drawer: "Sign in" and "Create account", or the name and "Sign out"). Server components; the sign-out form posts to the `signOut` action.
- `src/components/site-header.tsx`: `account` and `mobileAccount` slot props; the `/account` link and the unused `UserIcon` import are gone. The drawer closes on any link or submit-button click inside it (one `onClickCapture`, which also covers the server-rendered slot), replacing the per-link `onClick`s.
- `src/app/layout.tsx`: both slots are `<Suspense fallback={signed-out}>` around small async server components calling `getCurrentUser()` (memoized per request, so one session read).

**Changes from the plan text**
- **Name and email fields are uncontrolled with `defaultValue` tracking what was typed**, not controlled inputs. React 19 resets a form after its action runs, and a controlled input whose state didn't change was left blank in the DOM: the email vanished after a failed sign-up, and the browser's `required` check then blocked the next submit. With `defaultValue` kept current, the reset restores the typed value. The password field has no default, so it is still cleared.
- No redirect away from `/sign-in` and `/sign-up` for signed-in users (not in the plan). The pages still work: signing in again replaces the session.

**Checks run**
- `npx next typegen` (route types for the new pages), then `npm run typecheck`: pass. `npm run lint`: pass, 0 problems.
- `npm run db:migrate`: applied `0002_auth_throttle` ("migrations applied successfully"). The database comes from `../.env.local` now.
- Dev server: `/`, `/sign-in`, `/sign-up`, `/verify-email`, `/verify-email?token=bad` and a well-formed token all return 200, with no errors in the server log.
- Visual check in headless Chrome (a CDP script, not committed) at 375 px and 1440 px: all pages and states. The header is still transparent over the hero, with "Sign in" in the utilities. Fixed: the show-password toggle was inset 16 px by `btn-sm` padding.
- End to end against the real database:
  - sign-up with `password123!`: "too common" with guidance; email and name kept, password cleared, `aria-invalid` set;
  - valid sign-up: "Check your email"; the `[dev-email]` link → confirm form → correct password → redirected to `/`, header shows the account button;
  - popover: Enter and Space open it, Esc closes it and focus returns to the button, a click outside dismisses it; sign-out from it → `/`, "Sign in" back, no readable cookie;
  - drawer at 375 px: a link click closes it; signed in it shows the name and "Sign out", and signing out closes it;
  - JavaScript disabled: the sign-in form still POSTs, the URL stays `/sign-in` with no fields, and the unified failure message renders.
- Logs: outside `[dev-email]` lines, 0 matches for the test email, name or password. The only token occurrences are Next's dev request lines (`GET /verify-email?token=…`), the known "tokens in host access logs" open item.
- The two `ui-check-…@example.com` test accounts were deleted afterwards. Their throttle rows (HMAC keys only) expire on their own.

**Next: Phase 4 (docs and full verification)**
- `security-review.md`, `database-roles.md` (grant on `auth_throttle`; the migration is applied, the grant is not yet), `CLAUDE.md` and `.env.example` (still behind a permission deny rule here).
- The full verification list, including `npm run build` and the `auth:generate` drift check with the real env.

### Phase 4: Docs and full verification (done, 2026-12-12; awaiting review and commit)

**Done**
- **Redirect for signed-in users** (requested): `/sign-in` and `/sign-up` send signed-in users to `/`. `src/app/_components/redirect-if-signed-in.tsx` calls `getCurrentUser()` and `redirect("/")`. It renders as a sibling of the form inside `<Suspense fallback={null}>`, so the form stays in the static shell and keeps working without JS. When the redirect fires after the shell, Next adds `<meta http-equiv="refresh" content="1;url=/">`, so it works without JS too. It lives under `src/app/`, because components may not import `@/lib/session`.
- `docs/security/security-review.md`:
  - row 20 updated;
  - the OWASP table re-keyed to 2025 IDs and an API 2023 table added;
  - new **Authentication** section: control mapping, the 8-character deviation record, session values, verification-token design and lifetime, event catalogue, unlock runbook and open items.
- `docs/security/database-roles.md`: `GRANT SELECT, INSERT, UPDATE, DELETE ON auth_throttle`, plus a check query.
- `CLAUDE.md`:
  - the six planned security rules, plus a note on `auth:generate -- --yes`;
  - `security-schema.ts` added to the architecture notes.
- `.env.example`: not editable here. The owner adds the lines given in the Phase 4 hand-off message.

**Fixes made during verification**
- **Context check missed email-derived passwords** (step 5 failed): `quillonmarshr199!` for `quillonmarshr1@example.com` was accepted. `isContextDerived` leet-mapped the password (`1`→`i`, `!`→`i`) but not the context words, so the email's local part no longer matched. It now checks the plain and leet forms against plain and leet words, and also splits the local part at non-letters (`jane2024` → `jane`). Re-checked: 9/9 cases (5 rejected, 4 accepted, including the Phase 1 examples), and the same input over HTTP is now rejected as context.
- **False `auth.error` events during `next build`.** `getCurrentUser()` called `headers()` inside its `try`. During prerendering, Next interrupts request-time reads by rejecting that promise, and the `catch` logged each one as `auth.error` (56 lines per build). `headers()` is now awaited outside the `try`, and the `catch` starts with `unstable_rethrow`. The build now logs 0 auth events.

**Verification list results**
1. `npm run typecheck`, `npm run lint`: pass, 0 problems. Probe component importing `@/lib/session` and `@/lib/email`: 2 `no-restricted-imports` errors, probe deleted.
2. Schema:
   - `npm run auth:generate -- --yes` loads `auth.ts`. Its only diff is the dropped 3-line header comment (restored with `git checkout`). Without `--yes` it refuses to overwrite in non-interactive mode.
   - `npm run db:generate`: "No schema changes, nothing to migrate".
   - `npm run db:migrate`: "migrations applied successfully".
   - **Grant: not verified.** See "Not verified" below.
3. `npm run build`: pass. `/sign-in`, `/sign-up`, `/verify-email` and `/` are Partial Prerender; no Suspense or blocking-route errors.
4. HTTP surface (`next start`): `GET /api/auth/ok` returns 200. These return 404 with `Cache-Control: no-store`: `POST /sign-in/email`, `/sign-up/email`, `/sign-out`, `/send-verification-email`, `/update-user`, `/change-password`, and `GET /get-session`, `/verify-email?token=x`, `/list-sessions`. The `/verify-email` page sends `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow` and `Cache-Control: private, no-cache, no-store, max-age=0, must-revalidate`, which closes the Phase 2 open question.
5. Password policy (no-JS form POSTs to the dev server, so there are no HTML constraints):
   - 7 code points rejected, 8 accepted;
   - 128 emoji (256 UTF-16 units) accepted, 129 rejected;
   - `password123!` rejected as common, `Halden2024!` for context, the email-derived password for context (after the fix), and `correcthorsebatterystaple` as breached;
   - NFC: an account created with precomposed `é` confirms and then signs in with decomposed `e` + U+0301 (303 redirect).
6. Verification flow, with links taken only from the `[dev-email]` lines:
   - sign-up gives "Check your email", and the token isn't in the response;
   - sign-in before confirming gives the unified failure and issues a new link, after which the old link fails;
   - two GETs on the link return 200, and the link still works afterwards;
   - a wrong password on confirm fails;
   - two parallel confirm POSTs: exactly one 303 (the other "invalid or expired"), and the winner gets a session cookie;
   - reusing the link fails.
7. Enumeration and pre-takeover:
   - sign-up for a new, an unverified-existing and a verified-existing address gives an identical message. Times (ms): new 1073/1053/1069, unverified 1050/1057/1071, verified 1056/1052. This was 3 runs each, not 10, because the 3-per-hour address limit stops more. The verified owner got the `existing-account` email;
   - resend for an unknown, a verified and an unverified address gives an identical response, and only the unverified address got an email;
   - sign-in with an unknown email, a wrong password, or as an unverified user with the right password gives the identical message;
   - pre-takeover: the attacker's link stops working once the victim signs up, the victim's link plus password activates the account, and the attacker's password can't sign in.
8. Throttles:
   - per-account sign-in: attempts 1–10 fail normally and the 11th is "Too many attempts" (each attempt from a different IP);
   - resend per address: the 4th is limited; sign-up per address: the 4th is limited;
   - per-recipient cap: 5 emails sent, the 6th suppressed, with an `auth.email.suppressed` event.
9. Sessions:
   - "Keep me signed in" unchecked: the cookie has no `Max-Age` or `Expires`; checked: `Max-Age=604800`;
   - `HttpOnly; SameSite=lax`; in production, `__Secure-` prefix plus `Secure`;
   - sign-out clears the cookie (303), and replaying the old cookie shows signed out, so the row was deleted;
   - signing in again revokes the previous session.
10. Production without a provider (`next start`): sign-up and resend log `auth.sign_up.unavailable` (`no_transport`); sign-in and the shop pages still work. The dev-console transport's refusal is in code (`NODE_ENV` check); it wasn't exercised separately.
11. Logs (dev server, 161 auth JSON lines), excluding `[dev-email]` lines:
    - 0 matches for the test emails, passwords or names;
    - 0 tokens in auth events;
    - all 6 tokens appear only in Next's dev request lines (`GET /verify-email?token=…`), the known open item.
12. UI: the signed-in redirect works in dev and in production, by meta refresh with no JS. Signed-out users still see the forms. The 375/1440 px visual, drawer and popover checks were done in Phase 3; the pages' markup didn't change apart from the redirect component, which renders nothing.

**Failures and open items found**
- **No-JS feedback in production.** With JS off, the forms POST correctly and a successful sign-in redirects. But the response is the prerendered static shell (`x-nextjs-prerender: 1`), and the action result (for example `{"status":"failed"}`) is only in the RSC payload, so no message shows. Dev renders it, which is why Phase 3 passed. Fixing it means rendering the auth pages fully at request time, a trade-off to decide later. Recorded in security-review.md.
- **Dev-only:** one `auth.error` (`FAILED_TO_GET_SESSION`) during a sign-out POST in `next dev`. Next's dev prerender check flagged Better Auth's `new Date()` inside `getSession`, and Better Auth wrapped it, so `unstable_rethrow` can't recognise it. Not seen in `next build` or `next start`.

**Not verified (direct database access was refused in this environment)**
A one-off script loading `../.env.local` was blocked by the permission classifier, so these need the owner, or a test suite with its own database:
- the app role grant on `auth_throttle` (query in `database-roles.md`);
- `account.password` starting with `$scrypt$v=1$N=32768,r=8,p=3$`, plus the time per hash (Phase 1 measured about 287 ms);
- the `verification.value` being a hash; an expired link (set `expires_at` in the past);
- the lock: counter at 99, then one failure locks, the correct password is refused, and deleting the row unlocks;
- the absolute timeout: `created_at` 31 days ago signs out and logs;
- HIBP blocked → local checks still apply and the unavailable event is logged (needs blocking the host).

**Test data left in the database:** accounts `v4-r1-*@example.com` and `quillonmarshr1@example.com`. Remove them as the owner role:
`DELETE FROM "user" WHERE email LIKE 'v4-r1-%@example.com' OR email = 'quillonmarshr1@example.com';` (cascades to `account` and `session`; their `auth_throttle` rows hold only HMAC keys and expire on their own).

**Next:** the owner commits Phase 4 and adds the `.env.example` lines. Then come tests (steps 5–9, and the unverified items above, as automated suites), then the roadmap.
