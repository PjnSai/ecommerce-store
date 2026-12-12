# Halden store — progress log

Update this at the end of every step. Newest at the bottom.

## Commits so far (main)
| Date | Commit | What |
|---|---|---|
| 2026-11-07 | 1443f05 | Create Next App |
| 2026-11-14 | 64fe602 | Tooling: Tailwind, Drizzle, Better Auth, Neon config |
| 2026-11-14 | 4a834c9 | Global design system |
| 2026-11-14 | 7fd290d | Catalog database, auth wiring, data layer |
| 2026-11-14 | 90510ca | Homepage and product page; docs |
| 2026-11-14 | 0b092e8 | Security hardening (OWASP fixes, CSP, auth, forms, deps) |
| 2026-11-14 | b603e28 | New Arrivals and collection pages |
| 2026-12-12 | 45e7b95 | Merged security-hardening into main |
| 2026-12-12 | a3a2b4b | Auth phase 1: foundations |
| 2026-12-12 | b0d1999 | Keep local agent skills (.agents/, .claude/, skills-lock.json) out of the repo |
| 2026-12-12 | 122044d | Auth phase 2: server side |
| 2026-12-12 | 9edd576 | Env loaded from ../.env.local outside the repo |
| 2026-12-12 | 06c00a6 | Auth phase 3: UI; project handoff docs |

## Prompts used (from the video, adapted)
1. Scaffold: "Set up a new Next.js ecommerce app in this folder using TypeScript, Tailwind, Better Auth, Drizzle ORM, and Postgres via Neon. Only create the initial project structure, dependencies, configuration, env example and minimal integrations. Do not build e-commerce features, full auth flows, schemas, UI, payments or deployment."
2. Design system from a reference site (The Row / Loewe), then homepage, then product detail page.
3. Plan mode, catalog DB: "Inspect the current ecommerce project and plan how to replace the current product data with a real PostgreSQL database using Drizzle ORM. For now, we only need products, categories and stock. Study how the existing storefront currently uses product data before deciding the schema. Keep this first version simple. Don't add carts, orders, payments, reviews, wishlists or product variants yet. Show me the database structure, relationships, files that need to change, migration approach and how the existing storefront will start using the database."
4. `/build-ui` for New In and collection pages.
5. Auth: plan mode with Better Auth skills, then standards review (OWASP 2025, API 2023, NIST 800-63B-4, NCSC), 8-char minimum, email verification, 4 build phases.

## Key decisions
- Inspiration: The Row and Loewe. Store name Halden.
- npm, not pnpm.
- Env file at `../.env.local`, outside the repo. Loaders: `next.config.ts` (dotenv, quiet), `drizzle.config.ts` (dotenv), `db:seed` (`tsx --env-file`), `auth:generate` (`node --env-file` running the auth CLI directly). If deploying, `dotenv` may need to move to `dependencies`.
- Password minimum 8 (deviation from NIST 15, recorded). Blocklist + HIBP + throttling + lock at 100 failures.
- Email verification required; links single-use, hashed, 24 h; confirm needs link + password.
- Customer 2FA optional (norm for luxury/high-value retail); admin 2FA mandatory.
- Scrypt N=2^15, r=8, p=3 (OWASP-listed setting; the plan's fallback after timing).
- `/api/auth/*` is default-deny; all auth flows are Server Actions.
- Local agent skills (`.agents/`, `.claude/`, `skills-lock.json`) are gitignored.

## Issues met and fixes
- GitHub push rejected after merging locally: the PR had been merged on GitHub too. Fixed with `git pull` + push.
- Git opened Vim for a merge message; tip: `git config --global core.editor notepad`.
- "DATABASE_URL is not set": the URL had been removed from `../.env.local`. Restoring it fixed it (the dotenv loader in `next.config.ts` works).
- `node --env-file` in npm scripts for Next fails: Next passes flags via NODE_OPTIONS, which rejects `--env-file`.

## Auth phase 3 (UI), 2026-12-12
- Pages /sign-in, /sign-up, /verify-email (noindex; GET /verify-email never touches the DB); forms in `src/components/auth/`; header account popover (native, works without JS); mobile drawer closes on link tap.
- Tested end to end in headless Chrome at 375 px and 1440 px against the real Neon DB: common password rejected with guidance, sign-up → console link → confirm → signed in; menu keyboard access; sign-out; no-JS POST; no PII in logs.
- Sign-up worked on the Neon HTTP driver, so the transaction worry didn't materialise (keep an eye on it in phase 4).
- Fixed: React 19 form reset blanked name/email after a failed sign-up; show-password toggle alignment.
- Known gaps: signed-in users aren't redirected away from /sign-in and /sign-up; verification tokens appear in Next's request log lines (already an open item); app role grant on auth_throttle is in phase 4.

## Auth phase 4 (docs + full verification), 2026-12-12
- Signed-in users are redirected from /sign-in and /sign-up to / (works without JS via meta refresh, in dev and production).
- Docs: security-review.md (OWASP 2025 + API 2023 tables, Authentication section with control mapping, 8-char deviation record, sessions, tokens, event catalogue, unlock runbook, open items), database-roles.md (auth_throttle grant), CLAUDE.md security rules.
- Full verification list run: typecheck, lint, lint probe, schema drift, build, HTTP surface, password policy, verification flow, enumeration, pre-takeover, throttles, sessions, production without email provider, log scan. 44/45 flow checks passed first time; the failure was fixed (below). Details in `docs/plans/auth.md` → Progress → Phase 4.
- Fixed: context check let email-derived passwords through (leet mapping mismatch); false `auth.error` lines during `next build` (session helper caught Next's prerender interrupt).
- Found, not fixed: in production, with JS off, auth forms work but show no messages (prerendered shell returned after the POST). Dev-only `FAILED_TO_GET_SESSION` once on a sign-out POST.
- Not verified (direct DB access refused in Claude's environment): app-role grant on auth_throttle, stored hash format, verification value hashed, expired link, lock at 100, 30-day absolute timeout, HIBP-down fallback.
- Test accounts `v4-r1-*@example.com` and `quillonmarshr1@example.com` left in the DB (delete SQL in the plan's Progress).
- Cyber Essentials wording for the 8-char deviation still to be confirmed against the official PDF.

## Current state (2026-12-12)
- **Auth complete** (phases 1–4), phase 4 awaiting commit. Owner to: add `.env.example` lines, run the auth_throttle grant check, delete test accounts.
- Next: tests (Vitest), covering verification steps 5–9 and the DB-only checks above.
