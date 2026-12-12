# Halden store — handoff

Read this first in any new chat or Claude Code session. Then read `spec.md`, `roadmap.md`, `progress.md`, and for the current feature its plan in `docs/plans/` (now: `docs/plans/auth.md`, including its Progress section).

## Where things are
- Repo: `C:\Users\Pusha\Documents\Coding Practice\eccomerce-store` → github.com/PjnSai/eccomerce-store (branch `main`)
- Env: `C:\Users\Pusha\Documents\Coding Practice\.env.local` (outside the repo, never read by Claude). Needs `DATABASE_URL`, `BETTER_AUTH_SECRET` (`npx auth secret`), `BETTER_AUTH_URL` and `NEXT_PUBLIC_APP_URL` (both `http://localhost:3000`). Stripe keys get added here later.
- Database: Neon project, database `neondb`, schema `public`. Tables: categories, products, product_stock, user, session, account, verification, rate_limit, auth_throttle (+ drizzle migrations).
- Project rules for Claude Code: `CLAUDE.md` (+ `AGENTS.md`). Security record: `docs/security/security-review.md`, `docs/security/database-roles.md`.
- Skills (local only, gitignored): `.claude/skills/` (build-ui plus the video's free workflow: scope, architect, develop, check, test, sync, audit, debug, document) and `.agents/skills/` (Better Auth: create-auth, better-auth-best-practices). Claude Code may not load `.agents/` automatically, so tell it to read those SKILL.md files by path.
- Owner works on Windows with PowerShell.

## Resume a Claude Code session
```
Read docs/project/handoff.md, docs/project/progress.md and docs/plans/auth.md (including Progress), then continue from where it stopped.
```

## Per-phase routine
1. Claude finishes a phase and updates the Progress section.
2. Owner checks `git status` / `git diff --stat` (no env files), then:
   `git add -A` and `git commit -m "..."`, push when ready.
3. `/clear`, set model/effort for the next phase, continue.
4. Update `docs/project/progress.md` at the end of each step.

## Commands
- `npm run dev` / `build` / `start`
- `npm run typecheck`, `npm run lint`
- `npm run db:generate`, `npm run db:migrate` (silent output can mean "nothing to apply"; check tables in the Neon console)
- `npm run db:seed` (only if products are missing; asks to confirm)
- `npm run auth:generate` overwrites `src/db/schema.ts`; only run for drift checks, then `git diff`.

## Watch-outs
- Sign-up may fail on the Neon HTTP driver if Better Auth uses a transaction → switch to `drizzle-orm/neon-serverless`.
- In production with no email provider, sign-up and resend fail closed by design.
- Locked accounts (100 failures) can only be unlocked by deleting the `signin:fail:` row until password reset exists (runbook in security-review.md).
- `dotenv` is a devDependency imported by `next.config.ts`; move it to `dependencies` if a host strips dev deps.
- Usage limits: Opus high is expensive. If a session runs out mid-phase, start a new one with the resume prompt above.

## Next prompts
**Finish auth phase 4** (Opus, medium is fine):
```
Continue with Phase 4 of docs/plans/auth.md: docs and the full verification list. I will edit .env.example myself; tell me exactly what to add. Record results in Progress.
```
**Tests** (Opus, high):
```
/test Set up a test framework (suggest Vitest unless there's a better fit for Next 16) and turn steps 5–9 of the verification list in docs/plans/auth.md into automated tests. Never weaken a test to make it pass; if something fails, report it.
```
**Bag + stock** (plan mode, Opus high):
```
Plan a shopping bag for signed-in customers. Store it in the database, not just the browser. Customers can add, update and remove items per size. Enforce stock on the server: quantities can never go above product_stock, and sold-out sizes can't be added. Every Server Action must check the session itself. Check the plan against OWASP Top 10:2025, OWASP API Security Top 10:2023, NIST and NCSC guidance and update security-review.md. Then use /build-ui for the bag page, consistent with the design system inspired by The Row and Loewe. Save the plan to docs/plans/bag.md, build in phases, and stop after each for me to commit.
```
**Stripe checkout** (plan mode, Opus high), after installing and authenticating the plugin in test mode:
```
Plan checkout with Stripe Checkout in test mode using the Stripe plugin. Create the order from the bag on the server, using prices from the database and never from the client. Confirm payment with a verified Stripe webhook, and only then mark the order paid and reduce stock, so the same order can't be processed twice. Add a thank-you page. Check that the CSP in next.config.ts still works with the redirect to Stripe. Check against the four security standards. Save to docs/plans/checkout.md, build in phases.
```
**Admin investigation** (video's subagents lesson):
```
Before building the admin side, investigate the existing application using separate focused subagents. Have them independently inspect: products, categories and the Drizzle data model; stock and inventory behaviour; authentication and the safest minimal way to add admin access with mandatory admin 2FA; orders and the order lifecycle; existing UI patterns to reuse. Each subagent returns current behaviour, relevant files, constraints and a recommended approach. Do not implement anything. Combine the findings into one concise summary.
```
