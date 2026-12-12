# Halden store — roadmap

Follows the order of the Claude Code crash-course video, with extra security and testing steps. Each step: plan mode when the decision is expensive → build in phases → owner reviews and commits → update progress.

Model guide: planning anything touching auth, payments, stock or admin = **Opus, high effort**. UI and docs = Opus or Sonnet, medium. Small config jobs = Sonnet, low. Never max effort. `/clear` between steps; `/compact` only when continuing the same task.

## Done (video lessons 1–4)
- Scaffold (Next.js, TS, Tailwind, Better Auth, Drizzle, Neon)
- Design system (inspired by The Row / Loewe) and permissions (`.claude/settings.local.json`: deny `.env*` and `../.env*`, ask before `git push`)
- Homepage and product detail page
- Catalog database via plan mode; CLAUDE.md updated with DB conventions
- Security hardening pass (OWASP fixes, CSP, secret validation, POST-only forms, rate limits)
- `/build-ui` skill; New In and collection pages
- Env moved to `../.env.local` outside the repo

## In progress: Auth (`docs/plans/auth.md`)
- [x] Phase 1 Foundations
- [x] Phase 2 Server side
- [x] Phase 3 UI (verified end to end; awaiting commit)
- [ ] Phase 4 Docs + full verification. Watch for: Better Auth sign-up transactions may fail on the Neon HTTP driver; fix is switching `src/db/index.ts` to `drizzle-orm/neon-serverless` (WebSocket Pool). Owner edits `.env.example` himself (Claude is denied).

## Next steps (in order)
1. **Tests**: pick a framework with `/test` (Vitest suggested) and turn auth verification steps 5–9 into automated tests. Tests are never weakened to pass.
2. **Optional customer 2FA + passkeys** (Better Auth `twoFactor`/`passkey` plugins), from an account security page. TOTP not SMS.
3. **Bag + stock limits** (plan mode, Opus high): DB-stored bag per size, server-enforced stock, every Server Action checks the session; UI via `/build-ui`.
4. **Stripe checkout** (test mode): `claude plugin install stripe@claude-plugins-official`, authenticate via `/plugins` (test mode). Owner puts the Stripe secret key in `../.env.local` himself. Plan mode: server-side order from DB prices, verified webhook, idempotent paid + stock decrement, thank-you page, CSP check.
5. **Account page**: overview + order history, own orders only (`/build-ui`).
6. **Security scan**: `/security-review` and `/check review` against all four standards (video used CodeRabbit Deep Scan; optional, free plan only).
7. **Admin investigation with subagents** (video lesson 7): parallel fan-out of 5 explore subagents (data model, stock, auth/admin access, orders, UI patterns), no implementation, combined summary.
8. **Admin side** (plan mode): server-side authorisation, mandatory admin 2FA, then products → inventory → orders, feature by feature.
9. **`/sync`** to bring CLAUDE.md/AGENTS.md up to date with the real app.
10. **Deploy** on a free host; add Brevo/Resend transport; SPF/DKIM/DMARC; log drain + alerting rules.
11. **Password reset** and forced change for breached passwords.
12. **Final audit** against OWASP 2025, API 2023, NIST 800-63B-4, NCSC.
13. Optional advanced (video's follow-up topics): git worktrees for parallel features, hooks (e.g. block dangerous commands, run lint after edits), MCP servers.
