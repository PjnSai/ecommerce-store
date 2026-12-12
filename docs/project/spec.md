# Halden store — product spec

Learning project: a luxury fashion e-commerce store built by following a Claude Code crash-course video (JS Mastery, "Claude Code crash course", Next.js "Atelier"/Gucci-style store), adapted with stricter security. AI-assistant files in the repo are fine for this project.

## Goal
Learn Claude Code properly (CLAUDE.md, permissions, plan mode, skills, subagents, MCP/plugins, hooks, worktrees) by building a real store end to end, while meeting recognised security standards.

## Stack
- Next.js 16 (App Router, `src/`, Turbopack, Cache Components on), React 19, TypeScript, Tailwind CSS v4
- Better Auth 1.7 (email + password, Drizzle adapter)
- Drizzle ORM + Neon Postgres (free tier, `drizzle-orm/neon-http`)
- npm (not pnpm, unlike the video)
- Stripe in **test mode only** (via the official Claude Code Stripe plugin) for checkout
- Free tiers only, no card. Any card-required trial must be checked with the owner first. Never paid services.

## Design
- Brand name in code: **Halden** (`site.name` in `src/lib/content.ts`).
- Visual inspiration: **The Row** and **Loewe** (not Gucci as in the video). Editorial, product-focused, large imagery, generous spacing, restrained controls, no dashboard-style UI, no purple gradients.
- Design system lives in `src/app/globals.css`; new UI goes through the `/build-ui` skill.

## Features
Done or in progress:
1. Storefront: homepage, product detail pages, New In, category collection pages
2. Catalog in Postgres: `categories` → `products` → `product_stock` (per size), prices in integer pence/cents
3. Auth: sign-up, email verification, sign-in, sign-out (see `docs/plans/auth.md`)

To build:
4. Automated tests for auth (and every later feature)
5. Optional customer 2FA (authenticator app, not SMS) and passkeys, from an account security page
6. Shopping bag stored in the database, per size, server-side stock limits
7. Checkout with Stripe Checkout (test mode); orders created server-side from DB prices; paid status and stock decrement only via verified webhook, idempotent
8. Account page: overview and order history (customer sees only their own orders)
9. Admin side: admin-only access (server-side authorisation), mandatory admin 2FA, product/category/inventory/order management
10. Deployment on a free host, real email provider (Brevo or Resend free tier, SPF/DKIM/DMARC)
11. Password reset (also unlocks locked accounts)

## Security requirements (non-negotiable)
Every feature is checked against:
- OWASP Top 10:2025
- OWASP API Security Top 10:2023 (latest edition; there is no 2025 API list)
- NIST SP 800-63B-4
- NCSC password and authentication guidance

and `docs/security/security-review.md` is updated. Recorded deviation: 8-character password minimum (NIST says 15 for single-factor) for retail usability and accessibility, offset by blocklist + HIBP + throttling; matches NCSC.

## Ways of working
- Agree a plan first (plan mode), build in small phases, the owner reviews and commits each phase himself.
- Plan, progress and handoff notes are always kept current so work can move between chats.
- Strict tests that are never weakened to make them pass; security audit at the end.
- The env file lives **outside the repo** at `../.env.local` (Coding Practice folder) and must never be read, printed, copied or moved by Claude.
- Small, easy fixes: give the owner instructions to do himself. Claude Code prompts for harder work.
- Before running a command on the owner's PC, say what it reads or changes.
