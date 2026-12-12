import { toNextJsHandler } from "better-auth/next-js";
import { auth } from "@/lib/auth";

// Default-deny HTTP surface for Better Auth (API9:2023 inventory, API5).
//
// Sign-up, sign-in, sign-out and email verification are Server Actions that
// call auth.api.* in-process (src/app/actions/auth.ts), where every input is
// validated, throttled and logged. Nothing in the browser calls Better Auth's
// HTTP endpoints, so only the health check is exposed. Everything else,
// including Better Auth's own /sign-in/email, /sign-up/email, /get-session,
// /verify-email and /update-user, returns 404.
//
// To expose another endpoint later (e.g. an OAuth callback), add its exact
// path below and review it against docs/security/security-review.md.

const AUTH_BASE_PATH = "/api/auth";
const ALLOWED_GET_PATHS = new Set(["/ok"]);
const ALLOWED_POST_PATHS = new Set<string>();

const handler = toNextJsHandler(auth);

function isAllowed(request: Request, allowed: Set<string>): boolean {
  const { pathname } = new URL(request.url);
  if (!pathname.startsWith(`${AUTH_BASE_PATH}/`)) return false;
  // Exact match only: no prefixes, encoded variants or trailing slashes.
  return allowed.has(pathname.slice(AUTH_BASE_PATH.length));
}

function notFound(): Response {
  return new Response("Not Found", {
    status: 404,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
  });
}

export async function GET(request: Request): Promise<Response> {
  return isAllowed(request, ALLOWED_GET_PATHS) ? handler.GET(request) : notFound();
}

export async function POST(request: Request): Promise<Response> {
  return isAllowed(request, ALLOWED_POST_PATHS) ? handler.POST(request) : notFound();
}
