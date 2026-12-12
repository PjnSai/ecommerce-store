import "server-only";
import { eq } from "drizzle-orm";
import { headers } from "next/headers";
import { unstable_rethrow } from "next/navigation";
import { cache } from "react";
import { db } from "@/db";
import { session as sessionTable } from "@/db/schema";
import { auth } from "./auth";
import { errorCode, logAuthEvent } from "./auth-log";

// The only place the app reads sessions (data access layer). The HTTP
// /api/auth surface is closed, so every session check goes through here.
//
// Timeouts (password-only sign-in = NIST SP 800-63B-4 AAL1):
// - "Keep me signed in" off: browser-session cookie, 24 h server session.
// - "Keep me signed in" on: 7-day inactivity timeout (sliding, auth.ts).
// - Always: 30-day overall timeout from sign-in, enforced here because Better
//   Auth has no absolute cap (NIST 2.1.3: SHALL establish one, SHOULD be
//   no more than 30 days at AAL1).

export const ABSOLUTE_SESSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;

/** What the UI may know about the signed-in user. Keep this narrow (API3:2023). */
export type CurrentUser = { name: string; email: string };

/** The signed-in user for this request, or null. Memoised per request. */
export const getCurrentUser = cache(async (): Promise<CurrentUser | null> => {
  // Outside the try: while prerendering, Next interrupts request-time reads by
  // rejecting headers(), and that must reach Next, not be logged as an auth
  // error.
  const requestHeaders = await headers();
  let result: Awaited<ReturnType<typeof auth.api.getSession>>;
  try {
    result = await auth.api.getSession({ headers: requestHeaders });
  } catch (error) {
    unstable_rethrow(error);
    // Fail closed: an unreadable session is treated as signed out.
    logAuthEvent("auth.error", { flow: "session", reason: "unexpected", code: errorCode(error) });
    return null;
  }
  if (!result) return null;

  const createdAt = new Date(result.session.createdAt).getTime();
  if (!Number.isFinite(createdAt) || Date.now() - createdAt > ABSOLUTE_SESSION_LIFETIME_MS) {
    // Server components can't clear cookies; deleting the row is what ends
    // the session. The stale cookie is then ignored.
    try {
      await db.delete(sessionTable).where(eq(sessionTable.id, result.session.id));
    } catch (error) {
      logAuthEvent("auth.error", { flow: "session", reason: "unexpected", code: errorCode(error) });
    }
    logAuthEvent("auth.session.absolute_expired", { userId: result.user.id });
    return null;
  }

  // Defence in depth: Better Auth never creates sessions for unverified users
  // while requireEmailVerification is on.
  if (!result.user.emailVerified) return null;

  return { name: result.user.name, email: result.user.email };
});
