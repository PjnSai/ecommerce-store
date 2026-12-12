// No `import "server-only"` here: the Better Auth CLI (npm run auth:generate)
// refuses to load configs that use it. The server-only boundary is enforced by
// the no-restricted-imports rule for src/components in eslint.config.mjs.
// For the same reason, modules that do import "server-only" (email sending,
// throttling) are loaded lazily inside callbacks, which the CLI never runs.
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { nextCookies } from "better-auth/next-js";
import { after } from "next/server";
import { db } from "@/db";
import { betterAuthLogger, logAuthEvent } from "./auth-log";
import { validateAuthSecrets } from "./auth-secret";
import { trustedIpHeaders } from "./client-ip";
import { hashPassword, verifyPassword } from "./password-hash";
import { MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from "./validation";

const secret = process.env.BETTER_AUTH_SECRET;
const baseURL = process.env.BETTER_AUTH_URL;
const appURL = process.env.NEXT_PUBLIC_APP_URL;

// Better Auth only warns about weak secrets, but they sign HS256 tokens and
// cookies, so reject them here. Any configured secret (BETTER_AUTH_SECRET,
// AUTH_SECRET, every BETTER_AUTH_SECRETS version) is checked in every
// environment, including `next build`, so CI fails before a weak value ships.
const hasSecret = validateAuthSecrets(process.env);

// A missing secret is only fatal when actually serving in production; `next
// build` evaluates this module while collecting page data but serves nothing,
// and local development may rely on Better Auth's dev-only default.
const isBuild = process.env.NEXT_PHASE === "phase-production-build";
if (process.env.NODE_ENV === "production" && !isBuild) {
  if (!hasSecret) {
    throw new Error("BETTER_AUTH_SECRET must be set in production (generate one with `npx auth secret`).");
  }
  if (!baseURL) throw new Error("BETTER_AUTH_URL must be set in production.");
  // Without a trusted client-IP header, rate limiting either trusts spoofable
  // headers or falls back to one shared bucket that a single attacker can fill,
  // locking everyone out of sign-in.
  if (trustedIpHeaders().length === 0) {
    throw new Error(
      "TRUSTED_IP_HEADERS must be set in production to the client-IP header your host sets (e.g. x-real-ip on Vercel, cf-connecting-ip on Cloudflare).",
    );
  }
}

const ipAddressHeaders = trustedIpHeaders();

// Auth flows are Server Actions (src/app/actions/auth.ts) calling auth.api.*
// in-process. The HTTP surface under /api/auth is default-deny (see its route
// handler), so Better Auth's own endpoints, including its JWT-based
// /verify-email, are unreachable from the network.
export const auth = betterAuth({
  secret,
  // Explicit origins: don't derive trusted origins from request headers.
  baseURL,
  trustedOrigins: [baseURL, appURL].filter((origin): origin is string => Boolean(origin)),
  database: drizzleAdapter(db, { provider: "pg" }),
  // Warn and above only, redacted: Better Auth's info level logs plain-text
  // emails (sign-up.mjs:194) and its errors can carry query parameters.
  logger: betterAuthLogger,
  rateLimit: {
    // Guards whatever the HTTP allowlist exposes. Server Actions bypass this
    // limiter (it runs in the HTTP router only), so they use src/lib/throttle.ts.
    storage: "database",
    window: 60,
    max: 100,
    customRules: {
      "/sign-in/*": { window: 60, max: 5 },
      "/sign-up/*": { window: 60, max: 5 },
      "/forget-password": { window: 300, max: 3 },
      "/request-password-reset": { window: 300, max: 3 },
    },
  },
  emailAndPassword: {
    enabled: true,
    // New accounts can't sign in until their email is confirmed. With this on
    // (and autoSignIn off) a sign-up for an existing email gets the same
    // generic response as a new one, with the password still hashed to even
    // out timing (sign-up.mjs:155,200): no account enumeration.
    requireEmailVerification: true,
    autoSignIn: false,
    // Our limits count code points (validation.ts) and are the ones enforced;
    // Better Auth counts UTF-16 units, so its maximum leaves headroom.
    minPasswordLength: MIN_PASSWORD_LENGTH,
    maxPasswordLength: MAX_PASSWORD_LENGTH * 2,
    // scrypt (N=2^15, r=8, p=3) with NFC normalisation and a self-describing
    // format; also used for Better Auth's dummy hash on unknown emails.
    password: { hash: hashPassword, verify: verifyPassword },
    resetPasswordTokenExpiresIn: 60 * 30,
    revokeSessionsOnPasswordReset: true,
    // Duplicate sign-up for an existing (verified) account: tell the owner by
    // email instead of telling the requester. Unverified duplicates never get
    // here: the signUp action replaces them first.
    async onExistingUserSignUp({ user }) {
      logAuthEvent("auth.sign_up.existing_email", { userId: user.id });
      if (!user.emailVerified) return;
      const { sendExistingAccountNotice } = await import("./email-verification");
      await sendExistingAccountNotice(user.email);
    },
  },
  emailVerification: {
    sendOnSignUp: true,
    // The signIn action decides when to send a fresh link (after a correct
    // password), applying its own throttles.
    sendOnSignIn: false,
    // Confirming needs the link and the password (anti pre-account-takeover);
    // the confirmEmail action signs in with that password itself.
    autoSignInAfterVerification: false,
    // Better Auth's link is a stateless 1-hour JWT that isn't single-use, so
    // its url/token are ignored: we issue our own single-use, hashed, 24-hour
    // token (src/lib/email-verification.ts).
    async sendVerificationEmail({ user }) {
      const { issueVerificationLink } = await import("./email-verification");
      await issueVerificationLink({ id: user.id, email: user.email });
    },
  },
  databaseHooks: {
    user: {
      create: {
        async after(user) {
          logAuthEvent("auth.sign_up.created", { userId: user.id });
        },
      },
    },
  },
  session: {
    // "Keep me signed in": 7-day inactivity timeout, refreshed at most daily.
    // Without it, Better Auth issues a browser-session cookie and a 24-hour
    // session. The 30-day absolute timeout is enforced in src/lib/session.ts.
    expiresIn: 60 * 60 * 24 * 7,
    updateAge: 60 * 60 * 24,
    freshAge: 60 * 10, // sensitive actions need a sign-in within 10 minutes
    // No cookieCache: it would put user data (email) in a cookie.
  },
  advanced: {
    // Cookies are HttpOnly + SameSite=Lax by default; also force Secure (and the
    // __Secure- prefix) in production so session cookies never travel over HTTP.
    useSecureCookies: process.env.NODE_ENV === "production",
    ipAddress: {
      // Only headers the hosting proxy sets; never trust client-supplied chains.
      ...(ipAddressHeaders.length > 0 ? { ipAddressHeaders } : {}),
    },
    // Email sending runs after the response, so response timing doesn't depend
    // on whether an email was sent (enumeration safety).
    backgroundTasks: { handler: (promise) => after(promise) },
    // CSRF protection (Origin + Fetch Metadata checks) stays on: never set
    // disableCSRFCheck or disableOriginCheck.
  },
  plugins: [nextCookies()], // must stay last in the plugins array
});
