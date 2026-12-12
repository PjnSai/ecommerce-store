import "server-only";
import type { EmailTransport } from "../types";
import { devConsoleTransport } from "./dev-console";

// ---------------------------------------------------------------------------
// Email transport selection: the single place to plug in a real provider.
//
// No provider is configured yet. To add one (e.g. the Brevo or Resend free
// tier):
//   1. Create transports/<provider>.ts exporting an EmailTransport whose
//      send() calls the provider's HTTPS API with fetch():
//        - Resend: POST https://api.resend.com/emails
//        - Brevo:  POST https://api.brevo.com/v3/smtp/email
//      Read EMAIL_API_KEY and EMAIL_FROM from the environment, set a timeout
//      (AbortSignal.timeout), throw on a non-2xx status, and never log the
//      API key, the recipient or the message body.
//   2. Return it below when EMAIL_PROVIDER names it.
//   3. Set EMAIL_PROVIDER, EMAIL_API_KEY and EMAIL_FROM on the host (never
//      commit keys), and configure SPF, DKIM and DMARC for EMAIL_FROM's domain.
// Server-side fetch needs no CSP change.
//
// Without a provider: development prints links to the server console;
// production has no transport, so sign-up and resend fail closed (the rest
// of the site keeps working).
// ---------------------------------------------------------------------------

export function getTransport(): EmailTransport | null {
  const provider = process.env.EMAIL_PROVIDER?.trim();
  if (provider) {
    // e.g. if (provider === "resend") return resendTransport;
    // An unknown provider name is a misconfiguration: don't fall back silently.
    return null;
  }
  if (process.env.NODE_ENV === "development") return devConsoleTransport;
  return null;
}
