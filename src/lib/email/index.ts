import "server-only";
import { errorCode, logAuthEvent } from "@/lib/auth-log";
import { consumeThrottle } from "@/lib/throttle";
import { getTransport } from "./transports";
import type { EmailMessage } from "./types";

export type { EmailMessage, EmailTemplate, EmailTransport } from "./types";

/** True when emails can actually be delivered (or printed, in development). */
export function emailConfigured(): boolean {
  return getTransport() !== null;
}

/**
 * Sends an auth email. Never throws: it runs after the response (Next's
 * after()), so failures are logged, not surfaced.
 *
 * - At most 5 auth emails per recipient per hour (anti email-bombing,
 *   API6:2023); extra messages are dropped and logged.
 * - Logs reference the recipient by keyed hash and the template name only.
 *
 * Returns whether the message was handed to the transport.
 */
export async function sendEmail(message: EmailMessage): Promise<boolean> {
  const transport = getTransport();
  if (!transport) {
    logAuthEvent("auth.email.failed", { flow: "email", reason: "no_transport", template: message.template });
    return false;
  }

  let allowed: boolean;
  try {
    allowed = await consumeThrottle("email:rcpt", message.to.trim().toLowerCase());
  } catch (error) {
    // Fail closed: without the cap we don't send.
    logAuthEvent("auth.email.failed", {
      flow: "email",
      reason: "throttle_store",
      template: message.template,
      code: errorCode(error),
    });
    return false;
  }
  if (!allowed) {
    logAuthEvent("auth.email.suppressed", { flow: "email", email: message.to, template: message.template, scope: "email:rcpt" });
    return false;
  }

  try {
    await transport.send(message);
    logAuthEvent("auth.email.sent", { flow: "email", email: message.to, template: message.template });
    return true;
  } catch (error) {
    logAuthEvent("auth.email.failed", {
      flow: "email",
      email: message.to,
      template: message.template,
      reason: "transport_error",
      code: errorCode(error),
    });
    return false;
  }
}
