import "server-only";
import type { EmailTransport } from "../types";

/**
 * Development-only transport: prints the message's link to the server
 * console so sign-up and verification can be tested without a provider.
 * Never writes to an HTTP response or the UI, and refuses to run outside
 * `NODE_ENV=development` (it prints the recipient and the link, which must
 * never reach production logs).
 */
export const devConsoleTransport: EmailTransport = {
  name: "dev-console",
  async send(message) {
    if (process.env.NODE_ENV !== "development") {
      throw new Error("The dev-console email transport only runs in development.");
    }
    console.info(
      `[dev-email] to=${message.to} template=${message.template} subject=${JSON.stringify(message.subject)} link=${message.link}`,
    );
  },
};
