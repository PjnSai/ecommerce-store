// Email sending interface. Providers implement EmailTransport (see
// transports/index.ts); the app only calls sendEmail() from ./index.ts.

export type EmailTemplate = "verify-email" | "existing-account";

export type EmailMessage = {
  to: string;
  template: EmailTemplate;
  subject: string;
  text: string;
  html: string;
  /** The message's main link, so the development transport can print it. */
  link: string;
};

export interface EmailTransport {
  /** Short identifier, e.g. "dev-console", "resend". */
  readonly name: string;
  /** Delivers the message or throws. Must not log the recipient, body or credentials. */
  send(message: EmailMessage): Promise<void>;
}
