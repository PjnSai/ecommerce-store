import "server-only";
import { site } from "@/lib/content";
import type { EmailMessage } from "./types";

// Fixed email copy. Rules (see CLAUDE.md):
// - no user-supplied text (not even the name), so nobody can inject content
//   or phishing links into mail we send;
// - links come only from configured URLs, never request headers, so a forged
//   Host header can't point them elsewhere;
// - no tracking pixels or remote images.

/** Absolute base URL for links in emails, from configuration only. */
export function appBaseUrl(): URL {
  const configured = process.env.BETTER_AUTH_URL || process.env.NEXT_PUBLIC_APP_URL;
  if (configured) return new URL(configured);
  if (process.env.NODE_ENV === "production") {
    throw new Error("BETTER_AUTH_URL must be set to build email links.");
  }
  return new URL("http://localhost:3000");
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function html(paragraphs: string[], link: { href: string; label: string }): string {
  const body = paragraphs.map((p) => `<p style="margin:0 0 16px">${escapeHtml(p)}</p>`).join("");
  const button = `<p style="margin:0 0 16px"><a href="${escapeHtml(link.href)}" style="color:#1c1b1b">${escapeHtml(link.label)}</a></p>`;
  return `<!doctype html><html><body style="font-family:Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#1c1b1b">${body}${button}</body></html>`;
}

export function verifyEmailMessage(to: string, token: string, lifetimeHours: number): EmailMessage {
  const link = new URL("/verify-email", appBaseUrl());
  link.searchParams.set("token", token);
  const href = link.toString();
  const intro = `Confirm your email address to finish creating your ${site.name} account.`;
  const details = `The link works once and expires in ${lifetimeHours} hours. You'll be asked for the password you chose.`;
  const ignore = "If you didn't create an account, you can ignore this email.";
  return {
    to,
    template: "verify-email",
    subject: `Confirm your email address — ${site.name}`,
    text: `${intro}\n\n${href}\n\n${details}\n\n${ignore}\n`,
    html: html([intro, details, ignore], { href, label: "Confirm your email address" }),
    link: href,
  };
}

export function existingAccountMessage(to: string): EmailMessage {
  const href = new URL("/sign-in", appBaseUrl()).toString();
  const intro = `Someone tried to create a ${site.name} account with this email address.`;
  const yours = "If that was you, you already have an account and can sign in. If you've forgotten your password, contact client services.";
  const ignore = "If it wasn't you, you can ignore this email. Your account hasn't changed.";
  return {
    to,
    template: "existing-account",
    subject: `You already have a ${site.name} account`,
    text: `${intro}\n\n${yours}\n\n${href}\n\n${ignore}\n`,
    html: html([intro, yours, ignore], { href, label: "Sign in" }),
    link: href,
  };
}
