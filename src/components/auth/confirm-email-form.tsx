"use client";

import Link from "next/link";
import { useActionState } from "react";
import { confirmEmail, type ConfirmEmailState } from "@/app/actions/auth";
import { PasswordField } from "./password-field";
import { ResendVerificationForm } from "./resend-verification-form";

const initialState: ConfirmEmailState = { status: "idle" };

/**
 * Confirms an email address with the link's token and the account password.
 * Showing this form never touches the database, so link scanners and
 * prefetchers can't use up the token; only the POST does.
 */
export function ConfirmEmailForm({ token }: { token: string }) {
  const [state, formAction, pending] = useActionState(confirmEmail, initialState);

  if (state.status === "invalid_link") {
    return <InvalidLink />;
  }

  if (state.status === "confirmed") {
    return (
      <div className="stack gap-4" role="status">
        <p>Your email address is confirmed.</p>
        <Link href="/sign-in" className="btn btn-primary btn-block">
          Sign in
        </Link>
      </div>
    );
  }

  return (
    <form action={formAction} className="stack gap-6">
      {state.status === "limited" && (
        <p className="text-sm text-danger" role="alert">
          Too many attempts. Please try again later or contact client services.
        </p>
      )}
      {state.status === "error" && (
        <p className="text-sm text-danger" role="alert">
          Something went wrong. Please try again.
        </p>
      )}
      <input type="hidden" name="token" value={token} />
      <PasswordField
        label="Password"
        autoComplete="current-password"
        hint="Enter the password you chose when you created your account."
        error={state.status === "wrong_password" ? "That password isn't right. Please try again." : undefined}
      />
      <button type="submit" className="btn btn-primary btn-block mt-2" disabled={pending}>
        {pending ? "Confirming…" : "Confirm and sign in"}
      </button>
    </form>
  );
}

/** A wrong, expired or used link, with a way to get a new one. */
export function InvalidLink() {
  return (
    <div className="stack gap-8">
      <p role="alert" className="text-danger">
        This link is invalid or has expired.
      </p>
      <div className="stack gap-4">
        <p className="text-muted">Enter your email address and we&apos;ll send a new link.</p>
        <ResendVerificationForm />
      </div>
    </div>
  );
}
