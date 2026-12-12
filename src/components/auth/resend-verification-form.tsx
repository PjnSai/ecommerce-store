"use client";

import { useActionState, useState } from "react";
import { resendVerification, type ResendVerificationState } from "@/app/actions/auth";
import { MAX_EMAIL_LENGTH } from "@/lib/validation";

const initialState: ResendVerificationState = { status: "idle" };

const FORM_ERRORS: Partial<Record<ResendVerificationState["status"], string>> = {
  limited: "Too many attempts. Please try again later or contact client services.",
  unavailable: "Sending confirmation emails is temporarily unavailable. Please try again later.",
  error: "Something went wrong. Please try again.",
};

/**
 * Asks for a new confirmation link. The answer is the same whether or not the
 * address has an account, or still needs confirming.
 */
export function ResendVerificationForm() {
  const [state, formAction, pending] = useActionState(resendVerification, initialState);
  const [email, setEmail] = useState("");

  if (state.status === "sent") {
    return (
      <p role="status" className="text-muted">
        If an account with this address still needs confirming, we&apos;ve sent a new link. It works for 24
        hours, and any earlier link no longer works.
      </p>
    );
  }

  const invalid = state.status === "invalid";
  const formError = FORM_ERRORS[state.status];

  return (
    <form action={formAction} className="stack gap-6">
      {formError && (
        <p className="text-sm text-danger" role="alert">
          {formError}
        </p>
      )}
      <div className="stack gap-1">
        <label htmlFor="resend-email" className="meta">
          Email address
        </label>
        <input
          id="resend-email"
          name="email"
          type="email"
          required
          maxLength={MAX_EMAIL_LENGTH}
          autoComplete="email"
          inputMode="email"
          spellCheck={false}
          className="field"
          defaultValue={email}
          onChange={(event) => setEmail(event.target.value)}
          aria-invalid={invalid ? true : undefined}
          aria-describedby={invalid ? "resend-email-error" : undefined}
        />
        {invalid && (
          <p id="resend-email-error" className="text-sm text-danger" role="alert">
            Please enter a valid email address.
          </p>
        )}
      </div>
      <button type="submit" className="btn btn-secondary btn-block" disabled={pending}>
        {pending ? "Sending…" : "Send a new link"}
      </button>
    </form>
  );
}
