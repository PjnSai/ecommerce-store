"use client";

import Link from "next/link";
import { useActionState, useState } from "react";
import { signUp, type SignUpFieldErrors, type SignUpState } from "@/app/actions/auth";
import { MAX_EMAIL_LENGTH, MAX_NAME_LENGTH } from "@/lib/validation";
import { PasswordField } from "./password-field";

const initialState: SignUpState = { status: "idle" };

const NEW_PASSWORD_HINT =
  "Use at least 8 characters. Three random words make a strong, memorable password.";

// NIST SP 800-63B-4 3.1.1: say why a password was refused and how to choose
// another. None of these depend on whether an account exists.
const PASSWORD_ERRORS: Record<NonNullable<SignUpFieldErrors["password"]>, string> = {
  too_short: "Use at least 8 characters.",
  too_long: "Use 128 characters or fewer.",
  invalid: "This password contains characters we can't accept. Please choose another.",
  common_password: "This password is too common and easy to guess. Try three random words instead.",
  context_password:
    "This password is too close to your name, your email address or our name. Please choose something unrelated.",
  breached_password:
    "This password has appeared in a known data breach, so it isn't safe to use. Please choose a different one.",
};

const FORM_ERRORS: Partial<Record<SignUpState["status"], string>> = {
  limited: "Too many attempts. Please try again later or contact client services.",
  unavailable: "Account creation is temporarily unavailable. Please try again later.",
  error: "Something went wrong. Please try again.",
};

/**
 * Sign-up form. Posts to a Server Action, so it submits as POST before
 * JavaScript loads. Responses never echo input, so name and email are kept
 * client-side: they are uncontrolled with `defaultValue` tracking what was
 * typed, because React resets the form after an action and a controlled
 * input would be left blank. The password has no default, so it is cleared.
 */
export function SignUpForm() {
  const [state, formAction, pending] = useActionState(signUp, initialState);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");

  if (state.status === "submitted") {
    return (
      <div className="stack gap-4" role="status">
        <h2 className="text-lg">Check your email</h2>
        <p className="text-muted">
          If this address can be used for a new account, we&apos;ve sent a link to confirm it. The link
          works for 24 hours.
        </p>
        <p className="text-muted">
          No email?{" "}
          <Link href="/verify-email" className="link">
            Send a new link
          </Link>
        </p>
      </div>
    );
  }

  const errors = state.status === "invalid" ? state.errors : {};
  const formError = FORM_ERRORS[state.status];

  return (
    <form action={formAction} className="stack gap-6">
      {formError && (
        <p className="text-sm text-danger" role="alert">
          {formError}
        </p>
      )}

      <div className="stack gap-1">
        <label htmlFor="sign-up-name" className="meta">
          Name
        </label>
        <input
          id="sign-up-name"
          name="name"
          type="text"
          required
          maxLength={MAX_NAME_LENGTH}
          autoComplete="name"
          className="field"
          defaultValue={name}
          onChange={(event) => setName(event.target.value)}
          aria-invalid={errors.name ? true : undefined}
          aria-describedby={errors.name ? "sign-up-name-error" : undefined}
        />
        {errors.name && (
          <p id="sign-up-name-error" className="text-sm text-danger" role="alert">
            Please enter your name.
          </p>
        )}
      </div>

      <div className="stack gap-1">
        <label htmlFor="sign-up-email" className="meta">
          Email address
        </label>
        <input
          id="sign-up-email"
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
          aria-invalid={errors.email ? true : undefined}
          aria-describedby={errors.email ? "sign-up-email-error" : undefined}
        />
        {errors.email && (
          <p id="sign-up-email-error" className="text-sm text-danger" role="alert">
            Please enter a valid email address.
          </p>
        )}
      </div>

      <PasswordField
        label="Password"
        autoComplete="new-password"
        hint={NEW_PASSWORD_HINT}
        error={errors.password ? PASSWORD_ERRORS[errors.password] : undefined}
      />

      {/* Honeypot for bots: hidden from people and assistive technology. */}
      <div aria-hidden="true" className="absolute -left-[9999px] h-px w-px overflow-hidden">
        <label>
          Company
          <input type="text" name="company" tabIndex={-1} autoComplete="off" />
        </label>
      </div>

      <button type="submit" className="btn btn-primary btn-block mt-2" disabled={pending}>
        {pending ? "Creating account…" : "Create account"}
      </button>
    </form>
  );
}
