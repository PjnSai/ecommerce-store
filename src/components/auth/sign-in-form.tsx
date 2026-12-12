"use client";

import Link from "next/link";
import { useActionState, useState } from "react";
import { signIn, type SignInState } from "@/app/actions/auth";
import { MAX_EMAIL_LENGTH } from "@/lib/validation";
import { PasswordField } from "./password-field";

const initialState: SignInState = { status: "idle" };

/**
 * Sign-in form. Unknown email, wrong password and an unconfirmed account all
 * get the same message, so it can't reveal whether an address is registered.
 * The email is kept after an attempt (`defaultValue` tracks what was typed,
 * which React's post-action form reset restores); the password is cleared.
 */
export function SignInForm() {
  const [state, formAction, pending] = useActionState(signIn, initialState);
  const [email, setEmail] = useState("");
  const failed = state.status === "failed";

  return (
    <form action={formAction} className="stack gap-6">
      {failed && (
        <div id="sign-in-error" className="stack gap-2 text-sm text-danger" role="alert">
          <p>
            We couldn&apos;t sign you in. Check your email and password. If you&apos;ve just created an
            account, confirm your email address first using the link we sent.
          </p>
          <p>
            <Link href="/verify-email" className="link">
              Resend confirmation email
            </Link>
          </p>
        </div>
      )}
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

      <div className="stack gap-1">
        <label htmlFor="sign-in-email" className="meta">
          Email address
        </label>
        <input
          id="sign-in-email"
          name="email"
          type="email"
          required
          maxLength={MAX_EMAIL_LENGTH}
          autoComplete="username"
          inputMode="email"
          spellCheck={false}
          className="field"
          defaultValue={email}
          onChange={(event) => setEmail(event.target.value)}
          aria-invalid={failed ? true : undefined}
          aria-describedby={failed ? "sign-in-error" : undefined}
        />
      </div>

      <PasswordField label="Password" autoComplete="current-password" />

      <label className="flex items-center gap-3 text-base">
        <input type="checkbox" name="remember" className="size-4 accent-ink" />
        Keep me signed in
      </label>

      <button type="submit" className="btn btn-primary btn-block mt-2" disabled={pending}>
        {pending ? "Signing in…" : "Sign in"}
      </button>
    </form>
  );
}
