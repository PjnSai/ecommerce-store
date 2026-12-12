"use client";

import { useId, useState } from "react";

type PasswordFieldProps = {
  label: string;
  autoComplete: "new-password" | "current-password";
  /** Shown under the field (e.g. the new-password guidance). */
  hint?: string;
  /** Error for this field; marks it invalid and is announced. */
  error?: string;
};

/**
 * Password input with a show/hide toggle. Paste and password managers are
 * allowed (NIST SP 800-63B-4, NCSC). It is uncontrolled, so the browser clears
 * it after each submission and the value is never kept in client state.
 */
export function PasswordField({ label, autoComplete, hint, error }: PasswordFieldProps) {
  const id = useId();
  const [visible, setVisible] = useState(false);
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [errorId, hintId].filter(Boolean).join(" ") || undefined;

  return (
    <div className="stack gap-1">
      <div className="flex items-baseline justify-between gap-4">
        <label htmlFor={id} className="meta">
          {label}
        </label>
        <button
          type="button"
          className="btn btn-text text-sm"
          aria-controls={id}
          aria-pressed={visible}
          onClick={() => setVisible((shown) => !shown)}
        >
          {visible ? "Hide password" : "Show password"}
        </button>
      </div>
      <input
        id={id}
        name="password"
        type={visible ? "text" : "password"}
        required
        autoComplete={autoComplete}
        autoCapitalize="none"
        autoCorrect="off"
        spellCheck={false}
        className="field"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
      />
      {error && (
        <p id={errorId} className="text-sm text-danger" role="alert">
          {error}
        </p>
      )}
      {hint && (
        <p id={hintId} className="meta">
          {hint}
        </p>
      )}
    </div>
  );
}
