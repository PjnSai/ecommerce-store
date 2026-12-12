import type { Metadata } from "next";
import { Suspense } from "react";
import { ConfirmEmailForm, InvalidLink } from "@/components/auth/confirm-email-form";
import { ResendVerificationForm } from "@/components/auth/resend-verification-form";
import { parseVerificationToken } from "@/lib/validation";

export const metadata: Metadata = {
  title: "Confirm your email address",
  robots: { index: false, follow: false },
};

// GET never touches the database: it only checks the token's shape and puts
// it in a hidden field. The confirmEmail action (POST) checks and consumes it.
export default function VerifyEmailPage({ searchParams }: PageProps<"/verify-email">) {
  return (
    <section className="container-narrow section-xl">
      <div className="mx-auto stack max-w-prose-sm gap-10">
        <Suspense fallback={<div className="min-h-64" />}>
          <VerifyEmailContent searchParams={searchParams} />
        </Suspense>
      </div>
    </section>
  );
}

async function VerifyEmailContent({ searchParams }: Pick<PageProps<"/verify-email">, "searchParams">) {
  const { token: raw } = await searchParams;

  // No token: the "send a new link" page, linked from sign-up and sign-in.
  if (raw === undefined) {
    return (
      <>
        <header className="stack gap-2">
          <h1 className="heading-page">Resend confirmation email</h1>
          <p className="text-muted">
            Enter the email address you signed up with and we&apos;ll send a new link to confirm it.
          </p>
        </header>
        <ResendVerificationForm />
      </>
    );
  }

  const token = parseVerificationToken(Array.isArray(raw) ? undefined : raw);
  return (
    <>
      <header className="stack gap-2">
        <h1 className="heading-page">Confirm your email address</h1>
        {token.ok && <p className="text-muted">Enter your password to confirm your address and sign in.</p>}
      </header>
      {/* Only a well-formed token is put back into the page. */}
      {token.ok ? <ConfirmEmailForm token={`${token.userId}.${token.secret}`} /> : <InvalidLink />}
    </>
  );
}
