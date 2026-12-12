import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { RedirectIfSignedIn } from "@/app/_components/redirect-if-signed-in";
import { SignUpForm } from "@/components/auth/sign-up-form";

export const metadata: Metadata = {
  title: "Create an account",
  robots: { index: false, follow: false },
};

export default function SignUpPage() {
  return (
    <section className="container-narrow section-xl">
      <Suspense fallback={null}>
        <RedirectIfSignedIn />
      </Suspense>
      <div className="mx-auto stack max-w-prose-sm gap-10">
        <header className="stack gap-2">
          <h1 className="heading-page">Create an account</h1>
          <p className="text-muted">
            We&apos;ll email you a link to confirm your address before you can sign in.
          </p>
        </header>
        <SignUpForm />
        <p className="border-t border-line pt-6 text-muted">
          Already have an account?{" "}
          <Link href="/sign-in" className="link">
            Sign in
          </Link>
        </p>
      </div>
    </section>
  );
}
