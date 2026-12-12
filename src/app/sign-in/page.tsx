import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";
import { RedirectIfSignedIn } from "@/app/_components/redirect-if-signed-in";
import { SignInForm } from "@/components/auth/sign-in-form";

export const metadata: Metadata = {
  title: "Sign in",
  robots: { index: false, follow: false },
};

export default function SignInPage() {
  return (
    <section className="container-narrow section-xl">
      <Suspense fallback={null}>
        <RedirectIfSignedIn />
      </Suspense>
      <div className="mx-auto stack max-w-prose-sm gap-10">
        <header className="stack gap-2">
          <h1 className="heading-page">Sign in</h1>
          <p className="text-muted">Welcome back. Sign in with your email address and password.</p>
        </header>
        <SignInForm />
        <p className="border-t border-line pt-6 text-muted">
          New here?{" "}
          <Link href="/sign-up" className="link">
            Create an account
          </Link>
        </p>
      </div>
    </section>
  );
}
