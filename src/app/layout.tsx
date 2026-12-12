import type { Metadata, Viewport } from "next";
import { Inter_Tight } from "next/font/google";
import { Suspense } from "react";
import { AccountMenu, MobileAccountLinks } from "@/components/auth/account-menu";
import { SiteFooter } from "@/components/site-footer";
import { SiteHeader } from "@/components/site-header";
import { site } from "@/lib/content";
import { getCurrentUser } from "@/lib/session";
import "./globals.css";

// Single neutral grotesk for everything; the system uses one weight (400).
const sans = Inter_Tight({
  variable: "--font-sans-base",
  subsets: ["latin"],
  weight: ["400"],
  display: "swap",
});

export const metadata: Metadata = {
  title: { default: site.name, template: `%s — ${site.name}` },
  description: site.tagline,
};

export const viewport: Viewport = {
  themeColor: "#ffffff",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className={`${sans.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col">
        <a
          href="#main"
          className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:bg-paper focus:px-4 focus:py-2"
        >
          Skip to content
        </a>
        <SiteHeader
          account={
            <Suspense fallback={<AccountMenu user={null} />}>
              <HeaderAccount />
            </Suspense>
          }
          mobileAccount={
            <Suspense fallback={<MobileAccountLinks user={null} />}>
              <DrawerAccount />
            </Suspense>
          }
        />
        <main id="main" className="flex-1">
          {children}
        </main>
        <SiteFooter />
      </body>
    </html>
  );
}

// The session is read at request time, so these stream in behind Suspense
// (signed-out fallback) and the rest of the layout stays in the static shell.
// getCurrentUser is memoised per request, so both slots share one read.
async function HeaderAccount() {
  return <AccountMenu user={await getCurrentUser()} />;
}

async function DrawerAccount() {
  return <MobileAccountLinks user={await getCurrentUser()} />;
}
