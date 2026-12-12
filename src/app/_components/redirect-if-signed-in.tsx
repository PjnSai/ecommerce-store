import { redirect } from "next/navigation";
import { getCurrentUser } from "@/lib/session";

// Sends signed-in users away from the sign-in and sign-up pages.
//
// Render it as a sibling of the form inside <Suspense fallback={null}>, not
// around the form: the session is read at request time, so anything inside the
// boundary streams in later, and without JavaScript streamed content stays
// hidden. Keeping the form in the static shell keeps it usable without JS.
// When the redirect fires after the shell has been sent, Next adds a
// <meta http-equiv="refresh"> tag, so it also works without JS.
//
// Lives under src/app (not src/components), because components may not import
// @/lib/session (ESLint no-restricted-imports).
export async function RedirectIfSignedIn() {
  if (await getCurrentUser()) redirect("/");
  return null;
}
