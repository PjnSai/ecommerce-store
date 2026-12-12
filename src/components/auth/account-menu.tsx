import Link from "next/link";
import { signOut } from "@/app/actions/auth";
import { UserIcon } from "../icons";

/** Only what the header may show about the signed-in user. */
export type AccountSummary = { name: string; email: string };

const MENU_ID = "account-menu";

/**
 * Desktop header account control. Signed in, the icon opens a native popover
 * (works without JavaScript; Esc, light dismiss and focus return are built in).
 */
export function AccountMenu({ user }: { user: AccountSummary | null }) {
  if (!user) {
    return (
      <Link href="/sign-in" className="link-nav mx-3">
        Sign in
      </Link>
    );
  }

  return (
    <>
      <button type="button" className="btn-icon" popoverTarget={MENU_ID} aria-label="Account">
        <UserIcon />
      </button>
      <div
        id={MENU_ID}
        popover="auto"
        aria-label="Account"
        className="fixed inset-auto right-gutter top-header m-0 w-72 border border-line bg-paper p-6 text-ink"
      >
        <p className="truncate">{user.name}</p>
        <p className="meta truncate">{user.email}</p>
        <hr className="divider my-5" />
        <form action={signOut}>
          <button type="submit" className="btn btn-secondary btn-sm btn-block">
            Sign out
          </button>
        </form>
      </div>
    </>
  );
}

/** Account links at the bottom of the mobile drawer. */
export function MobileAccountLinks({ user }: { user: AccountSummary | null }) {
  if (!user) {
    return (
      <>
        <li>
          <Link href="/sign-in" className="link-plain">
            Sign in
          </Link>
        </li>
        <li>
          <Link href="/sign-up" className="link-plain">
            Create account
          </Link>
        </li>
      </>
    );
  }

  return (
    <li className="stack gap-3">
      <span className="truncate text-ink">{user.name}</span>
      <form action={signOut}>
        <button type="submit" className="btn btn-text text-base text-muted">
          Sign out
        </button>
      </form>
    </li>
  );
}
