// App-owned security tables. Kept out of schema.ts because
// `npm run auth:generate` overwrites that file.
import { index, integer, pgTable, text, timestamp } from "drizzle-orm/pg-core";

/**
 * Fixed-window counters for auth throttling and the consecutive-failure lock
 * (see src/lib/throttle.ts). Better Auth's own `rate_limit` table can't be
 * used: Better Auth deletes its rows after its longest window (300 s).
 *
 * `key` is "<scope>:<HMAC>" (no raw emails or IPs). `expires_at` is the end of
 * the window; NULL means the row never expires (a locked account).
 */
export const authThrottle = pgTable(
  "auth_throttle",
  {
    key: text().primaryKey(),
    count: integer().notNull(),
    windowStart: timestamp("window_start", { withTimezone: true }).notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
  },
  (t) => [index("auth_throttle_expires_at_idx").on(t.expiresAt)],
);
