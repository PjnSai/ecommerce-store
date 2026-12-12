import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // UI components may render on the client: keep database, auth and query
  // modules (which hold credentials) out of them. Pass data in as props instead.
  {
    files: ["src/components/**/*.{ts,tsx}"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["@/db", "@/db/*", "@/lib/auth", "@/lib/queries", "**/db/*", "**/lib/auth", "**/lib/queries"],
              message: "Server-only module: load data in a server component or route and pass it as props.",
            },
            {
              // Auth internals: secrets, hashing, throttling, logging, email.
              // Some can't import "server-only" (auth.ts imports them and the
              // Better Auth CLI refuses it), so this rule is their guard.
              group: [
                "@/lib/session",
                "@/lib/throttle",
                "@/lib/password-policy",
                "@/lib/password-hash",
                "@/lib/auth-log",
                "@/lib/auth-keys",
                "@/lib/email",
                "@/lib/email/*",
                "@/lib/email-verification",
                "**/lib/session",
                "**/lib/throttle",
                "**/lib/password-policy",
                "**/lib/password-hash",
                "**/lib/auth-log",
                "**/lib/auth-keys",
                "**/lib/email",
                "**/lib/email/*",
                "**/lib/email-verification",
              ],
              message: "Server-only auth module: call it from a Server Action or server component and pass results as props.",
            },
          ],
        },
      ],
    },
  },
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
  ]),
]);

export default eslintConfig;
