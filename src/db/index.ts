import { neon } from "@neondatabase/serverless";
import { drizzle } from "drizzle-orm/neon-http";
import * as authSchema from "./schema";
import * as catalogSchema from "./catalog-schema";
import * as securitySchema from "./security-schema";

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is not set");
}

const sql = neon(process.env.DATABASE_URL);

export const db = drizzle(sql, {
  schema: { ...authSchema, ...catalogSchema, ...securitySchema },
});
