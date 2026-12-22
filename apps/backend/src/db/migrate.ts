/**
 * Applies the pending database migrations and exits: 0 when the database is up
 * to date, 1 when it is not. docker-entrypoint.sh runs it, built as
 * dist/migrate.js, before either server starts.
 *
 * The work is drizzle-orm's own migrator, the function `drizzle-kit migrate`
 * calls, with the same journal table, so a database one of them has migrated
 * carries on with the other. drizzle-kit stays a development tool (it writes
 * the migrations): in the image it would bring esbuild and tsx with it, and it
 * exits 1 without saying what the database answered.
 *
 * DATABASE_URL, never the runtime role (./runtime-connection): migrations
 * create and alter tables. One transaction holds every pending migration, so a
 * failure leaves the database as it was.
 */
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Client } from "pg";

import { describeDbError } from "@/lib/db-error-summary";

/**
 * What to print. The database's own message can quote a row, so its code and
 * the names it gives stand in for it (db-error-summary.ts), with the statement
 * that failed, which is text from drizzle/*.sql. An error with neither a code
 * nor a query is a missing file or setting, and its message is the diagnosis.
 */
function describeFailure(error: unknown): string {
  const { code, query } = error as { code?: unknown; query?: unknown };
  if (code === undefined && query === undefined && error instanceof Error) {
    return error.message;
  }
  // Without the comment lines, which in our files run to a page.
  const statement =
    typeof query === "string"
      ? `\nStatement: ${query.replace(/^\s*--.*$/gm, "").trim()}`
      : "";
  return `${describeDbError(error)}${statement}`;
}

async function main(): Promise<void> {
  const { DATABASE_URL, POSTGRES_CA_CERT } = process.env;
  if (!DATABASE_URL) throw new Error("DATABASE_URL is not set");
  const client = new Client({
    connectionString: DATABASE_URL,
    ...(POSTGRES_CA_CERT && {
      ssl: { ca: POSTGRES_CA_CERT, rejectUnauthorized: true },
    }),
  });
  await client.connect();
  try {
    await migrate(drizzle(client), { migrationsFolder: "drizzle" });
  } finally {
    await client.end();
  }
}

main().catch((error: unknown) => {
  console.error(`Database migration failed: ${describeFailure(error)}`);
  process.exitCode = 1;
});
