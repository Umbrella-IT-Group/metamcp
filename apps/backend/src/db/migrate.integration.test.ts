/**
 * Runs ./migrate.ts the way the container does, as its own process, against
 * databases made for the test on the server TEST_DATABASE_URL names.
 *
 * Opt-in like the other suites here; see
 * repositories/client-retention.integration.test.ts for the Docker setup.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

const BACKEND = path.resolve(__dirname, "../..");
const BIN = path.join(BACKEND, "node_modules/.bin");
const OURS = "migrate_test_ours";
const THEIRS = "migrate_test_theirs";
const BROKEN = "migrate_test_broken";

const urlOf = (database: string): string => {
  const url = new URL(TEST_DATABASE_URL as string);
  url.pathname = `/${database}`;
  return url.toString();
};

const query = async (database: string, sql: string) => {
  const client = new Client({ connectionString: urlOf(database) });
  await client.connect();
  try {
    return (await client.query(sql)).rows as Record<string, unknown>[];
  } finally {
    await client.end();
  }
};

const run = (command: string, args: string[], url: string, cwd = BACKEND) => {
  const { status, stderr } = spawnSync(path.join(BIN, command), args, {
    cwd,
    env: { ...process.env, DATABASE_URL: url },
    encoding: "utf8",
  });
  return { status, stderr };
};

const migrate = (url: string, cwd?: string) =>
  run(
    "tsx",
    [
      "--tsconfig",
      path.join(BACKEND, "tsconfig.json"),
      path.join(BACKEND, "src/db/migrate.ts"),
    ],
    url,
    cwd,
  );

const JOURNAL = `SELECT hash, created_at FROM drizzle.__drizzle_migrations ORDER BY id`;
const COLUMNS = `SELECT table_name, column_name, data_type, is_nullable, column_default
  FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 1, 2`;

describeIfDb("migrate.ts", () => {
  const admin = async (sql: string) => {
    const client = new Client({ connectionString: TEST_DATABASE_URL });
    await client.connect();
    try {
      await client.query(sql);
    } finally {
      await client.end();
    }
  };
  let dir: string;

  beforeAll(async () => {
    dir = mkdtempSync(path.join(tmpdir(), "migrate-test-"));
    for (const name of [OURS, THEIRS, BROKEN]) {
      await admin(`DROP DATABASE IF EXISTS ${name}`);
      await admin(`CREATE DATABASE ${name}`);
    }
  });

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    for (const name of [OURS, THEIRS, BROKEN]) {
      await admin(`DROP DATABASE IF EXISTS ${name}`);
    }
  });

  it("leaves the same database as drizzle-kit, and either carries on", async () => {
    expect(migrate(urlOf(OURS))).toEqual({ status: 0, stderr: "" });
    expect(run("drizzle-kit", ["migrate"], urlOf(THEIRS)).status).toBe(0);

    const journal = await query(OURS, JOURNAL);
    const columns = await query(OURS, COLUMNS);
    expect(journal.length).toBeGreaterThan(40);
    expect(journal).toEqual(await query(THEIRS, JOURNAL));
    expect(columns).toEqual(await query(THEIRS, COLUMNS));

    // Each on the database the other one made: nothing is applied again.
    expect(migrate(urlOf(THEIRS)).status).toBe(0);
    expect(run("drizzle-kit", ["migrate"], urlOf(OURS)).status).toBe(0);
    expect(await query(THEIRS, JOURNAL)).toEqual(journal);
    expect(await query(OURS, JOURNAL)).toEqual(journal);
  });

  it("says what failed and leaves the database as it was", async () => {
    const drizzle = path.join(dir, "drizzle");
    mkdirSync(path.join(drizzle, "meta"), { recursive: true });
    const entries = ["0000_good", "0001_bad"].map((tag, idx) => ({
      idx,
      version: "7",
      when: 1000 + idx,
      tag,
      breakpoints: true,
    }));
    writeFileSync(
      path.join(drizzle, "meta/_journal.json"),
      JSON.stringify({ version: "7", dialect: "postgresql", entries }),
    );
    writeFileSync(
      path.join(drizzle, "0000_good.sql"),
      `CREATE TABLE people (email text);--> statement-breakpoint
       INSERT INTO people VALUES ('a@example.com'), ('a@example.com');`,
    );
    writeFileSync(
      path.join(drizzle, "0001_bad.sql"),
      `-- Why this index.\nCREATE UNIQUE INDEX people_email ON people (email);`,
    );

    const { status, stderr } = migrate(urlOf(BROKEN), dir);
    expect(status).toBe(1);
    expect(stderr).toContain("Database migration failed: ");
    expect(stderr).toContain("code=23505 constraint=people_email");
    expect(stderr).toContain("Statement: CREATE UNIQUE INDEX people_email");
    // The database quotes the row that is in the way; the log must not.
    expect(stderr).not.toContain("a@example.com");
    expect(await query(BROKEN, COLUMNS)).toEqual([]);
    expect(await query(BROKEN, JOURNAL)).toEqual([]);
  });

  it("names a missing setting, a missing file and an unreachable server", () => {
    expect(migrate("").stderr).toContain("DATABASE_URL is not set");
    expect(migrate(urlOf(BROKEN), tmpdir()).stderr).toContain(
      "Can't find meta/_journal.json file",
    );
    const { status, stderr } = migrate("postgresql://u:hidden@127.0.0.1:1/x");
    expect(status).toBe(1);
    expect(stderr).toContain("code=ECONNREFUSED");
    expect(stderr).not.toContain("hidden");
  });
});
