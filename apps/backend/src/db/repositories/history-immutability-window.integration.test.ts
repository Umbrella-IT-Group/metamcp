/**
 * The configurable immutability window (migration 0049) against a REAL
 * Postgres, end to end through `scripts/ensure-history-window.sh`.
 *
 * The claim: with HISTORY_IMMUTABILITY_DAYS=7 written by the owner script, the
 * retention sweepers of BOTH tables delete a row older than 7 days and still
 * refuse one younger than 7; with the variable unset or invalid the window is
 * 30 again, exactly as before the migration. The 30-day default path is
 * covered by gateway-events-immutability and tool-call-audit-immutability.
 *
 * That the runtime role cannot write the window is asserted in
 * ensure-runtime-role.integration.test.ts, where that role exists.
 *
 * GATING: opt-in via TEST_DATABASE_URL, like the sibling suites, and the role
 * must be able to run the script's psql (superuser/owner of a throwaway DB).
 * The suite changes the window for its duration and restores 30 afterwards;
 * it holds the shared integration advisory lock so no other suite sees 7. The
 * in-window rows it inserts cannot be cleaned up (that is the property under
 * test), so point it at a disposable database.
 */

import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";

import { Client } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { INTEGRATION_DB_LOCK_KEY } from "./integration-db-lock";

const execFileAsync = promisify(execFile);

const MIGRATION_PATH = path.resolve(
  __dirname,
  "../../../drizzle/0049_history_immutability_window.sql",
);
const JOURNAL_PATH = path.resolve(
  __dirname,
  "../../../drizzle/meta/_journal.json",
);
const SCRIPT_PATH = path.resolve(
  __dirname,
  "../../../../../scripts/ensure-history-window.sh",
);

describe("migration 0049 — static", () => {
  const sql = readFileSync(MIGRATION_PATH, "utf8")
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("--"))
    .join("\n");

  it("reads the window from the table in both triggers, with no 30-day literal left", () => {
    expect(sql).toContain(
      "CREATE OR REPLACE FUNCTION gateway_events_block_recent_delete",
    );
    expect(sql).toContain(
      "CREATE OR REPLACE FUNCTION tool_call_audit_block_recent_delete",
    );
    expect((sql.match(/history_immutability_days\(\)/g) ?? []).length).toBe(3);
    expect(sql).not.toMatch(/interval '30 days'/);
    // Absent row means the pre-0049 behaviour.
    expect(sql).toMatch(
      /COALESCE\(\(SELECT days FROM public\.history_immutability[^)]*\), 30\)/,
    );
  });

  it("inserts no row, so a deployment that never opts in keeps 30", () => {
    expect(sql).not.toMatch(/INSERT INTO/i);
  });

  it("is registered in the journal after every earlier entry", () => {
    const journal = JSON.parse(readFileSync(JOURNAL_PATH, "utf8")) as {
      entries: { idx: number; when: number; tag: string }[];
    };
    const [entry] = journal.entries.filter(
      (e) => e.tag === "0049_history_immutability_window",
    );
    expect(entry).toBeDefined();
    expect(entry.idx).toBe(48);
    const maxEarlier = Math.max(
      ...journal.entries.filter((e) => e.idx < 48).map((e) => e.when),
    );
    expect(entry.when).toBeGreaterThan(maxEarlier);
  });
});

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

type Db = Awaited<typeof import("../index")>["db"];

let db: Db;
let gatewayEventsRepository: (typeof import("./gateway-events.repo"))["gatewayEventsRepository"];
let toolCallAuditRepository: (typeof import("./tool-call-audit.repo"))["toolCallAuditRepository"];

async function runWindowScript(
  value: string | undefined,
): Promise<{ out: string }> {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    DATABASE_URL: TEST_DATABASE_URL,
  };
  if (value === undefined) {
    delete env.HISTORY_IMMUTABILITY_DAYS;
  } else {
    env.HISTORY_IMMUTABILITY_DAYS = value;
  }
  const { stdout, stderr } = await execFileAsync("sh", [SCRIPT_PATH], { env });
  return { out: `${stdout}\n${stderr}` };
}

describeIfDb("configurable immutability window against a REAL postgres", () => {
  const run = Date.now();
  let owner: Client;

  async function windowDays(): Promise<number> {
    const { rows } = await owner.query<{ d: number }>(
      "SELECT history_immutability_days() AS d",
    );
    return rows[0].d;
  }

  async function expectRefusedWith(query: Promise<unknown>, pattern: RegExp) {
    let raised: unknown;
    try {
      await query;
    } catch (error) {
      raised = error;
    }
    expect(raised).toBeDefined();
    const cause = (raised as { cause?: { message?: string } }).cause;
    expect(cause?.message ?? String(raised)).toMatch(pattern);
  }

  beforeAll(async () => {
    if (!TEST_DATABASE_URL) return;
    process.env.DATABASE_URL = TEST_DATABASE_URL;

    owner = new Client({ connectionString: TEST_DATABASE_URL });
    await owner.connect();
    await owner.query(`SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})`);

    ({ db } = await import("../index"));
    ({ gatewayEventsRepository } = await import("./gateway-events.repo"));
    ({ toolCallAuditRepository } = await import("./tool-call-audit.repo"));
  }, 60_000);

  afterAll(async () => {
    if (!owner) return;
    // Leave the database on the shipped default for whatever runs next.
    await runWindowScript(undefined);
    await owner.query(`SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})`);
    await owner.end();

    if (db) {
      const { pool } = await import("../index");
      const { gatewayEventsPool } = await import("../gateway-events-db");
      await Promise.all([pool.end(), gatewayEventsPool.end()]);
    }
  });

  it("is 30 when no row exists (a deployment that never opts in)", async () => {
    await owner.query("DELETE FROM history_immutability");
    expect(await windowDays()).toBe(30);
  });

  it("is 30 after the script runs with the variable unset, and replaces a stale value", async () => {
    await runWindowScript("7");
    expect(await windowDays()).toBe(7);

    await runWindowScript(undefined);
    expect(await windowDays()).toBe(30);
  });

  it.each([["0"], ["-3"], ["7d"], ["abc"], ["36501"], ["99999999999"]])(
    "falls back to 30 with a warning for the invalid value %o",
    async (bad) => {
      await runWindowScript("7");
      const { out } = await runWindowScript(bad);
      expect(await windowDays()).toBe(30);
      expect(out).toContain("HISTORY_IMMUTABILITY_DAYS");
      expect(out).toContain("using 30");
    },
  );

  describe("with HISTORY_IMMUTABILITY_DAYS=7", () => {
    const geYoung = `itest-win7-ge-young-${run}`;
    const geOld = `itest-win7-ge-old-${run}`;
    const tcYoung = `itest-win7-tc-young-${run}`;
    const tcOld = `itest-win7-tc-old-${run}`;

    beforeAll(async () => {
      if (!TEST_DATABASE_URL) return;
      await runWindowScript("7");
      await db.execute(
        `INSERT INTO gateway_events (occurred_at, category, message, server_name) VALUES
           (now() - interval '6 days', 'system', 'young', '${geYoung}'),
           (now() - interval '8 days', 'system', 'old',   '${geOld}')` as never,
      );
      await db.execute(
        `INSERT INTO tool_call_audit (called_at, server_name, tool_name, success) VALUES
           (now() - interval '6 days', '${tcYoung}', 'young_tool', true),
           (now() - interval '8 days', '${tcOld}',   'old_tool',   true)` as never,
      );
    });

    it("reports a 7-day window", async () => {
      expect(await windowDays()).toBe(7);
    });

    it("refuses a DELETE of a 6-day-old row in both tables, naming the window", async () => {
      await expectRefusedWith(
        db.execute(
          `DELETE FROM gateway_events WHERE server_name = '${geYoung}'` as never,
        ),
        /immutable for 7 days/,
      );
      await expectRefusedWith(
        db.execute(
          `DELETE FROM tool_call_audit WHERE server_name = '${tcYoung}'` as never,
        ),
        /immutable for 7 days/,
      );
    });

    it("still refuses UPDATE and TRUNCATE at any age", async () => {
      await expectRefusedWith(
        db.execute(
          `UPDATE gateway_events SET message = 'x' WHERE server_name = '${geOld}'` as never,
        ),
        /append-only/,
      );
      await expectRefusedWith(
        db.execute(`TRUNCATE TABLE tool_call_audit` as never),
        /append-only/,
      );
    });

    it("gateway_events: the sweeper at 7 days prunes the 8-day row and leaves the 6-day one", async () => {
      await expect(
        gatewayEventsRepository.pruneOlderThan(7),
      ).resolves.toBeUndefined();

      const old = await db.execute(
        `SELECT 1 FROM gateway_events WHERE server_name = '${geOld}'` as never,
      );
      const young = await db.execute(
        `SELECT 1 FROM gateway_events WHERE server_name = '${geYoung}'` as never,
      );
      expect(old.rows).toHaveLength(0);
      expect(young.rows).toHaveLength(1);
    });

    it("tool_call_audit: the pruner at 7 days prunes the 8-day row and leaves the 6-day one", async () => {
      await expect(
        toolCallAuditRepository.pruneOlderThan(7),
      ).resolves.toBeUndefined();

      const old = await db.execute(
        `SELECT 1 FROM tool_call_audit WHERE server_name = '${tcOld}'` as never,
      );
      const young = await db.execute(
        `SELECT 1 FROM tool_call_audit WHERE server_name = '${tcYoung}'` as never,
      );
      expect(old.rows).toHaveLength(0);
      expect(young.rows).toHaveLength(1);
    });

    it("a retention below the window still rolls back whole (the TS clamp exists for this)", async () => {
      const mid = `itest-win7-mid-${run}`;
      const aged = `itest-win7-aged-${run}`;
      await db.execute(
        `INSERT INTO tool_call_audit (called_at, server_name, tool_name, success) VALUES
           (now() - interval '3 days',  '${mid}',  'mid_tool',  true),
           (now() - interval '200 days', '${aged}', 'aged_tool', true)` as never,
      );

      await expect(toolCallAuditRepository.pruneOlderThan(1)).rejects.toThrow();

      const rows = await db.execute(
        `SELECT server_name FROM tool_call_audit WHERE server_name IN ('${mid}', '${aged}')` as never,
      );
      expect(rows.rows).toHaveLength(2);
    });
  });

  /**
   * The mismatch the sweepers must survive: the app believes the window is 7
   * (env), the database still enforces 30 (the boot write was skipped, or the
   * env changed without a recreate). A raw prune at 7 spans the trigger
   * boundary and rolls back whole; `pruneRetention` raises it to the enforced
   * window, so the aged tail is still reclaimed.
   */
  describe("env window 7 but the database still enforces 30", () => {
    const geMid = `itest-stale-ge-mid-${run}`;
    const geAged = `itest-stale-ge-aged-${run}`;
    const tcMid = `itest-stale-tc-mid-${run}`;
    const tcAged = `itest-stale-tc-aged-${run}`;

    beforeAll(async () => {
      if (!TEST_DATABASE_URL) return;
      await runWindowScript(undefined);
      await db.execute(
        `INSERT INTO gateway_events (occurred_at, category, message, server_name) VALUES
           (now() - interval '8 days',  'system', 'mid',  '${geMid}'),
           (now() - interval '90 days', 'system', 'aged', '${geAged}')` as never,
      );
      await db.execute(
        `INSERT INTO tool_call_audit (called_at, server_name, tool_name, success) VALUES
           (now() - interval '8 days',  '${tcMid}',  'mid_tool',  true),
           (now() - interval '90 days', '${tcAged}', 'aged_tool', true)` as never,
      );
    });

    async function count(table: string, marker: string): Promise<number> {
      const res = await db.execute(
        `SELECT 1 FROM ${table} WHERE server_name = '${marker}'` as never,
      );
      return res.rows.length;
    }

    it("a raw prune at 7 rolls back whole and reclaims nothing (the failure being guarded)", async () => {
      await expect(gatewayEventsRepository.pruneOlderThan(7)).rejects.toThrow();
      await expect(toolCallAuditRepository.pruneOlderThan(7)).rejects.toThrow();
      expect(await count("gateway_events", geAged)).toBe(1);
      expect(await count("tool_call_audit", tcAged)).toBe(1);
    });

    it("gateway_events: pruneRetention(7) prunes at the enforced 30 days and keeps the 8-day row", async () => {
      await expect(
        gatewayEventsRepository.pruneRetention(7),
      ).resolves.toBeUndefined();
      expect(await count("gateway_events", geAged)).toBe(0);
      expect(await count("gateway_events", geMid)).toBe(1);
    });

    it("tool_call_audit: pruneRetention(7) prunes at the enforced 30 days and keeps the 8-day row", async () => {
      await expect(
        toolCallAuditRepository.pruneRetention(7),
      ).resolves.toBeUndefined();
      expect(await count("tool_call_audit", tcAged)).toBe(0);
      expect(await count("tool_call_audit", tcMid)).toBe(1);
    });
  });

  it("returns to 30 days when the variable is removed: an 8-day row is refused again", async () => {
    await runWindowScript("7");
    await runWindowScript(undefined);

    const marker = `itest-back30-${run}`;
    await db.execute(
      `INSERT INTO gateway_events (occurred_at, category, message, server_name)
       VALUES (now() - interval '8 days', 'system', 'x', '${marker}')` as never,
    );
    await expectRefusedWith(
      db.execute(
        `DELETE FROM gateway_events WHERE server_name = '${marker}'` as never,
      ),
      /immutable for 30 days/,
    );
  });
});
