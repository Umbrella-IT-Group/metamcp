/**
 * REAL-POSTGRES integration test for the count behind the cap on standing
 * pending self-registrations, `oauthRepository.countPendingDcrClients`
 * (routers/oauth/dcr-pending-cap.ts).
 *
 * WHY THIS FILE EXISTS. The registration route's tests replace the repository
 * with a mock, so they pin what the route does with a count but cannot tell
 * whether the statement counts the right rows. The cap's meaning is in two
 * places: the predicates (exactly the rows the retention sweep reaps, `dcr`
 * and `pending`, so an approved, rejected, administrator-created, client
 * metadata document or NULL-provenance row never takes a slot) and the LIMIT
 * (the count is read over a bounded subquery, so answering "is the cap
 * reached" never scans an anonymous-writable table in full). Reversing a
 * predicate or dropping the LIMIT leaves the unit suite green.
 *
 * Counts are taken relative to a baseline read before seeding, so a row left
 * in a developer's database by another suite cannot make this flap.
 *
 * GATING: opt-in via TEST_DATABASE_URL, the same as
 * ./client-retention.integration.test.ts (see the top of that file for the
 * Docker setup).
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { INTEGRATION_DB_LOCK_KEY } from "./integration-db-lock";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

const CALLBACK = "http://localhost:53682/callback";
const BIG = 100_000;

const PENDING_ONE = "mcp_client_pendingcount_pending_one";
const PENDING_TWO = "mcp_client_pendingcount_pending_two";
const PENDING_THREE = "mcp_client_pendingcount_pending_three";
const APPROVED_DCR = "mcp_client_pendingcount_approved_dcr";
const REJECTED_DCR = "mcp_client_pendingcount_rejected_dcr";
const ADMIN_PENDING = "mcp_client_pendingcount_admin_pending";
const LEGACY_PENDING = "mcp_client_pendingcount_legacy_pending";
const CIMD_APPROVED = "mcp_client_pendingcount_cimd_approved";

const ALL_IDS = [
  PENDING_ONE,
  PENDING_TWO,
  PENDING_THREE,
  APPROVED_DCR,
  REJECTED_DCR,
  ADMIN_PENDING,
  LEGACY_PENDING,
  CIMD_APPROVED,
];

type Db = Awaited<typeof import("../index")>["db"];
type Pool = Awaited<typeof import("../index")>["pool"];
type Schema = typeof import("../schema");

let db: Db;
let pool: Pool;
let schema: Schema;
let oauthRepository: (typeof import("./oauth.repo"))["oauthRepository"];
let inArray: (typeof import("drizzle-orm"))["inArray"];
let baseline = 0;

beforeAll(async () => {
  if (!TEST_DATABASE_URL) return;

  // db/index reads DATABASE_URL at import time, so it is set before the first
  // dynamic import below.
  process.env.DATABASE_URL = TEST_DATABASE_URL;

  ({ db, pool } = await import("../index"));
  schema = await import("../schema");
  ({ oauthRepository } = await import("./oauth.repo"));
  ({ inArray } = await import("drizzle-orm"));

  // See ./integration-db-lock: other integration suites TRUNCATE the same
  // tables from parallel vitest workers.
  await db.execute(
    `SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})` as never,
  );

  await cleanup();
  baseline = await oauthRepository.countPendingDcrClients(BIG);

  const row = (
    client_id: string,
    source: "dcr" | "admin" | "cimd" | null,
    status: "approved" | "pending" | "rejected",
  ) => ({
    client_id,
    client_name: client_id,
    redirect_uris: [CALLBACK],
    registration_source: source,
    approval_status: status,
    rejected_at: status === "rejected" ? new Date() : null,
  });
  await db
    .insert(schema.oauthClientsTable)
    .values([
      row(PENDING_ONE, "dcr", "pending"),
      row(PENDING_TWO, "dcr", "pending"),
      row(PENDING_THREE, "dcr", "pending"),
      row(APPROVED_DCR, "dcr", "approved"),
      row(REJECTED_DCR, "dcr", "rejected"),
      row(ADMIN_PENDING, "admin", "pending"),
      row(LEGACY_PENDING, null, "pending"),
      row(CIMD_APPROVED, "cimd", "approved"),
    ]);
});

afterAll(async () => {
  if (!TEST_DATABASE_URL || !db) return;
  await cleanup();
  await db.execute(
    `SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})` as never,
  );
  await pool.end();
});

async function cleanup() {
  await db
    .delete(schema.oauthClientsTable)
    .where(inArray(schema.oauthClientsTable.client_id, ALL_IDS));
}

describeIfDb("countPendingDcrClients against real postgres", () => {
  it("counts a pending self-registration and nothing else", async () => {
    // Three pending `dcr` rows were added. The approved, rejected,
    // administrator-created, NULL-provenance and client-metadata-document rows
    // did not move the count.
    await expect(oauthRepository.countPendingDcrClients(BIG)).resolves.toBe(
      baseline + 3,
    );
  });

  it("stops counting at the limit, so the read is bounded by the cap", async () => {
    await expect(
      oauthRepository.countPendingDcrClients(baseline + 2),
    ).resolves.toBe(baseline + 2);
    await expect(oauthRepository.countPendingDcrClients(1)).resolves.toBe(1);
  });

  it("reports a count at the cap as at the cap, which is what refuses", async () => {
    // The route refuses when the count is >= cap. A limit equal to the
    // standing number must return that number, not one fewer.
    await expect(
      oauthRepository.countPendingDcrClients(baseline + 3),
    ).resolves.toBe(baseline + 3);
  });

  it("answers zero for a limit that is not positive", async () => {
    await expect(oauthRepository.countPendingDcrClients(0)).resolves.toBe(0);
    await expect(oauthRepository.countPendingDcrClients(-5)).resolves.toBe(0);
  });

  it("frees a slot when a pending client is approved or rejected", async () => {
    await oauthRepository.approvePendingDcrClient(
      PENDING_ONE,
      [CALLBACK],
      "pendingcount-admin",
    );
    await expect(oauthRepository.countPendingDcrClients(BIG)).resolves.toBe(
      baseline + 2,
    );
    await oauthRepository.rejectPendingDcrClient(PENDING_TWO);
    await expect(oauthRepository.countPendingDcrClients(BIG)).resolves.toBe(
      baseline + 1,
    );
  });
});
