/**
 * A server update that changes the URL must replace or clear the stored
 * bearer token and send the stored headers again, judged against the row as
 * it is when the write happens (planServerUpdate, mcp-servers.repo.ts
 * `updateReportingChange`). Against a real Postgres:
 *   - a same-URL save with a blank bearer keeps the stored token and headers;
 *   - a URL change with no decision is refused and leaves the WHOLE row as it
 *     was, other fields included;
 *   - a replacement or a clear is accepted and written;
 *   - the decision is atomic: an editor whose form still shows the old URL,
 *     racing an update that moved the server and set a new token, is judged
 *     against the committed URL and refused, instead of moving the server
 *     back with the new token still attached;
 *   - the change report the tRPC layer uses to retire pooled connections;
 *   - the owner report, compared with the row as it was immediately before
 *     the write (under the lock), not with an earlier read;
 *   - the stored upstream OAuth session goes in the same transaction as a URL
 *     or type change, stays through any other save and through a refused or
 *     rolled-back one;
 *   - the caller's ownership and an owner the request does not carry are judged
 *     on the locked row, for the full update and for the delete.
 *
 * GATING: opt-in via TEST_DATABASE_URL, never DATABASE_URL, because this suite
 * TRUNCATEs. Run it against a throwaway database:
 *
 *   cd apps/backend
 *   DATABASE_URL=postgres://.../metamcp_test npx drizzle-kit migrate
 *   TEST_DATABASE_URL=postgres://.../metamcp_test \
 *     npx vitest run src/db/repositories/mcp-servers.credential-retention.integration.test.ts
 */
import { randomBytes } from "node:crypto";

import { eq } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { INTEGRATION_DB_LOCK_KEY } from "./integration-db-lock";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

type Db = Awaited<typeof import("../index")>["db"];
type Pool = Awaited<typeof import("../index")>["pool"];
type Schema = typeof import("../schema");
type Repo = (typeof import("./mcp-servers.repo"))["mcpServersRepository"];
type Plan = typeof import("./mcp-server-update-plan");
type Crypto = typeof import("../../lib/metamcp/server-bearer-crypto");

let db: Db;
let pool: Pool;
let schema: Schema;
let repo: Repo;
let plan: Plan;
let crypto: Crypto;

const OLD_URL = "http://mcp-vendor:3000/mcp";
const NEW_URL = "http://mcp-vendor-next:3000/mcp";
const STORED_HEADERS = { "x-api-key": "stored-header-value" };

beforeAll(async () => {
  if (!TEST_DATABASE_URL) return;
  process.env.DATABASE_URL = TEST_DATABASE_URL;
  process.env.M365_TOKEN_KEK = randomBytes(32).toString("base64");
  delete process.env.M365_KEK_ID;
  ({ db, pool } = await import("../index"));
  schema = await import("../schema");
  ({ mcpServersRepository: repo } = await import("./mcp-servers.repo"));
  plan = await import("./mcp-server-update-plan");
  crypto = await import("../../lib/metamcp/server-bearer-crypto");
  await db.execute(
    `SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})` as never,
  );
});

afterAll(async () => {
  if (!TEST_DATABASE_URL || !db) return;
  await db.execute(`TRUNCATE TABLE mcp_servers CASCADE` as never);
  await db.execute(
    `DELETE FROM "users" WHERE "id" IN ('${OWNER_1}', '${OWNER_2}')` as never,
  );
  await db.execute(
    `SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})` as never,
  );
  await pool.end();
});

const OWNER_1 = "itest-owner-1";
const OWNER_2 = "itest-owner-2";

beforeEach(async () => {
  if (!TEST_DATABASE_URL) return;
  await db.execute(`TRUNCATE TABLE mcp_servers CASCADE` as never);
  await db.execute(
    `DELETE FROM "users" WHERE "id" IN ('${OWNER_1}', '${OWNER_2}')` as never,
  );
  await db.insert(schema.usersTable).values([
    { id: OWNER_1, name: "itest owner 1", email: `${OWNER_1}@example.test` },
    { id: OWNER_2, name: "itest owner 2", email: `${OWNER_2}@example.test` },
  ]);
});

async function seed(userId: string | null = null) {
  return await repo.create({
    name: "vendor",
    description: "Vendor tools",
    type: "STREAMABLE_HTTP",
    url: OLD_URL,
    bearerToken: "stored-bearer-value",
    headers: STORED_HEADERS,
    user_id: userId,
  });
}

async function read(uuid: string) {
  const [row] = await db
    .select()
    .from(schema.mcpServersTable)
    .where(eq(schema.mcpServersTable.uuid, uuid));
  return row;
}

/** The refusal an update produced, or a failure if it was accepted. */
async function refusalOf(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(plan.ServerCredentialRetentionError);
    return (error as Error).message;
  }
  throw new Error("expected the update to be refused");
}

/** Resolve once some backend is waiting on a row lock in this database. */
async function untilSomeoneWaitsOnALock() {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const result = await pool.query(
      `SELECT count(*)::int AS waiting FROM pg_stat_activity
         WHERE datname = current_database() AND wait_event_type = 'Lock'`,
    );
    if (result.rows[0].waiting > 0) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("no backend started waiting on the row lock");
}

describeIfDb("server update and stored credentials (Postgres)", () => {
  it("a same-URL save with a blank bearer keeps the stored token and headers", async () => {
    const seeded = await seed();
    const result = await repo.updateReportingChange({
      uuid: seeded.uuid,
      name: "vendor",
      type: "STREAMABLE_HTTP",
      url: OLD_URL,
      bearerToken: "",
      description: "Vendor tools, renamed",
    });
    const after = await read(seeded.uuid);
    expect(after.bearerToken).toBe(seeded.bearerToken);
    expect(after.headers).toEqual(STORED_HEADERS);
    expect(after.description).toBe("Vendor tools, renamed");
    expect(result?.destinationOrCredentialChanged).toBe(false);
  });

  it("a URL change with no decision is refused and the whole row is unchanged", async () => {
    const seeded = await seed();
    const before = await read(seeded.uuid);
    const message = await refusalOf(() =>
      repo.updateReportingChange({
        uuid: seeded.uuid,
        name: "vendor-renamed",
        description: "should not be written",
        type: "STREAMABLE_HTTP",
        url: NEW_URL,
        bearerToken: "",
        headers: {},
      }),
    );
    expect(message).toBe(plan.URL_CHANGE_NEEDS_BEARER_DECISION);
    expect(await read(seeded.uuid)).toEqual(before);
  });

  it("a URL change that omits stored headers is refused and the row is unchanged", async () => {
    const seeded = await seed();
    const before = await read(seeded.uuid);
    expect(
      await refusalOf(() =>
        repo.updateReportingChange({
          uuid: seeded.uuid,
          url: NEW_URL,
          bearerToken: "bearer-for-the-new-address",
        }),
      ),
    ).toBe(plan.URL_CHANGE_NEEDS_HEADERS_DECISION);
    expect(await read(seeded.uuid)).toEqual(before);
  });

  it("a URL change with a replacement bearer is written, encrypted", async () => {
    const seeded = await seed();
    const result = await repo.updateReportingChange({
      uuid: seeded.uuid,
      url: NEW_URL,
      bearerToken: "bearer-for-the-new-address",
      headers: {},
    });
    const after = await read(seeded.uuid);
    expect(after.url).toBe(NEW_URL);
    expect(after.bearerToken?.startsWith(crypto.BEARER_ENVELOPE_PREFIX)).toBe(
      true,
    );
    expect(crypto.resolveServerBearerToken(after.bearerToken)).toBe(
      "bearer-for-the-new-address",
    );
    expect(after.headers).toEqual({});
    expect(result?.destinationOrCredentialChanged).toBe(true);
  });

  it("a URL change with clearBearerToken removes the bearer", async () => {
    const seeded = await seed();
    await repo.updateReportingChange({
      uuid: seeded.uuid,
      url: NEW_URL,
      clearBearerToken: true,
      headers: STORED_HEADERS,
    });
    const after = await read(seeded.uuid);
    expect(after.url).toBe(NEW_URL);
    expect(after.bearerToken).toBeNull();
    expect(after.headers).toEqual(STORED_HEADERS);
  });

  it("an editor still holding the old URL is judged against the committed one", async () => {
    const seeded = await seed();

    // Connection 1: the first update, holding the row while it moves the
    // server and sets a token for the new address.
    const first = await pool.connect();
    try {
      await first.query("BEGIN");
      await first.query(
        "SELECT uuid FROM mcp_servers WHERE uuid = $1 FOR UPDATE",
        [seeded.uuid],
      );
      await first.query(
        "UPDATE mcp_servers SET url = $2, bearer_token = $3 WHERE uuid = $1",
        [
          seeded.uuid,
          NEW_URL,
          crypto.encryptServerBearerToken("bearer-for-the-new-address"),
        ],
      );

      // Connection 2 (the repository's own pool connection): an editor whose
      // form still shows the old URL re-saves it with a blank bearer. It has
      // to wait for the row.
      const second = repo
        .updateReportingChange({
          uuid: seeded.uuid,
          name: "vendor",
          type: "STREAMABLE_HTTP",
          url: OLD_URL,
          bearerToken: "",
          headers: STORED_HEADERS,
        })
        .then(
          () => "accepted",
          (error: unknown) =>
            error instanceof plan.ServerCredentialRetentionError
              ? error.message
              : `failed: ${String(error)}`,
        );
      await untilSomeoneWaitsOnALock();
      await first.query("COMMIT");

      // Judged against NEW_URL, the re-save is a URL change back to OLD_URL
      // that neither replaces nor clears the new token: refused.
      expect(await second).toBe(plan.URL_CHANGE_NEEDS_BEARER_DECISION);
    } finally {
      first.release();
    }

    const after = await read(seeded.uuid);
    expect(after.url).toBe(NEW_URL);
    expect(crypto.resolveServerBearerToken(after.bearerToken)).toBe(
      "bearer-for-the-new-address",
    );
  });

  it("the change report: a credential replacement on the same URL counts, a description edit does not", async () => {
    const seeded = await seed();
    expect(
      (
        await repo.updateReportingChange({
          uuid: seeded.uuid,
          description: "edited",
        })
      )?.destinationOrCredentialChanged,
    ).toBe(false);
    expect(
      (
        await repo.updateReportingChange({
          uuid: seeded.uuid,
          bearerToken: "rotated-bearer",
        })
      )?.destinationOrCredentialChanged,
    ).toBe(true);
    expect(
      (
        await repo.updateReportingChange({
          uuid: seeded.uuid,
          headers: { "x-api-key": "rotated-header" },
        })
      )?.destinationOrCredentialChanged,
    ).toBe(true);
    expect(
      (
        await repo.updateReportingChange({
          uuid: seeded.uuid,
          headers: { "x-api-key": "rotated-header" },
        })
      )?.destinationOrCredentialChanged,
    ).toBe(false);
  });

  it("the owner report: a changed owner counts, an unchanged one does not", async () => {
    const seeded = await seed(OWNER_1);
    const ownerReport = async (userId: string | null | undefined) =>
      (
        await repo.updateReportingChange({
          uuid: seeded.uuid,
          description: "edited",
          ...(userId === undefined ? {} : { user_id: userId }),
        })
      )?.ownershipChanged;

    expect(await ownerReport(undefined)).toBe(false);
    expect(await ownerReport(OWNER_1)).toBe(false);
    expect(await ownerReport(OWNER_2)).toBe(true);
    expect(await ownerReport(null)).toBe(true);
    expect(await ownerReport(null)).toBe(false);
    expect(await ownerReport(OWNER_1)).toBe(true);
    expect((await read(seeded.uuid)).user_id).toBe(OWNER_1);
    // Owner changes leave the destination and credential report alone.
    expect(
      (
        await repo.updateReportingChange({
          uuid: seeded.uuid,
          user_id: OWNER_2,
        })
      )?.destinationOrCredentialChanged,
    ).toBe(false);
  });

  it.each([
    ["writes back the owner an earlier read saw", OWNER_1, true, OWNER_1],
    ["writes the owner the queued change committed", OWNER_2, false, OWNER_2],
  ])(
    "the owner report of an update queued behind an owner change that %s is judged against the committed owner",
    async (_label, writtenOwner, expectedReport, finalOwner) => {
      const seeded = await seed(OWNER_1);

      // Connection 1: an update holding the row while it moves the owner to
      // OWNER_2. The queued update below was prepared from an earlier read
      // that still showed OWNER_1.
      const first = await pool.connect();
      try {
        await first.query("BEGIN");
        await first.query(
          "SELECT uuid FROM mcp_servers WHERE uuid = $1 FOR UPDATE",
          [seeded.uuid],
        );
        await first.query(
          "UPDATE mcp_servers SET user_id = $2 WHERE uuid = $1",
          [seeded.uuid, OWNER_2],
        );

        const second = repo.updateReportingChange({
          uuid: seeded.uuid,
          description: "queued edit",
          user_id: writtenOwner,
        });
        await untilSomeoneWaitsOnALock();
        await first.query("COMMIT");

        const result = await second;
        expect(result?.ownershipChanged).toBe(expectedReport);
        expect(result?.server.user_id).toBe(finalOwner);
        expect(result?.destinationOrCredentialChanged).toBe(false);
      } finally {
        first.release();
      }

      expect((await read(seeded.uuid)).user_id).toBe(finalOwner);
    },
  );

  it("an unknown server answers undefined and writes nothing", async () => {
    expect(
      await repo.updateReportingChange({
        uuid: "99999999-9999-4999-8999-999999999999",
        url: NEW_URL,
      }),
    ).toBeUndefined();
  });
});

async function seedSession(serverUuid: string) {
  await db.insert(schema.oauthSessionsTable).values({
    mcp_server_uuid: serverUuid,
    client_information: { client_id: "upstream-client" },
    tokens: { access_token: "upstream-access", token_type: "Bearer" },
  });
}

async function sessionRows(serverUuid: string) {
  return await db
    .select()
    .from(schema.oauthSessionsTable)
    .where(eq(schema.oauthSessionsTable.mcp_server_uuid, serverUuid));
}

describeIfDb(
  "a destination change clears the stored OAuth session (Postgres)",
  () => {
    it("a URL change deletes the server's session in the same write", async () => {
      const seeded = await seed();
      await seedSession(seeded.uuid);

      await repo.updateReportingChange({
        uuid: seeded.uuid,
        url: NEW_URL,
        bearerToken: "bearer-for-the-new-address",
        headers: {},
      });

      expect((await read(seeded.uuid)).url).toBe(NEW_URL);
      expect(await sessionRows(seeded.uuid)).toEqual([]);
    });

    it("a type change deletes the session", async () => {
      // The only one left: a row kept from the SSE type becomes supported.
      const seeded = await seed();
      await db
        .update(schema.mcpServersTable)
        .set({ type: "SSE" })
        .where(eq(schema.mcpServersTable.uuid, seeded.uuid));
      await seedSession(seeded.uuid);

      await repo.updateReportingChange({
        uuid: seeded.uuid,
        type: "STREAMABLE_HTTP",
      });

      expect((await read(seeded.uuid)).type).toBe("STREAMABLE_HTTP");
      expect(await sessionRows(seeded.uuid)).toEqual([]);
    });

    it("another server's session is left alone", async () => {
      const moved = await seed();
      const other = await repo.create({
        name: "other",
        type: "STREAMABLE_HTTP",
        url: OLD_URL,
        user_id: null,
      });
      await seedSession(moved.uuid);
      await seedSession(other.uuid);

      await repo.updateReportingChange({
        uuid: moved.uuid,
        url: NEW_URL,
        bearerToken: "bearer-for-the-new-address",
        headers: {},
      });

      expect(await sessionRows(moved.uuid)).toEqual([]);
      expect(await sessionRows(other.uuid)).toHaveLength(1);
    });

    it.each([
      [
        "a same-URL save",
        (uuid: string) => ({ uuid, description: "renamed", url: OLD_URL }),
      ],
      [
        "a re-save of the same URL spelled the same way",
        (uuid: string) => ({
          uuid,
          name: "vendor",
          type: "STREAMABLE_HTTP" as const,
          url: OLD_URL,
          bearerToken: "",
          headers: STORED_HEADERS,
        }),
      ],
      ["an owner change", (uuid: string) => ({ uuid, user_id: OWNER_1 })],
      [
        "a bearer rotation",
        (uuid: string) => ({ uuid, bearerToken: "rotated" }),
      ],
    ])("%s keeps the session", async (_label, input) => {
      const seeded = await seed();
      await seedSession(seeded.uuid);

      await repo.updateReportingChange(input(seeded.uuid));

      expect(await sessionRows(seeded.uuid)).toHaveLength(1);
    });

    it("a refused URL change keeps the session, with the whole row", async () => {
      const seeded = await seed();
      await seedSession(seeded.uuid);
      const before = await read(seeded.uuid);

      await refusalOf(() =>
        repo.updateReportingChange({
          uuid: seeded.uuid,
          url: NEW_URL,
          bearerToken: "",
          headers: {},
        }),
      );

      expect(await read(seeded.uuid)).toEqual(before);
      expect(await sessionRows(seeded.uuid)).toHaveLength(1);
    });

    it("a write whose enclosing transaction rolls back keeps both the URL and the session", async () => {
      const seeded = await seed();
      await seedSession(seeded.uuid);

      await expect(
        db.transaction(async (tx) => {
          await repo.updateReportingChange(
            {
              uuid: seeded.uuid,
              url: NEW_URL,
              bearerToken: "bearer-for-the-new-address",
              headers: {},
            },
            tx,
          );
          throw new Error("the audit row could not be written");
        }),
      ).rejects.toThrow("the audit row could not be written");

      expect((await read(seeded.uuid)).url).toBe(OLD_URL);
      expect(await sessionRows(seeded.uuid)).toHaveLength(1);
    });

    it("a session saved while the move waits for the row is cleared when the move commits", async () => {
      const seeded = await seed();
      await seedSession(seeded.uuid);
      // Connection 1 holds the row FOR SHARE, as a writer that has just read the
      // server for a session upsert would.
      const holder = await pool.connect();
      try {
        await holder.query("BEGIN");
        await holder.query(
          "SELECT uuid FROM mcp_servers WHERE uuid = $1 FOR SHARE",
          [seeded.uuid],
        );
        await holder.query(
          "UPDATE oauth_sessions SET tokens = $2::jsonb WHERE mcp_server_uuid = $1",
          [
            seeded.uuid,
            JSON.stringify({
              access_token: "late-token",
              token_type: "Bearer",
            }),
          ],
        );

        const move = repo.updateReportingChange({
          uuid: seeded.uuid,
          url: NEW_URL,
          bearerToken: "bearer-for-the-new-address",
          headers: {},
        });
        await untilSomeoneWaitsOnALock();
        await holder.query("COMMIT");
        await move;
      } finally {
        holder.release();
      }

      expect(await sessionRows(seeded.uuid)).toEqual([]);
    });
  },
);

describeIfDb("owner rules are judged on the locked row (Postgres)", () => {
  it("the full update refuses a caller who is not the owner of the row as locked", async () => {
    const seeded = await seed(OWNER_2);

    await expect(
      repo.updateReportingChange({
        uuid: seeded.uuid,
        description: "not yours",
        callerUserId: OWNER_1,
      }),
    ).rejects.toMatchObject({
      message: "Access denied: You can only update servers you own",
    });

    expect((await read(seeded.uuid)).description).toBe("Vendor tools");
  });

  it("an owner who is handed the row while the update waits is refused, not written over", async () => {
    // The caller owned the row when it read it; the row is handed to OWNER_2
    // before the queued update locks it.
    const seeded = await seed(OWNER_1);
    const first = await pool.connect();
    try {
      await first.query("BEGIN");
      await first.query(
        "SELECT uuid FROM mcp_servers WHERE uuid = $1 FOR UPDATE",
        [seeded.uuid],
      );
      await first.query("UPDATE mcp_servers SET user_id = $2 WHERE uuid = $1", [
        seeded.uuid,
        OWNER_2,
      ]);

      const second = repo
        .updateReportingChange({
          uuid: seeded.uuid,
          description: "queued edit",
          callerUserId: OWNER_1,
        })
        .then(
          () => "accepted",
          (error: Error) => error.message,
        );
      await untilSomeoneWaitsOnALock();
      await first.query("COMMIT");

      expect(await second).toBe(
        "Access denied: You can only update servers you own",
      );
    } finally {
      first.release();
    }

    const after = await read(seeded.uuid);
    expect(after.user_id).toBe(OWNER_2);
    expect(after.description).toBe("Vendor tools");
  });

  it("an owner the request does not carry stays the locked row's owner", async () => {
    // A form read the row as OWNER_1's and re-saves it without an owner while
    // another writer hands it to OWNER_2: the SET leaves the column out.
    const seeded = await seed(OWNER_1);
    const first = await pool.connect();
    try {
      await first.query("BEGIN");
      await first.query(
        "SELECT uuid FROM mcp_servers WHERE uuid = $1 FOR UPDATE",
        [seeded.uuid],
      );
      await first.query("UPDATE mcp_servers SET user_id = $2 WHERE uuid = $1", [
        seeded.uuid,
        OWNER_2,
      ]);

      const second = repo.updateReportingChange({
        uuid: seeded.uuid,
        description: "queued edit",
      });
      await untilSomeoneWaitsOnALock();
      await first.query("COMMIT");

      const result = await second;
      expect(result?.server.user_id).toBe(OWNER_2);
      expect(result?.ownershipChanged).toBe(false);
    } finally {
      first.release();
    }

    expect((await read(seeded.uuid)).user_id).toBe(OWNER_2);
  });

  it("delete refuses a caller who is not the owner of the row as locked, and removes a public row or the caller's own", async () => {
    const theirs = await seed(OWNER_2);
    await expect(
      repo.deleteOwnedByUuid(theirs.uuid, OWNER_1),
    ).rejects.toMatchObject({
      message: "Access denied: You can only delete servers you own",
    });
    expect(await read(theirs.uuid)).toBeDefined();

    const mine = await repo.create({
      name: "mine",
      type: "STREAMABLE_HTTP",
      url: OLD_URL,
      user_id: OWNER_1,
    });
    const publicRow = await repo.create({
      name: "shared",
      type: "STREAMABLE_HTTP",
      url: OLD_URL,
      user_id: null,
    });
    expect((await repo.deleteOwnedByUuid(mine.uuid, OWNER_1))?.uuid).toBe(
      mine.uuid,
    );
    expect((await repo.deleteOwnedByUuid(publicRow.uuid, OWNER_1))?.uuid).toBe(
      publicRow.uuid,
    );
    expect(await repo.deleteOwnedByUuid(mine.uuid, OWNER_1)).toBeUndefined();
  });

  it("a delete that waits for a hand-over is judged against the new owner", async () => {
    const seeded = await seed(OWNER_1);
    const first = await pool.connect();
    try {
      await first.query("BEGIN");
      await first.query(
        "SELECT uuid FROM mcp_servers WHERE uuid = $1 FOR UPDATE",
        [seeded.uuid],
      );
      await first.query("UPDATE mcp_servers SET user_id = $2 WHERE uuid = $1", [
        seeded.uuid,
        OWNER_2,
      ]);

      const second = repo.deleteOwnedByUuid(seeded.uuid, OWNER_1).then(
        () => "deleted",
        (error: Error) => error.message,
      );
      await untilSomeoneWaitsOnALock();
      await first.query("COMMIT");

      expect(await second).toBe(
        "Access denied: You can only delete servers you own",
      );
    } finally {
      first.release();
    }

    expect((await read(seeded.uuid)).user_id).toBe(OWNER_2);
  });
});
