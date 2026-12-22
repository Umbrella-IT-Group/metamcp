/**
 * The ownership invariant between servers, namespaces and endpoints, against a
 * real Postgres (db/repositories/ownership-invariant has the rule and the lock
 * argument):
 *
 *   an owner of NULL is public; a public namespace mounts only public servers;
 *   a public endpoint serves only a public namespace.
 *
 * Proven here:
 *   - a server's owner change is refused while a public namespace mounts it,
 *     and allowed when it is mounted only in private namespaces or not at all;
 *   - a namespace's owner change to public is refused when a private server is
 *     mounted, with or without `mcpServerUuids` in the request; to private,
 *     when a public endpoint serves it;
 *   - a namespace created or edited with a server list judges each server on
 *     its locked row (missing, someone else's, private for a public namespace);
 *   - an endpoint create or move judges the namespace it will serve;
 *   - a write that changes nothing the invariant reads is never judged for a
 *     violation that already exists;
 *   - COMPETING WRITES, both orders: a server's owner change against a
 *     namespace becoming public, against a mount of that server, and a
 *     namespace becoming private against a public endpoint being created. In
 *     each pair the transaction that arrives second waits for the first to
 *     commit and is refused on what the first committed, whichever came first.
 *
 * GATING: opt-in via TEST_DATABASE_URL, never DATABASE_URL, because this suite
 * TRUNCATEs. Run it against a throwaway database:
 *
 *   cd apps/backend
 *   DATABASE_URL=postgres://.../metamcp_test npx drizzle-kit migrate
 *   TEST_DATABASE_URL=postgres://.../metamcp_test \
 *     npx vitest run src/db/repositories/ownership-invariant.integration.test.ts
 */
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { INTEGRATION_DB_LOCK_KEY } from "./integration-db-lock";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

type Db = Awaited<typeof import("../index")>["db"];
type Pool = Awaited<typeof import("../index")>["pool"];
type Schema = typeof import("../schema");
type Servers = (typeof import("./mcp-servers.repo"))["mcpServersRepository"];
type Namespaces = (typeof import("./namespaces.repo"))["namespacesRepository"];
type Endpoints = (typeof import("./endpoints.repo"))["endpointsRepository"];
type Gate = (typeof import("./endpoint-gate.repo"))["endpointGateRepository"];
type Invariant = typeof import("./ownership-invariant");

let db: Db;
let pool: Pool;
let schema: Schema;
let servers: Servers;
let namespaces: Namespaces;
let endpoints: Endpoints;
let gate: Gate;
let invariant: Invariant;

/** The namespace write, returning the row it wrote. */
const updateNamespace = async (
  ...args: Parameters<Namespaces["updateReportingPrevious"]>
) => (await namespaces.updateReportingPrevious(...args)).namespace;

const OWNER_A = "itest-own-a";
const OWNER_B = "itest-own-b";

beforeAll(async () => {
  if (!TEST_DATABASE_URL) return;
  process.env.DATABASE_URL = TEST_DATABASE_URL;
  ({ db, pool } = await import("../index"));
  schema = await import("../schema");
  ({ mcpServersRepository: servers } = await import("./mcp-servers.repo"));
  ({ namespacesRepository: namespaces } = await import("./namespaces.repo"));
  ({ endpointsRepository: endpoints } = await import("./endpoints.repo"));
  ({ endpointGateRepository: gate } = await import("./endpoint-gate.repo"));
  invariant = await import("./ownership-invariant");
  await db.execute(
    `SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})` as never,
  );
});

async function wipe() {
  await db.execute(
    `TRUNCATE TABLE endpoints, namespaces, mcp_servers CASCADE` as never,
  );
  await db.execute(
    `DELETE FROM "users" WHERE "id" IN ('${OWNER_A}', '${OWNER_B}')` as never,
  );
}

afterAll(async () => {
  if (!TEST_DATABASE_URL || !db) return;
  await wipe();
  await db.execute(
    `SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})` as never,
  );
  await pool.end();
});

beforeEach(async () => {
  if (!TEST_DATABASE_URL) return;
  await wipe();
  await db.insert(schema.usersTable).values([
    { id: OWNER_A, name: "owner a", email: `${OWNER_A}@example.test` },
    { id: OWNER_B, name: "owner b", email: `${OWNER_B}@example.test` },
  ]);
});

let counter = 0;
const uniq = (prefix: string) => `${prefix}-${(counter += 1)}`;

async function server(userId: string | null = null) {
  return await servers.create({
    name: uniq("srv"),
    type: "STREAMABLE_HTTP",
    url: "http://backend.invalid:3000/mcp",
    user_id: userId,
  });
}

async function namespace(
  userId: string | null = null,
  mcpServerUuids: string[] = [],
) {
  return await namespaces.create({
    name: uniq("ns"),
    mcpServerUuids,
    user_id: userId,
  });
}

/** The columns an endpoint insert needs, with the column defaults. */
const endpointInput = (namespaceUuid: string, userId: string | null) => ({
  name: uniq("ep"),
  namespace_uuid: namespaceUuid,
  user_id: userId,
  enable_api_key_auth: true,
  require_scoped_api_key: false,
  restricted: false,
  enable_oauth: false,
});

async function endpoint(namespaceUuid: string, userId: string | null = null) {
  return await endpoints.create(endpointInput(namespaceUuid, userId));
}

/** Mount without judging, to arrange a state the writers would refuse. */
async function mountUnjudged(namespaceUuid: string, serverUuid: string) {
  await db.insert(schema.namespaceServerMappingsTable).values({
    namespace_uuid: namespaceUuid,
    mcp_server_uuid: serverUuid,
    status: "ACTIVE",
  });
}

async function serverRow(uuid: string) {
  const [row] = await db
    .select()
    .from(schema.mcpServersTable)
    .where(eq(schema.mcpServersTable.uuid, uuid));
  return row;
}

async function namespaceRow(uuid: string) {
  const [row] = await db
    .select()
    .from(schema.namespacesTable)
    .where(eq(schema.namespacesTable.uuid, uuid));
  return row;
}

async function mountsOf(namespaceUuid: string) {
  const rows = await db
    .select({ uuid: schema.namespaceServerMappingsTable.mcp_server_uuid })
    .from(schema.namespaceServerMappingsTable)
    .where(
      eq(schema.namespaceServerMappingsTable.namespace_uuid, namespaceUuid),
    );
  return rows.map((row) => row.uuid).sort();
}

/** The refusal a write produced, or a failure if it was accepted. */
async function refusalOf(run: () => Promise<unknown>) {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(invariant.OwnershipRefusal);
    return error as InstanceType<Invariant["OwnershipRefusal"]>;
  }
  throw new Error("expected the write to be refused");
}

/** Resolve once some backend is waiting on a lock in this database. */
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
  throw new Error("no backend started waiting on a lock");
}

/**
 * Run `work` in a transaction that stays open (holding every lock `work` took)
 * until `release` is called, then commits. `ready` resolves once `work` is
 * done and the locks are held.
 */
function holdingTransaction(
  work: (
    tx: Parameters<Parameters<Db["transaction"]>[0]>[0],
  ) => Promise<unknown>,
) {
  let release!: () => void;
  const gateOpen = new Promise<void>((resolve) => {
    release = resolve;
  });
  let markReady!: () => void;
  const ready = new Promise<void>((resolve) => {
    markReady = resolve;
  });
  const done = db.transaction(async (tx) => {
    await work(tx);
    markReady();
    await gateOpen;
  });
  return { ready: Promise.race([ready, done]), release, done };
}

/**
 * Both orders of a pair of writes: `first` holds its locks open, `second`
 * starts and must wait, `first` commits, and `second` is then refused with
 * `rule`, judged on what `first` committed.
 */
async function secondIsRefusedAfterFirstCommits(
  first: Parameters<typeof holdingTransaction>[0],
  second: () => Promise<unknown>,
  rule: string,
) {
  const held = holdingTransaction(first);
  await held.ready;
  const competing = second().then(
    () => "accepted" as const,
    (error: unknown) => error,
  );
  await untilSomeoneWaitsOnALock();
  held.release();
  await held.done;
  const outcome = await competing;
  expect(outcome).toBeInstanceOf(invariant.OwnershipRefusal);
  expect((outcome as { rule: string }).rule).toBe(rule);
}

describeIfDb("a server's owner change (Postgres)", () => {
  it("is refused while a public namespace mounts the server, and writes nothing", async () => {
    const s = await server();
    await namespace(null, [s.uuid]);

    const refusal = await refusalOf(() =>
      servers.updateReportingChange({ uuid: s.uuid, user_id: OWNER_A }),
    );

    expect(refusal.rule).toBe("server_private_in_public_namespace");
    expect((await serverRow(s.uuid)).user_id).toBeNull();
  });

  it("is refused when a public namespace among several mounts it", async () => {
    const s = await server();
    const privateNs = await namespace(OWNER_A);
    await mountUnjudged(privateNs.uuid, s.uuid);
    await namespace(null, [s.uuid]);

    await refusalOf(() =>
      servers.updateReportingChange({ uuid: s.uuid, user_id: OWNER_B }),
    );
    expect((await serverRow(s.uuid)).user_id).toBeNull();
  });

  it("is allowed when only private namespaces mount the server, or none does", async () => {
    const mounted = await server();
    const alone = await server();
    const privateNs = await namespace(OWNER_A);
    await mountUnjudged(privateNs.uuid, mounted.uuid);

    const first = await servers.updateReportingChange({
      uuid: mounted.uuid,
      user_id: OWNER_A,
    });
    const second = await servers.updateReportingChange({
      uuid: alone.uuid,
      user_id: OWNER_A,
    });

    expect(first?.server.user_id).toBe(OWNER_A);
    expect(second?.server.user_id).toBe(OWNER_A);
  });

  it("is allowed to make a private server public, and a re-save that moves no owner is not judged", async () => {
    const s = await server(OWNER_A);
    const publicNs = await namespace(null);
    // A violation that exists already (arranged, not written through a rule).
    await mountUnjudged(publicNs.uuid, s.uuid);

    const resaved = await servers.updateReportingChange({
      uuid: s.uuid,
      description: "renamed",
      user_id: OWNER_A,
      callerUserId: OWNER_A,
    });
    expect(resaved?.server.description).toBe("renamed");

    const published = await servers.updateReportingChange({
      uuid: s.uuid,
      user_id: null,
    });
    expect(published?.server.user_id).toBeNull();
  });
});

describeIfDb("a namespace's owner change (Postgres)", () => {
  it("to public is refused when a private server is mounted, without a server list in the request", async () => {
    const s = await server(OWNER_A);
    const ns = await namespace(OWNER_A, [s.uuid]);

    const refusal = await refusalOf(() =>
      updateNamespace(
        { uuid: ns.uuid, name: ns.name, user_id: null },
        "person",
      ),
    );

    expect(refusal.rule).toBe("public_namespace_private_server");
    expect(refusal.message).toContain("is private");
    expect((await namespaceRow(ns.uuid)).user_id).toBe(OWNER_A);
  });

  it("to public is refused when the request's own server list holds a private server", async () => {
    const privateServer = await server(OWNER_A);
    const ns = await namespace(OWNER_A);

    const refusal = await refusalOf(() =>
      updateNamespace(
        {
          uuid: ns.uuid,
          name: ns.name,
          user_id: null,
          mcpServerUuids: [privateServer.uuid],
        },
        "person",
      ),
    );

    expect(refusal.rule).toBe("public_namespace_private_server");
    expect(await mountsOf(ns.uuid)).toEqual([]);
  });

  it("to public is allowed when every mounted server is public", async () => {
    const s = await server();
    const ns = await namespace(OWNER_A, [s.uuid]);

    const updated = await updateNamespace(
      { uuid: ns.uuid, name: ns.name, user_id: null },
      "person",
    );

    expect(updated.user_id).toBeNull();
  });

  it("to private is refused while a public endpoint serves it", async () => {
    const ns = await namespace(null);
    await endpoint(ns.uuid, null);

    const refusal = await refusalOf(() =>
      updateNamespace(
        { uuid: ns.uuid, name: ns.name, user_id: OWNER_A },
        "person",
      ),
    );

    expect(refusal.rule).toBe("namespace_private_behind_public_endpoint");
    expect((await namespaceRow(ns.uuid)).user_id).toBeNull();
  });

  it("to private is allowed when only private endpoints serve it", async () => {
    const ns = await namespace(null);
    await endpoint(ns.uuid, OWNER_A);

    const updated = await updateNamespace(
      { uuid: ns.uuid, name: ns.name, user_id: OWNER_A },
      "person",
    );

    expect(updated.user_id).toBe(OWNER_A);
  });

  it("a rename that carries no owner and no list is not judged for a violation that exists already", async () => {
    const s = await server(OWNER_A);
    const ns = await namespace(null);
    await mountUnjudged(ns.uuid, s.uuid);

    const renamed = await updateNamespace(
      { uuid: ns.uuid, name: "renamed-ns" },
      "person",
    );

    expect(renamed.name).toBe("renamed-ns");
  });

  it("an owner the request does not carry stays the locked row's owner", async () => {
    const ns = await namespace(OWNER_A);

    const updated = await updateNamespace(
      { uuid: ns.uuid, name: "renamed-ns", callerUserId: OWNER_A },
      "person",
    );

    expect(updated.user_id).toBe(OWNER_A);
  });

  it("refuses a caller who does not own the namespace as locked, and allows a public one", async () => {
    const theirs = await namespace(OWNER_A);
    const shared = await namespace(null);

    const refusal = await refusalOf(() =>
      updateNamespace(
        { uuid: theirs.uuid, name: "mine-now", callerUserId: OWNER_B },
        "person",
      ),
    );
    expect(refusal.message).toBe(
      "Access denied: You can only update namespaces you own",
    );
    expect((await namespaceRow(theirs.uuid)).name).toBe(theirs.name);

    const updated = await updateNamespace(
      { uuid: shared.uuid, name: "shared-renamed", callerUserId: OWNER_B },
      "person",
    );
    expect(updated.name).toBe("shared-renamed");
  });
});

describeIfDb(
  "a mount edit judges the servers on their locked rows (Postgres)",
  () => {
    it("create refuses a private server for a public namespace, a missing server and another owner's server", async () => {
      const mine = await server(OWNER_A);
      const theirs = await server(OWNER_B);
      const missing = "99999999-9999-4999-8999-999999999999";

      const forPublic = await refusalOf(() =>
        namespaces.create({
          name: uniq("ns"),
          mcpServerUuids: [mine.uuid],
          user_id: null,
          callerUserId: OWNER_A,
        }),
      );
      const gone = await refusalOf(() =>
        namespaces.create({
          name: uniq("ns"),
          mcpServerUuids: [missing],
          user_id: OWNER_A,
          callerUserId: OWNER_A,
        }),
      );
      const notYours = await refusalOf(() =>
        namespaces.create({
          name: uniq("ns"),
          mcpServerUuids: [theirs.uuid],
          user_id: OWNER_A,
          callerUserId: OWNER_A,
        }),
      );

      expect(forPublic.rule).toBe("public_namespace_private_server");
      expect(gone.rule).toBe("server_not_found");
      expect(notYours.rule).toBe("server_not_permitted");
      // Nothing was written by any of them.
      const rows = await db.select().from(schema.namespacesTable);
      expect(rows).toEqual([]);
    });

    it("update refuses the same three on a server list, and leaves the mounts as they were", async () => {
      const keep = await server();
      const mine = await server(OWNER_A);
      const theirs = await server(OWNER_B);
      const ns = await namespace(null, [keep.uuid]);

      const forPublic = await refusalOf(() =>
        updateNamespace(
          {
            uuid: ns.uuid,
            name: ns.name,
            mcpServerUuids: [keep.uuid, mine.uuid],
            callerUserId: OWNER_A,
          },
          "person",
        ),
      );
      const privateNs = await namespace(OWNER_A);
      const notYours = await refusalOf(() =>
        updateNamespace(
          {
            uuid: privateNs.uuid,
            name: privateNs.name,
            mcpServerUuids: [theirs.uuid],
            callerUserId: OWNER_A,
          },
          "person",
        ),
      );

      expect(forPublic.rule).toBe("public_namespace_private_server");
      expect(notYours.rule).toBe("server_not_permitted");
      expect(await mountsOf(ns.uuid)).toEqual([keep.uuid]);
      expect(await mountsOf(privateNs.uuid)).toEqual([]);
    });

    it("update mounts a public server and the caller's own private server where each is allowed", async () => {
      const shared = await server();
      const mine = await server(OWNER_A);
      const publicNs = await namespace(null);
      const privateNs = await namespace(OWNER_A);

      await updateNamespace(
        {
          uuid: publicNs.uuid,
          name: publicNs.name,
          mcpServerUuids: [shared.uuid],
          callerUserId: OWNER_A,
        },
        "person",
      );
      await updateNamespace(
        {
          uuid: privateNs.uuid,
          name: privateNs.name,
          mcpServerUuids: [shared.uuid, mine.uuid],
          callerUserId: OWNER_A,
        },
        "person",
      );

      expect(await mountsOf(publicNs.uuid)).toEqual([shared.uuid]);
      expect(await mountsOf(privateNs.uuid)).toEqual(
        [shared.uuid, mine.uuid].sort(),
      );
    });
  },
);

describeIfDb(
  "an endpoint create or move judges the namespace (Postgres)",
  () => {
    const judge = (input: {
      namespaceUuid: string;
      endpointIsPublic: boolean;
      callerUserId?: string;
    }) => db.transaction((tx) => gate.lockNamespaceForEndpoint(tx, input));

    it("refuses a public endpoint over a private namespace, and a namespace that is missing or not the caller's", async () => {
      const privateNs = await namespace(OWNER_A);
      const publicNs = await namespace(null);

      expect(
        (
          await refusalOf(() =>
            judge({ namespaceUuid: privateNs.uuid, endpointIsPublic: true }),
          )
        ).rule,
      ).toBe("public_endpoint_private_namespace");
      expect(
        (
          await refusalOf(() =>
            judge({
              namespaceUuid: "99999999-9999-4999-8999-999999999999",
              endpointIsPublic: false,
            }),
          )
        ).rule,
      ).toBe("namespace_not_found");
      expect(
        (
          await refusalOf(() =>
            judge({
              namespaceUuid: privateNs.uuid,
              endpointIsPublic: false,
              callerUserId: OWNER_B,
            }),
          )
        ).rule,
      ).toBe("namespace_not_permitted");

      await expect(
        judge({ namespaceUuid: publicNs.uuid, endpointIsPublic: true }),
      ).resolves.toBeUndefined();
      await expect(
        judge({
          namespaceUuid: privateNs.uuid,
          endpointIsPublic: false,
          callerUserId: OWNER_A,
        }),
      ).resolves.toBeUndefined();
    });
  },
);

describeIfDb(
  "competing writes are judged one after the other, in both orders (Postgres)",
  () => {
    it("a server made private, then a namespace made public over it: the namespace is refused", async () => {
      const s = await server();
      const ns = await namespace(OWNER_A);
      await mountUnjudged(ns.uuid, s.uuid);

      await secondIsRefusedAfterFirstCommits(
        (tx) =>
          servers.updateReportingChange({ uuid: s.uuid, user_id: OWNER_A }, tx),
        () =>
          updateNamespace(
            { uuid: ns.uuid, name: ns.name, user_id: null },
            "person",
          ),
        "public_namespace_private_server",
      );

      expect((await serverRow(s.uuid)).user_id).toBe(OWNER_A);
      expect((await namespaceRow(ns.uuid)).user_id).toBe(OWNER_A);
    });

    it("a namespace made public, then a server made private under it: the server is refused", async () => {
      const s = await server();
      const ns = await namespace(OWNER_A);
      await mountUnjudged(ns.uuid, s.uuid);

      await secondIsRefusedAfterFirstCommits(
        (tx) =>
          updateNamespace(
            { uuid: ns.uuid, name: ns.name, user_id: null },
            "person",
            tx,
          ),
        () => servers.updateReportingChange({ uuid: s.uuid, user_id: OWNER_A }),
        "server_private_in_public_namespace",
      );

      expect((await namespaceRow(ns.uuid)).user_id).toBeNull();
      expect((await serverRow(s.uuid)).user_id).toBeNull();
    });

    it("a server made private, then a mount of it in a public namespace: the mount is refused", async () => {
      const s = await server();
      const ns = await namespace(null);

      await secondIsRefusedAfterFirstCommits(
        (tx) =>
          servers.updateReportingChange({ uuid: s.uuid, user_id: OWNER_A }, tx),
        () =>
          updateNamespace(
            { uuid: ns.uuid, name: ns.name, mcpServerUuids: [s.uuid] },
            "person",
          ),
        "public_namespace_private_server",
      );

      expect(await mountsOf(ns.uuid)).toEqual([]);
      expect((await serverRow(s.uuid)).user_id).toBe(OWNER_A);
    });

    it("a mount of a server in a public namespace, then the server made private: the owner change is refused", async () => {
      const s = await server();
      const ns = await namespace(null);

      await secondIsRefusedAfterFirstCommits(
        (tx) =>
          updateNamespace(
            { uuid: ns.uuid, name: ns.name, mcpServerUuids: [s.uuid] },
            "person",
            tx,
          ),
        () => servers.updateReportingChange({ uuid: s.uuid, user_id: OWNER_A }),
        "server_private_in_public_namespace",
      );

      expect(await mountsOf(ns.uuid)).toEqual([s.uuid]);
      expect((await serverRow(s.uuid)).user_id).toBeNull();
    });

    it("a public endpoint created, then its namespace made private: the namespace change is refused", async () => {
      const ns = await namespace(null);

      await secondIsRefusedAfterFirstCommits(
        async (tx) => {
          await gate.lockNamespaces(tx, [ns.uuid]);
          await gate.lockNamespaceForEndpoint(tx, {
            namespaceUuid: ns.uuid,
            endpointIsPublic: true,
          });
          await endpoints.create(endpointInput(ns.uuid, null), tx);
        },
        () =>
          updateNamespace(
            { uuid: ns.uuid, name: ns.name, user_id: OWNER_A },
            "person",
          ),
        "namespace_private_behind_public_endpoint",
      );

      expect((await namespaceRow(ns.uuid)).user_id).toBeNull();
    });

    it("a namespace made private, then a public endpoint created over it: the endpoint is refused", async () => {
      const ns = await namespace(null);

      await secondIsRefusedAfterFirstCommits(
        (tx) =>
          updateNamespace(
            { uuid: ns.uuid, name: ns.name, user_id: OWNER_A },
            "person",
            tx,
          ),
        () =>
          db.transaction(async (tx) => {
            await gate.lockNamespaces(tx, [ns.uuid]);
            await gate.lockNamespaceForEndpoint(tx, {
              namespaceUuid: ns.uuid,
              endpointIsPublic: true,
            });
            await endpoints.create(endpointInput(ns.uuid, null), tx);
          }),
        "public_endpoint_private_namespace",
      );

      expect((await namespaceRow(ns.uuid)).user_id).toBe(OWNER_A);
      expect(await db.select().from(schema.endpointsTable)).toEqual([]);
    });

    it("a public endpoint moved onto a namespace, then that namespace made private: the namespace change is refused", async () => {
      const from = await namespace(null);
      const to = await namespace(null);
      const ep = await endpoint(from.uuid, null);

      await secondIsRefusedAfterFirstCommits(
        async (tx) => {
          await gate.lockNamespaces(tx, [from.uuid, to.uuid]);
          const locked = await gate.lockEndpoint(tx, ep.uuid);
          expect(locked?.user_id).toBeNull();
          await gate.lockNamespaceForEndpoint(tx, {
            namespaceUuid: to.uuid,
            endpointIsPublic: true,
          });
          await tx
            .update(schema.endpointsTable)
            .set({ namespace_uuid: to.uuid })
            .where(eq(schema.endpointsTable.uuid, ep.uuid));
        },
        () =>
          updateNamespace(
            { uuid: to.uuid, name: to.name, user_id: OWNER_A },
            "person",
          ),
        "namespace_private_behind_public_endpoint",
      );

      expect((await namespaceRow(to.uuid)).user_id).toBeNull();
    });
  },
);
