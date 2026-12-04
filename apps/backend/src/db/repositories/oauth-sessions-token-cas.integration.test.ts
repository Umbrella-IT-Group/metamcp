/**
 * `replaceTokensIfUnchanged` is the compare-and-swap a server-side upstream
 * token refresh writes with (lib/oauth-upstream/refresh-upstream-token.ts): it
 * must store the new token only while the row still holds the session id,
 * access token and refresh token the refresh read, so a refresh that finishes
 * late never overwrites a re-authorization or a recreated session. The unit
 * tests model that rule; this runs the SQL against a real Postgres.
 *
 * Opt-in via TEST_DATABASE_URL, pointed at a disposable, migrated database:
 *
 *   DATABASE_URL=<url> npx drizzle-kit migrate
 *   TEST_DATABASE_URL=<url> npx vitest run \
 *     src/db/repositories/oauth-sessions-token-cas.integration.test.ts
 */

import { Client } from "pg";
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import { INTEGRATION_DB_LOCK_KEY } from "./integration-db-lock";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

vi.mock("@/utils/logger", () => ({
  default: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

const RUN = Date.now().toString(36);
const SERVER_NAME = `itest-oauth-cas-${RUN}`;

// Key order differs from what jsonb stores: equality must not depend on it.
const CLIENT = {
  issuer: "https://auth.example.com/",
  client_id: "client-1",
  client_id_issued_at: 1764800000,
};

const tokens = (access: string, refresh: string) => ({
  access_token: access,
  token_type: "Bearer",
  refresh_token: refresh,
  issuer: "https://auth.example.com/",
});

describeIfDb("oauth_sessions token compare-and-swap (real Postgres)", () => {
  let suiteLock: Client;
  let db: typeof import("../index").db;
  let schema: typeof import("../schema");
  let eq: typeof import("drizzle-orm").eq;
  let repo: typeof import("./oauth-sessions.repo").oauthSessionsRepository;
  let serverUuid = "";

  const current = () => repo.findByMcpServerUuid(serverUuid);

  beforeAll(async () => {
    process.env.DATABASE_URL = TEST_DATABASE_URL;
    suiteLock = new Client({ connectionString: TEST_DATABASE_URL });
    await suiteLock.connect();
    await suiteLock.query(
      `SELECT pg_advisory_lock(${INTEGRATION_DB_LOCK_KEY})`,
    );
    ({ db } = await import("../index"));
    schema = await import("../schema");
    ({ eq } = await import("drizzle-orm"));
    ({ oauthSessionsRepository: repo } = await import("./oauth-sessions.repo"));
    const [server] = await db
      .insert(schema.mcpServersTable)
      .values({
        name: SERVER_NAME,
        type: "STREAMABLE_HTTP",
        url: "https://mcp.example.com/mcp",
      })
      .returning({ uuid: schema.mcpServersTable.uuid });
    serverUuid = server.uuid;
  });

  beforeEach(async () => {
    await repo.deleteByMcpServerUuid(serverUuid);
    await repo.create({
      mcp_server_uuid: serverUuid,
      client_information: CLIENT,
      tokens: tokens("OLD", "RT-OLD"),
    });
  });

  afterAll(async () => {
    if (db && serverUuid) {
      await db
        .delete(schema.mcpServersTable)
        .where(eq(schema.mcpServersTable.uuid, serverUuid));
    }
    await suiteLock?.query(
      `SELECT pg_advisory_unlock(${INTEGRATION_DB_LOCK_KEY})`,
    );
    await suiteLock?.end();
  });

  const readUuid = async (): Promise<string> => {
    const read = await current();
    if (!read) throw new Error("fixture session missing");
    return read.uuid;
  };

  const swap = async (sessionUuid: string) =>
    repo.replaceTokensIfUnchanged({
      sessionUuid,
      mcpServerUuid: serverUuid,
      expectedAccessToken: "OLD",
      expectedRefreshToken: "RT-OLD",
      expectedClientInformation: CLIENT,
      tokens: tokens("NEW", "RT-NEW"),
    });

  it("writes when the row is the one the refresh read", async () => {
    const read = await readUuid();

    expect(await swap(read)).toBe(true);
    expect((await current())?.tokens?.access_token).toBe("NEW");
  });

  it("keeps a re-authorization that landed after the read", async () => {
    const read = await readUuid();
    await repo.update({
      mcp_server_uuid: serverUuid,
      tokens: tokens("REAUTH", "RT-REAUTH"),
    });

    expect(await swap(read)).toBe(false);
    expect((await current())?.tokens?.access_token).toBe("REAUTH");
  });

  it("does not write when only the client registration changed", async () => {
    const read = await readUuid();
    await repo.update({
      mcp_server_uuid: serverUuid,
      client_information: { ...CLIENT, client_id: "client-2" },
    });

    expect(await swap(read)).toBe(false);
    const after = await current();
    expect(after?.tokens?.access_token).toBe("OLD");
    expect(after?.client_information?.client_id).toBe("client-2");
  });

  it("matches a session that has no client registration", async () => {
    // The column is NOT NULL with default '{}': the refresh compares with
    // whatever it read, here the empty object.
    await repo.deleteByMcpServerUuid(serverUuid);
    await repo.create({
      mcp_server_uuid: serverUuid,
      tokens: tokens("OLD", "RT-OLD"),
    });
    const before = await current();
    if (!before) throw new Error("fixture session missing");
    expect(before.client_information).toEqual({});
    const read = before.uuid;

    expect(
      await repo.replaceTokensIfUnchanged({
        sessionUuid: read,
        mcpServerUuid: serverUuid,
        expectedAccessToken: "OLD",
        expectedRefreshToken: "RT-OLD",
        expectedClientInformation: before.client_information,
        tokens: tokens("NEW", "RT-NEW"),
      }),
    ).toBe(true);
  });

  it("does not write into a session deleted and recreated with the same tokens", async () => {
    const read = await readUuid();
    await repo.deleteByMcpServerUuid(serverUuid);
    await repo.create({
      mcp_server_uuid: serverUuid,
      client_information: CLIENT,
      tokens: tokens("OLD", "RT-OLD"),
    });

    expect(await swap(read)).toBe(false);
    expect((await current())?.tokens?.access_token).toBe("OLD");
  });

  it("writes nothing when the session is gone", async () => {
    const read = await readUuid();
    await repo.deleteByMcpServerUuid(serverUuid);

    expect(await swap(read)).toBe(false);
    expect(await current()).toBeUndefined();
  });
});
