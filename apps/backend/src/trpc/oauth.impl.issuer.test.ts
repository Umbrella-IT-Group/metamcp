/**
 * The `oauth` tRPC procedures keep the `issuer` stamp on the upstream OAuth
 * credentials they store and return (GHSA-6qxp-vccf-f47h).
 *
 * MCP SDK 1.31 binds a stored client registration and refresh token to the
 * authorization server they came from by stamping `issuer` on them, and
 * refuses to present a value stamped for a different server. The Inspector
 * stores those values through `oauth.upsert` and reads them back through
 * `oauth.get`; while the shared schemas lacked `issuer`, zod stripped it on
 * the way in and every stored credential read back unbound.
 *
 * Driven through the REAL router from @repo/trpc (its input and output
 * schemas are the thing under test) over the real implementation and
 * serializer. The repository is an in-memory stand-in with the same merge
 * semantics, because its barrel reaches db/index, which needs a live
 * DATABASE_URL; the column itself is jsonb and stores whatever object it is
 * given.
 */

import { createOAuthRouter } from "@repo/trpc";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const { rows, upsertCalls, servers } = vi.hoisted(() => ({
  rows: new Map<string, Record<string, unknown>>(),
  upsertCalls: [] as Array<Record<string, unknown>>,
  servers: new Map<string, { uuid: string; user_id: string | null }>(),
}));

vi.mock("../db/repositories", () => ({
  // TEST-EDIT (server rule): get and upsert read the server first, and apply
  // the rule `mcpServers.get` applies (public, or the caller's own).
  mcpServersRepository: {
    findByUuid: async (uuid: string) => servers.get(uuid),
  },
  oauthSessionsRepository: {
    findByMcpServerUuid: async (uuid: string) => rows.get(uuid),
    upsert: async (input: Record<string, unknown>) => {
      upsertCalls.push(structuredClone(input));
      const uuid = input.mcp_server_uuid as string;
      const row = rows.get(uuid) ?? {
        uuid: "00000000-0000-4000-8000-000000000001",
        mcp_server_uuid: uuid,
        client_information: {},
        tokens: null,
        code_verifier: null,
        created_at: new Date("2026-10-08T00:00:00Z"),
        updated_at: new Date("2026-10-08T00:00:00Z"),
      };
      for (const key of ["client_information", "tokens", "code_verifier"]) {
        if (input[key]) row[key] = input[key];
      }
      rows.set(uuid, row);
      return row;
    },
  },
}));

import { oauthImplementations } from "./oauth.impl";

const SERVER_UUID = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
const ISSUER = "https://as.example.test";

const caller = createOAuthRouter(oauthImplementations).createCaller({
  user: { id: "admin-1", role: "admin" },
  session: { id: "session-1" },
} as never);

beforeEach(() => {
  rows.clear();
  upsertCalls.length = 0;
  servers.clear();
  servers.set(SERVER_UUID, { uuid: SERVER_UUID, user_id: null });
});

describe("oauth.upsert / oauth.get keep the issuer stamp", () => {
  it("stores the stamp on client information and tokens", async () => {
    const result = await caller.upsert({
      mcp_server_uuid: SERVER_UUID,
      client_information: {
        client_id: "client-1",
        client_secret: "secret-1",
        issuer: ISSUER,
      },
      tokens: {
        access_token: "access-1",
        token_type: "Bearer",
        refresh_token: "refresh-1",
        issuer: ISSUER,
      },
    });

    expect(result.success).toBe(true);
    expect(upsertCalls).toEqual([
      {
        mcp_server_uuid: SERVER_UUID,
        client_information: {
          client_id: "client-1",
          client_secret: "secret-1",
          issuer: ISSUER,
        },
        tokens: {
          access_token: "access-1",
          token_type: "Bearer",
          refresh_token: "refresh-1",
          issuer: ISSUER,
        },
      },
    ]);
  });

  it("returns the stamp from both the upsert response and a later get", async () => {
    const upserted = await caller.upsert({
      mcp_server_uuid: SERVER_UUID,
      client_information: { client_id: "client-1", issuer: ISSUER },
      tokens: {
        access_token: "access-1",
        token_type: "Bearer",
        refresh_token: "refresh-1",
        issuer: ISSUER,
      },
    });
    const fetched = await caller.get({ mcp_server_uuid: SERVER_UUID });

    for (const result of [upserted, fetched]) {
      if (!result.success) throw new Error("expected a stored session");
      expect(result.data.client_information?.issuer).toBe(ISSUER);
      expect(result.data.tokens?.issuer).toBe(ISSUER);
    }
  });

  it("still accepts and returns a row stored before the stamp existed", async () => {
    // Rows written before SDK 1.31 have no issuer. They must stay readable
    // (the Inspector refuses to present them to an authorization server, see
    // apps/frontend/lib/oauth-provider) rather than fail the output schema.
    await caller.upsert({
      mcp_server_uuid: SERVER_UUID,
      client_information: { client_id: "client-legacy" },
      tokens: { access_token: "access-legacy", token_type: "Bearer" },
    });
    const fetched = await caller.get({ mcp_server_uuid: SERVER_UUID });

    if (!fetched.success) throw new Error("expected a stored session");
    expect(fetched.data.client_information).toEqual({
      client_id: "client-legacy",
    });
    expect(fetched.data.tokens).toEqual({
      access_token: "access-legacy",
      token_type: "Bearer",
    });
  });
});

/**
 * `oauth.get` and `oauth.upsert` read and write the upstream credentials of a
 * server, so they apply the rule `mcpServers.get` applies: the server must
 * exist and be public or the caller's own. Another administrator's private
 * server is refused on both, with nothing read or written.
 */
describe("oauth.get / oauth.upsert apply the public-or-owned server rule", () => {
  const PRIVATE_UUID = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";
  const OWNED_UUID = "cccccccc-3333-4333-8333-cccccccccccc";
  const MISSING_UUID = "dddddddd-4444-4444-8444-dddddddddddd";

  beforeEach(() => {
    servers.set(PRIVATE_UUID, { uuid: PRIVATE_UUID, user_id: "admin-2" });
    servers.set(OWNED_UUID, { uuid: OWNED_UUID, user_id: "admin-1" });
    rows.set(PRIVATE_UUID, {
      uuid: "00000000-0000-4000-8000-000000000002",
      mcp_server_uuid: PRIVATE_UUID,
      client_information: { client_id: "someone-elses-client" },
      tokens: { access_token: "someone-elses-token", token_type: "Bearer" },
      code_verifier: null,
      created_at: new Date("2026-10-08T00:00:00Z"),
      updated_at: new Date("2026-10-08T00:00:00Z"),
    });
  });

  it("refuses to read another administrator's private server, and returns nothing of its session", async () => {
    const result = await caller.get({ mcp_server_uuid: PRIVATE_UUID });

    expect(result).toEqual({
      success: false,
      message:
        "Access denied: You can only use servers you own or public servers",
    });
    expect(JSON.stringify(result)).not.toContain("someone-elses");
  });

  it("refuses to write another administrator's private server, and writes nothing", async () => {
    const result = await caller.upsert({
      mcp_server_uuid: PRIVATE_UUID,
      tokens: { access_token: "planted", token_type: "Bearer" },
    });

    expect(result).toEqual({
      success: false,
      error:
        "Access denied: You can only use servers you own or public servers",
    });
    expect(upsertCalls).toEqual([]);
    expect(rows.get(PRIVATE_UUID)?.tokens).toEqual({
      access_token: "someone-elses-token",
      token_type: "Bearer",
    });
  });

  it("refuses a server that does not exist, on both", async () => {
    const read = await caller.get({ mcp_server_uuid: MISSING_UUID });
    const write = await caller.upsert({
      mcp_server_uuid: MISSING_UUID,
      tokens: { access_token: "x", token_type: "Bearer" },
    });

    expect(read).toEqual({ success: false, message: "MCP server not found" });
    expect(write).toEqual({ success: false, error: "MCP server not found" });
    expect(upsertCalls).toEqual([]);
  });

  it("still serves a public server and the caller's own", async () => {
    for (const uuid of [SERVER_UUID, OWNED_UUID]) {
      const written = await caller.upsert({
        mcp_server_uuid: uuid,
        client_information: { client_id: `client-${uuid}` },
      });
      const read = await caller.get({ mcp_server_uuid: uuid });
      expect(written.success).toBe(true);
      expect(read.success).toBe(true);
    }
  });
});
