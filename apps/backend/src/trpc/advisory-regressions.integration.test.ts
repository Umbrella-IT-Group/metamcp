/**
 * Published upstream advisories that this fork refuses, each driven over real
 * HTTP against a real Postgres so it stays refused:
 *  - CVE-2026-149102: a member mints an API key for someone else;
 *  - CVE-2026-149103: a member reads another user's private tool catalogue;
 *  - CVE-2026-149104: a member reads or clears the gateway logs;
 *  - CVE-2026-79537: a caller takes over a session with its id alone.
 * The first three go through the real /trpc router, the last through the real
 * public router with real keys. The MCP connection pools are stubbed.
 *
 * Opt-in via TEST_DATABASE_URL, pointed at a disposable, migrated database:
 *
 *   cd apps/backend
 *   DATABASE_URL=<url> npx drizzle-kit migrate
 *   TEST_DATABASE_URL=<url> npx vitest run \
 *     src/trpc/advisory-regressions.integration.test.ts
 */

import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import express from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { createFixture, type Fixture } from "./admin-plane-integration-fixture";

const TEST_DATABASE_URL = process.env.TEST_DATABASE_URL;
const describeIfDb = describe.skipIf(!TEST_DATABASE_URL);

vi.mock("@/utils/logger", () => ({
  default: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));
vi.mock("../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: {},
}));
// A session gets a real MCP server with no backends behind it.
vi.mock("../lib/metamcp/metamcp-server-pool", async () => {
  const { Server: McpServer } = await import(
    "@modelcontextprotocol/sdk/server/index.js"
  );
  return {
    metaMcpServerPool: {
      getServer: async () => ({
        server: new McpServer({ name: "itest", version: "0.0.0" }),
        cleanup: async () => {},
        handlerContext: {},
      }),
      getServerInstance: () => undefined,
      cleanupSession: async () => {},
    },
  };
});

describeIfDb("published advisories stay refused (real Postgres)", () => {
  let fx: Fixture;
  let endpointUuid = "";

  beforeAll(async () => {
    fx = await createFixture(TEST_DATABASE_URL as string, "advisory");
    endpointUuid = await fx.endpoint({ name: "advisory" });
  });

  afterAll(async () => {
    await fx?.close();
  });

  describe("CVE-2026-149102: minting a key for someone else", () => {
    // `endpoint_uuid` is what gets the request past input validation and on to
    // the ownership check; the message says which check refused it.
    const mintAsMember = async (userId: string | null, message: string) => {
      const name = `advisory-${userId ?? "public"}-${fx.run}`;

      const reply = await fx.trpc(
        "frontend.apiKeys.create",
        { name, user_id: userId, endpoint_uuid: endpointUuid },
        "mutation",
        { cookie: fx.memberCookie },
      );

      expect(reply.status).toBe(403);
      expect(reply.message).toBe(message);
      const { rows } = await fx.suiteLock.query(
        "SELECT uuid FROM api_keys WHERE name = $1",
        [name],
      );
      expect(rows).toEqual([]);
    };

    it("refuses a member minting a key for another user", async () => {
      await mintAsMember(
        fx.otherMemberId,
        "You can only create API keys owned by yourself.",
      );
    });

    it("refuses a member minting a public key", async () => {
      await mintAsMember(
        null,
        "Only administrators can create keys for everyone (public keys).",
      );
    });
  });

  it("CVE-2026-149103: a private server's catalogue is refused to another member and served to its owner", async () => {
    // Deleted with its owner by the fixture; its tool cascades.
    const [server] = await fx.db
      .insert(fx.schema.mcpServersTable)
      .values({
        name: `advisory-private-${fx.run}`,
        type: "STREAMABLE_HTTP",
        url: "https://upstream.example.test/mcp",
        user_id: fx.otherMemberId,
      })
      .returning({ uuid: fx.schema.mcpServersTable.uuid });
    await fx.db.insert(fx.schema.toolsTable).values({
      name: "private_tool",
      toolSchema: { type: "object" },
      mcp_server_uuid: server.uuid,
    });
    const read = (cookie: string) =>
      fx.trpc(
        "frontend.tools.getByMcpServerUuid",
        { mcpServerUuid: server.uuid },
        "query",
        { cookie },
      );

    const refused = await read(fx.memberCookie);
    expect(refused.data).toMatchObject({
      success: false,
      data: [],
      message: expect.stringContaining("Access denied"),
    });

    const owner = await read(fx.otherMemberCookie);
    expect(owner.data).toMatchObject({
      success: true,
      data: [expect.objectContaining({ name: "private_tool" })],
    });
  });

  describe("CVE-2026-149104: reading and clearing the logs", () => {
    it.each(["get", "history"])(
      "refuses a member logs.%s",
      async (procedure) => {
        const reply = await fx.trpc(`frontend.logs.${procedure}`, {}, "query", {
          cookie: fx.memberCookie,
        });

        expect(reply.status).toBe(403);
        expect(reply.code).toBe("FORBIDDEN");
      },
    );

    it("has no logs.clear, for a member or an administrator", async () => {
      for (const cookie of [fx.memberCookie, fx.ownerCookie]) {
        const reply = await fx.trpc("frontend.logs.clear", {}, "mutation", {
          cookie,
        });

        expect(reply.status).toBe(404);
        expect(reply.code).toBe("NOT_FOUND");
      }
    });

    it("still serves logs.get to an administrator", async () => {
      const reply = await fx.trpc("frontend.logs.get", {}, "query", {
        cookie: fx.ownerCookie,
      });

      expect(reply.status).toBe(200);
      expect(reply.data).toMatchObject({ success: true });
    });
  });

  // The route tests (streamable-http.test.ts) stamp the caller themselves;
  // here the real key authentication does it, so this pins the two together.
  describe("CVE-2026-79537: taking over a session by its id", () => {
    let server: Server;
    let url = "";

    beforeAll(async () => {
      const { default: publicRouter } = await import(
        "../routers/public-metamcp"
      );
      const { auditContextMiddleware } = await import(
        "../middleware/audit-context.middleware"
      );
      const app = express();
      app.use(auditContextMiddleware);
      app.use("/metamcp", publicRouter);
      await new Promise<void>((resolve) => {
        server = app.listen(0, "127.0.0.1", resolve);
      });
      const { port } = server.address() as AddressInfo;
      url = `http://127.0.0.1:${port}/metamcp/advisory-${fx.run}/mcp`;
    });

    afterAll(async () => {
      await new Promise((resolve) => server?.close(resolve));
    });

    it("refuses a second key that presents the first key's session id", async () => {
      const victim = await fx.dataKey({
        name: "victim",
        ownerId: fx.otherMemberId,
        endpointUuid,
      });
      const thief = await fx.dataKey({
        name: "thief",
        ownerId: fx.memberId,
        endpointUuid,
      });
      const send = async (
        key: string,
        message: Record<string, unknown>,
        sessionId?: string,
      ) => {
        const res = await fetch(url, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            "x-api-key": key,
            ...(sessionId ? { "mcp-session-id": sessionId } : {}),
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, ...message }),
        });
        await res.text();
        return res;
      };

      const opened = await send(victim.key, {
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "victim", version: "0.0.0" },
        },
      });
      expect(opened.status).toBe(200);
      const sessionId = opened.headers.get("mcp-session-id") as string;
      expect(sessionId).toBeTruthy();

      // 404, not 401: the second key itself authenticated.
      const stolen = await send(thief.key, { method: "ping" }, sessionId);
      expect(stolen.status).toBe(404);
      expect(stolen.headers.get("Mcp-Session-Reinitialize-Required")).toBe(
        "true",
      );

      const own = await send(victim.key, { method: "ping" }, sessionId);
      expect(own.status).toBe(200);

      await fetch(url, {
        method: "DELETE",
        headers: { "x-api-key": victim.key, "mcp-session-id": sessionId },
      });
    });
  });
});
