/**
 * The Inspector's direct-to-one-server route (`POST /mcp-proxy/server/mcp`):
 * every relay is built with the tool-call audit on, naming the server and the
 * signed-in admin who opened the session.
 *
 * The route is driven for real (the SDK transports and the relay are
 * stand-ins). What the relay then records for a call is covered by
 * `lib/mcp-proxy.audit.test.ts`.
 *
 * Oracle: the relay-audit contract in `lib/mcp-proxy.ts`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import express from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { findAllAccessibleToUserMock } = vi.hoisted(() => ({
  findAllAccessibleToUserMock: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

vi.mock("@modelcontextprotocol/sdk/client/streamableHttp.js", () => ({
  StreamableHTTPClientTransport: class {
    async start() {}
    async close() {}
    async send() {}
  },
}));
vi.mock("@modelcontextprotocol/sdk/server/streamableHttp.js", () => ({
  StreamableHTTPServerTransport: class {
    async start() {}
    async close() {}
    async handleRequest() {}
  },
}));

vi.mock("@/lib/metamcp/url-guard", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/metamcp/url-guard")>()),
  assertPublicMcpUrl: vi.fn(async (url: string) => ({ url: new URL(url) })),
  createGuardedFetch: vi.fn(() => fetch),
}));
vi.mock("../../lib/mcp-proxy", () => ({ default: vi.fn() }));
vi.mock("../../lib/metamcp/client", () => ({
  transformDockerUrl: (url: string) => url,
  POOL_GUARD_OPTIONS: {},
}));
vi.mock("../../db/repositories", () => ({
  mcpServersRepository: {
    findAllAccessibleToUser: findAllAccessibleToUserMock,
  },
  oauthSessionsRepository: {
    findByMcpServerUuid: vi.fn(async () => undefined),
  },
}));
vi.mock("../../db/index", () => ({ db: {}, pool: {} }));

const { default: serverRouter } = await import("./server");
const { default: mcpProxy } = await import("../../lib/mcp-proxy");

const SERVER_UUID = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa";
const ADMIN_ID = "admin-1";

const registeredServer = {
  uuid: SERVER_UUID,
  name: "filesystem",
  type: "STREAMABLE_HTTP",
  url: "https://files.example.test/mcp",
  headers: {},
  bearerToken: null,
  user_id: null,
};

async function openSession(): Promise<void> {
  const req = {
    method: "POST",
    url: "/mcp",
    originalUrl: "/mcp-proxy/server/mcp",
    baseUrl: "",
    query: { mcpServerUuid: SERVER_UUID },
    headers: {},
    user: { id: ADMIN_ID, role: "admin", email: "admin@example.test" },
  } as unknown as express.Request;
  const res = {
    statusCode: 200,
    headersSent: false,
    status() {
      return res;
    },
    json() {
      return res;
    },
    end() {
      return res;
    },
    on() {
      return res;
    },
    setHeader() {
      return res;
    },
  };
  await new Promise<void>((resolve, reject) => {
    (serverRouter as unknown as express.RequestHandler)(
      req,
      res as unknown as express.Response,
      (err?: unknown) => (err ? reject(err) : resolve()),
    );
    setTimeout(resolve, 50);
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  findAllAccessibleToUserMock.mockResolvedValue([registeredServer]);
});

describe("POST /mcp-proxy/server/mcp: the relay it builds", () => {
  it("turns the tool-call audit on, naming the server and the signed-in admin", async () => {
    await openSession();

    expect(mcpProxy).toHaveBeenCalledTimes(1);
    const options = vi.mocked(mcpProxy).mock.calls[0][0];
    expect(options.audit).toMatchObject({
      serverName: "filesystem",
      fallbackCaller: { authMethod: "session", userId: ADMIN_ID },
    });
  });
});

/**
 * The WIRING, pinned at source level, as `metamcp.caller-binding.test.ts` pins
 * the namespace Inspector. A relay built without `audit`, or a dispatch that
 * runs outside a caller scope, writes no row or an un-attributed one and
 * nothing fails.
 */
describe("direct-server Inspector wiring", () => {
  const source = readFileSync(join(__dirname, "server.ts"), "utf8");
  const count = (pattern: RegExp) => source.match(pattern)?.length ?? 0;

  it("builds every relay with the audit on", () => {
    expect(count(/mcpProxy\(\{/g)).toBe(1);
    expect(count(/audit: relayAudit\(req\)/g)).toBe(1);
  });

  it.each([
    [
      "POST /mcp, new session",
      /runWithCallerContext\(inspectorCaller\(req\),\s*\(\)\s*=>\s*transportToClient\.handleRequest\(req, res\)/,
    ],
    [
      "POST /mcp, existing session",
      /runWithCallerContext\(inspectorCaller\(req\),\s*\(\)\s*=>\s*\(transport as StreamableHTTPServerTransport\)\.handleRequest\(req, res\)/,
    ],
  ])("keeps the caller scope on the %s dispatch", (_label, pattern) => {
    expect(source).toMatch(pattern);
  });

  it("accounts for every dispatch in the file", () => {
    // GET /mcp opens the server-to-client stream and carries no tools/call,
    // so it is the one deliberate exclusion; pinning the total makes a new
    // dispatch decide instead of inheriting an unattributed path.
    expect(count(/\.handleRequest\(/g)).toBe(3);
  });
});
