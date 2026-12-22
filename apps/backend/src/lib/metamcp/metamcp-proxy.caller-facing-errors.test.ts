/**
 * What a consumer reads when a backend call fails, through the REAL gateway
 * server (`createServer`), the real auditing chain and the real SDK on both
 * hops.
 *
 * A transport failure (a refused connection, which names the address it
 * dialled) and an upstream 401, 403 or 5xx answer (whose body is the
 * server's own text) reach the consumer as a fixed internal-error message and
 * the status class. A backend's own JSON-RPC answer and its `isError` result
 * reach it unchanged, because agents read that text to correct the next call.
 * The audit row still records the real classification, so the replacement is
 * about what the consumer reads, not about what the operator can see.
 */
import {
  CallToolResultSchema,
  ErrorCode,
} from "@modelcontextprotocol/sdk/types.js";
import { McpError } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  connectGateway,
  connectHttpBackend,
  type Gateway,
  type HttpCallFate,
  makeBackend,
  makeHttpBackend,
  makeHttpRefusingBackend,
} from "./tool-call-harness.test-util";

const { getSessionMock, auditRepoImports } = vi.hoisted(() => ({
  getSessionMock: vi.fn(),
  auditRepoImports: { count: 0 },
}));

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("../../db", () => ({ db: {} }));
vi.mock("../../db/schema", () => ({}));
vi.mock("../../db/repositories/namespaces.repo", () => ({
  namespacesRepository: {
    findServersForNamespaceToolName: vi.fn().mockResolvedValue([]),
  },
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
// The audit sink is pinned in beforeEach so the lazy repository import never
// starts; the count proves it stayed that way.
vi.mock("../../db/repositories/tool-call-audit.repo", () => {
  auditRepoImports.count += 1;
  return { toolCallAuditRepository: { record: vi.fn() } };
});
vi.mock("../../trpc/tools.impl", () => ({
  toolsImplementations: {
    syncFromListing: vi.fn().mockResolvedValue(undefined),
  },
}));
vi.mock("../config.service", () => ({
  configService: {
    getMcpResetTimeoutOnProgress: async () => true,
    getMcpTimeout: async () => 5_000,
    getMcpMaxTotalTimeout: async () => 600_000,
    getMcpToolCallReconnectWarmupTimeout: async () => 0,
  },
}));
vi.mock("./fetch-metamcp", () => {
  const getMcpServers = vi.fn(async () => ({
    "server-ninja": { name: "ninja" },
  }));
  return {
    getMcpServers,
    getNamespaceListingServers: vi.fn(async () => ({
      routable: await getMcpServers(),
      unsupported: {},
    })),
    getNamespaceServerStates: vi.fn(async () => []),
  };
});
vi.mock("./mcp-server-pool", () => ({
  mcpServerPool: {
    getSession: getSessionMock,
    invalidateServerConnection: vi.fn(),
    cleanupSession: vi.fn(),
    isPooledClient: () => true,
    getPoolStatus: () => ({ idle: 1, active: 1 }),
  },
}));
// The filter needs the database and the overrides read it; both pass through.
// The auditing, retired-tool and timeout-hint middleware are the real ones.
vi.mock("./metamcp-middleware/filter-tools.functional", () => ({
  createFilterCallToolMiddleware: () => (next: unknown) => next,
  createFilterListToolsMiddleware: () => (next: unknown) => next,
}));
vi.mock("./metamcp-middleware/strip-titles.functional", () => ({
  createStripTitlesListToolsMiddleware: () => (next: unknown) => next,
}));
vi.mock("./cold-connect-broker-fallback", () => ({
  resolveColdConnectBrokerFallback: () => undefined,
}));
vi.mock("./tool-call-warmup", () => ({
  acquireSessionWithBoundedWarmup: vi.fn(async () => undefined),
}));

import { connectMetaMcpClient } from "./client";
import { setAuditRecorderForTesting } from "./metamcp-middleware/auditing.functional";
import { createServer } from "./metamcp-proxy";

const TOOL = "ninja__long_job";
const BODY_SECRET = "upstream-body-text-that-must-not-reach-the-caller";

const cleanups: Array<() => Promise<unknown>> = [];
const recorder = vi.fn().mockResolvedValue(undefined);

async function gateway(): Promise<Gateway> {
  const made = await connectGateway(createServer);
  cleanups.push(() => made.close());
  return made;
}

const call = (gw: Gateway) =>
  gw.consumer.request(
    { method: "tools/call", params: { name: TOOL, arguments: {} } },
    CallToolResultSchema,
    { timeout: 10_000 },
  );

/** The error the consumer sees for one call, or fails the test. */
async function consumerError(gw: Gateway): Promise<McpError> {
  try {
    await call(gw);
  } catch (error) {
    return error as McpError;
  }
  throw new Error("expected the call to fail");
}

beforeEach(() => {
  getSessionMock.mockReset();
  recorder.mockClear();
  setAuditRecorderForTesting(recorder);
});

afterEach(async () => {
  setAuditRecorderForTesting(null);
  while (cleanups.length > 0) {
    await cleanups
      .pop()?.()
      .catch(() => undefined);
  }
});

describe("what the consumer reads for a replaced backend failure", () => {
  it.each([
    [401, "The backend refused the request (HTTP 401)."],
    [403, "The backend refused the request (HTTP 403)."],
    [500, "The backend failed the request (HTTP 5xx)."],
    [503, "The backend failed the request (HTTP 5xx)."],
  ])(
    "answers an upstream HTTP %s with fixed text, not the body",
    async (status, sentence) => {
      const made = await makeHttpRefusingBackend([status], {
        serverName: "ninja",
        body: BODY_SECRET,
        refuseOnly: "tools/call",
      });
      cleanups.push(() => made.close());
      getSessionMock.mockResolvedValue(made.session);

      const error = await consumerError(await gateway());

      expect(error.code).toBe(ErrorCode.InternalError);
      expect(error.message).toContain(sentence);
      // A 5xx can come after the tool ran; a refusal cannot.
      expect(error.message.includes("The outcome is unknown")).toBe(
        status >= 500,
      );
      expect(error.message).not.toContain(BODY_SECRET);
      // One "MCP error" prefix, as the SDK client adds it to the server's text.
      expect(error.message).not.toMatch(/MCP error -?\d+: MCP error/);
      expect(error.data).toEqual({
        statusClass: status >= 500 ? "5xx" : String(status),
      });
    },
  );

  it("answers a refused connection with fixed text that names no address", async () => {
    const refused = new TypeError("fetch failed", {
      cause: Object.assign(new Error("connect ECONNREFUSED 10.1.2.3:8080"), {
        code: "ECONNREFUSED",
        syscall: "connect",
        address: "10.1.2.3",
        port: 8080,
      }),
    });
    const made = await makeHttpRefusingBackend([200], {
      serverName: "ninja",
      failWith: refused,
      refuseOnly: "tools/call",
    });
    cleanups.push(() => made.close());
    getSessionMock.mockResolvedValue(made.session);

    const error = await consumerError(await gateway());

    expect(error.code).toBe(ErrorCode.InternalError);
    expect(error.message).toContain("could not be reached");
    expect(error.message).not.toMatch(/10\.1\.2\.3|ECONNREFUSED/);
  });

  it("still records the real failure class in the audit row", async () => {
    const made = await makeHttpRefusingBackend([403], {
      serverName: "ninja",
      body: BODY_SECRET,
      refuseOnly: "tools/call",
    });
    cleanups.push(() => made.close());
    getSessionMock.mockResolvedValue(made.session);

    await consumerError(await gateway());
    for (let i = 0; i < 200 && recorder.mock.calls.length < 1; i += 1) {
      await Promise.resolve();
    }

    expect(recorder).toHaveBeenCalledTimes(1);
    expect(recorder.mock.calls[0][0]).toMatchObject({
      success: false,
      error_code: "403",
    });
  });
});

describe("a call that may have run is not reported as not reached", () => {
  async function failingCall(fate: HttpCallFate, stopFirst = false) {
    const backend = await makeHttpBackend(fate);
    cleanups.push(() => backend.stop());
    const session = await connectHttpBackend(connectMetaMcpClient, backend.url);
    cleanups.push(() => session.cleanup());
    getSessionMock.mockResolvedValue(session);
    const gw = await gateway();
    // Routed by a listing first, so the call is the only request that fails.
    await gw.consumer.listTools();
    if (stopFirst) await backend.stop();
    return { error: await consumerError(gw), calls: backend.calls };
  }

  it.each([
    [
      "closes the connection without answering",
      "no_answer",
      ErrorCode.InternalError,
      { statusClass: "transport" },
      "The connection to the backend failed during the call.",
    ],
    [
      "cuts its answer stream",
      "cut_stream",
      ErrorCode.ConnectionClosed,
      undefined,
      "Connection closed.",
    ],
    [
      "answers HTTP 502",
      "bad_gateway",
      ErrorCode.InternalError,
      { statusClass: "5xx" },
      "The backend failed the request (HTTP 5xx).",
    ],
  ] as const)(
    "says the outcome is unknown when the server %s",
    async (_label, fate, code, data, sentence) => {
      const { error, calls } = await failingCall(fate);

      // The tool did reach the server, once.
      expect(calls).toEqual(["long_job"]);
      expect(error.code).toBe(code);
      expect(error.data).toEqual(data);
      expect(error.message).toContain(sentence);
      expect(error.message).toContain(
        "The outcome is unknown: the tool may have applied the change",
      );
    },
  );

  it("does not claim the call may have run when the connection is refused", async () => {
    const { error, calls } = await failingCall("no_answer", true);

    expect(calls).toEqual([]);
    expect(error.code).toBe(ErrorCode.InternalError);
    expect(error.data).toEqual({ statusClass: "transport" });
    expect(error.message).toContain("could not be reached");
    expect(error.message).not.toContain("outcome is unknown");
  });
});

describe("what the consumer still reads unchanged", () => {
  it("passes a backend's own JSON-RPC error through with its code and text", async () => {
    const made = await makeBackend(
      async () => {
        throw new McpError(
          ErrorCode.InvalidParams,
          "ticket_id must be a number",
        );
      },
      { toolName: "long_job", serverName: "ninja" },
    );
    cleanups.push(() => made.close());
    getSessionMock.mockResolvedValue(made.session);

    const error = await consumerError(await gateway());

    expect(error.code).toBe(ErrorCode.InvalidParams);
    expect(error.message).toContain("ticket_id must be a number");
  });

  it("passes a backend's isError result text through", async () => {
    const made = await makeBackend(
      async () => ({
        isError: true,
        content: [{ type: "text", text: "ticket_id is required" }],
      }),
      { toolName: "long_job", serverName: "ninja" },
    );
    cleanups.push(() => made.close());
    getSessionMock.mockResolvedValue(made.session);

    const result = await call(await gateway());

    expect(result.isError).toBe(true);
    expect(result.content).toEqual([
      { type: "text", text: "ticket_id is required" },
    ]);
  });
});
