/**
 * A backend's HTTP 401 or 403 answer to a tool call, through the whole OpenAPI
 * route: `executeToolWithMiddleware`, the real middleware chain (audit
 * recorder included), the real handler and a real SDK `Client` on a real
 * `StreamableHTTPClientTransport` whose fetch answers the refusal.
 *
 * The oracle is "no sink holds the backend's response body". The sinks are
 * every logger level, the Live Logs entries, the durable gateway events and the
 * `tool_call_audit` rows. The consumer's own reply is held to the same rule: a
 * transport failure or an upstream 401, 403 or 5xx answer reaches it as fixed
 * text and the status class, with the raw text left to the log. A backend's own
 * JSON-RPC answer and its `isError` result are the consumer's to read, and are
 * pinned to pass through unchanged.
 *
 * The outer route catch used to log the rethrown error itself, which exposed
 * the body even though the handler fixes keep it out of their own lines. A 502
 * is the control: a failure that is not a refusal keeps its diagnostic error
 * in the log, so the redaction is not a blanket one.
 */
import { inspect } from "node:util";

import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  connectHttpBackend,
  type HttpCallFate,
  makeBackend,
  makeHttpBackend,
  makeHttpRefusingBackend,
  sleep,
} from "../../../lib/metamcp/tool-call-harness.test-util";

const { getSessionMock, getOpenApiServerMock, recordEventMock } = vi.hoisted(
  () => ({
    getSessionMock: vi.fn(),
    getOpenApiServerMock: vi.fn(),
    recordEventMock: vi.fn(),
  }),
);

vi.mock("../../../db/index", () => ({ db: {}, pool: {} }));
vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("@/lib/gateway-events/sink", () => ({
  recordGatewayEvent: recordEventMock,
}));
vi.mock("../../../lib/config.service", () => ({
  configService: {
    getMcpResetTimeoutOnProgress: async () => false,
    getMcpTimeout: async () => 60_000,
    getMcpMaxTotalTimeout: async () => 600_000,
  },
}));
vi.mock("../../../lib/metamcp/fetch-metamcp", () => ({
  getMcpServers: vi.fn(async () => ({
    "server-autotask": { name: "autotask" },
  })),
}));
vi.mock("../../../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: {
    getSession: getSessionMock,
    invalidateServerConnection: vi.fn(),
    isPooledClient: () => true,
  },
}));
vi.mock("../../../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: { getOpenApiServer: getOpenApiServerMock },
}));
vi.mock("../../../lib/metamcp/caller-context", () => ({
  callerBinding: vi.fn(() => undefined),
}));
vi.mock("../../../lib/metamcp/consumer-identity-resolver", () => ({
  resolveClientIdentity: vi.fn().mockResolvedValue({ name: "test-consumer" }),
}));
// The two curation middlewares read the database; the chain around them
// (audit, retired-tool, timeout hint) and the handler run for real.
vi.mock(
  "../../../lib/metamcp/metamcp-middleware/filter-tools.functional",
  () => ({
    createFilterCallToolMiddleware: () => (next: unknown) => next,
    createFilterListToolsMiddleware: () => (next: unknown) => next,
  }),
);
vi.mock(
  "../../../lib/metamcp/metamcp-middleware/strip-titles.functional",
  () => ({
    createStripTitlesListToolsMiddleware: () => (next: unknown) => next,
  }),
);

import logger from "@/utils/logger";

import { connectMetaMcpClient } from "../../../lib/metamcp/client";
import { metamcpLogStore } from "../../../lib/metamcp/log-store";
import { setAuditRecorderForTesting } from "../../../lib/metamcp/metamcp-middleware/auditing.functional";
import { resetBridgeAuditSchemasForTesting } from "./handlers";
import { executeToolWithMiddleware } from "./tool-execution";

const BODY_SECRET = "backend-body-text-that-must-not-be-logged";
// The words for a failure the tool may have run behind.
const UNKNOWN =
  "The outcome is unknown: the tool may have applied the change, partly applied it, or still be finishing. If this tool changes anything, read the target's current state before retrying: a repeat call can apply the change twice. A read-only call is safe to retry.";
const FAILED_5XX = `The backend failed the request (HTTP 5xx). ${UNKNOWN} Details are in the gateway log.`;
const cleanups: Array<() => Promise<unknown>> = [];

function makeRes() {
  const sent: { status?: number; body?: { message?: string } } = {};
  const res = {
    status: vi.fn((code: number) => {
      sent.status = code;
      return res;
    }),
    json: vi.fn((body: { message?: string }) => {
      sent.body = body;
      return res;
    }),
  };
  return { res, sent };
}

type MadeBackend = {
  session: unknown;
  close: () => Promise<unknown>;
};

/** A backend that answers every call after the handshake with `status`. */
const refusingWith = (status: number) => () =>
  makeHttpRefusingBackend([status], {
    serverName: "autotask",
    body: BODY_SECRET,
  });

/** One tool call through the route, with every sink captured. */
async function callThroughRoute(makeBackendFor: () => Promise<MadeBackend>) {
  const made = await makeBackendFor();
  cleanups.push(() => made.close());
  getSessionMock.mockResolvedValue(made.session);

  const audit = vi.fn().mockResolvedValue(undefined);
  setAuditRecorderForTesting(audit);
  const before = metamcpLogStore.getLogCount();
  const loggers = [logger.error, logger.warn, logger.info, logger.debug].map(
    (fn) => vi.mocked(fn),
  );
  loggers.forEach((fn) => fn.mockClear());
  recordEventMock.mockClear();

  const { res, sent } = makeRes();
  const req = {
    namespaceUuid: "ns-1",
    params: { tool_name: "autotask__slow_job" },
  } as unknown as Parameters<typeof executeToolWithMiddleware>[0];
  await executeToolWithMiddleware(req, res as never, {});
  // The audit write is detached from the call; let it land.
  await sleep(0);
  // What the store gained during the call, oldest first.
  const events = metamcpLogStore
    .getLogs()
    .slice(0, metamcpLogStore.getLogCount() - before)
    .reverse();

  const dump = (value: unknown) => inspect(value, { depth: null });
  return {
    sent,
    logs: dump(loggers.flatMap((fn) => fn.mock.calls)),
    events: dump(events),
    eventCount: events.length,
    gatewayEvents: dump(recordEventMock.mock.calls),
    auditRows: audit.mock.calls.map(([row]) => row),
    audit: dump(audit.mock.calls),
  };
}

beforeEach(() => {
  getSessionMock.mockReset();
  getOpenApiServerMock.mockReset();
  getOpenApiServerMock.mockResolvedValue({});
  resetBridgeAuditSchemasForTesting();
});

afterEach(async () => {
  setAuditRecorderForTesting(null);
  while (cleanups.length > 0) {
    await cleanups
      .pop()?.()
      .catch(() => undefined);
  }
});

describe("OpenAPI route: a backend's HTTP 401 or 403 answer to a tool call", () => {
  it.each([401, 403] as const)(
    "keeps the HTTP %s response body out of every log line, event and audit row",
    async (status) => {
      const seen = await callThroughRoute(refusingWith(status));

      // The sinks were really written (the absence checks below are not
      // vacuous), and they name the status instead of the body.
      expect(seen.eventCount).toBe(1);
      expect(seen.auditRows).toHaveLength(1);
      expect(seen.auditRows[0]).toMatchObject({
        success: false,
        error_code: String(status),
      });
      expect(seen.logs).toContain(`HTTP ${status}`);

      expect(seen.logs).not.toContain(BODY_SECRET);
      expect(seen.events).not.toContain(BODY_SECRET);
      expect(seen.gatewayEvents).not.toContain(BODY_SECRET);
      expect(seen.audit).not.toContain(BODY_SECRET);
    },
  );

  it.each([401, 403] as const)(
    "answers the consumer with fixed text and the status class for HTTP %s, keeping HTTP 500",
    async (status) => {
      const { sent } = await callThroughRoute(refusingWith(status));

      expect(sent.status).toBe(500);
      expect(sent.body).toMatchObject({ error: "Tool execution failed" });
      expect(sent.body?.message).toBe(
        `The backend refused the request (HTTP ${status}). Details are in the gateway log.`,
      );
      expect(JSON.stringify(sent.body)).not.toContain(BODY_SECRET);
    },
  );

  it("keeps the diagnostic error in the log for a 502 (negative control)", async () => {
    const seen = await callThroughRoute(refusingWith(502));

    expect(seen.logs).toContain(BODY_SECRET);
    expect(seen.auditRows).toHaveLength(1);
    expect(seen.auditRows[0]).toMatchObject({ error_code: "502" });
  });
});

describe("OpenAPI route: what the consumer reads for other backend failures", () => {
  it("keeps an upstream 502 in the 5xx class when its body mentions an unknown tool", async () => {
    const { sent } = await callThroughRoute(() =>
      makeHttpRefusingBackend([502], {
        serverName: "autotask",
        body: "Upstream service failed: Unknown tool: helper",
      }),
    );

    expect(sent.status).toBe(500);
    expect(sent.body?.message).toBe(FAILED_5XX);
  });

  it.each([500, 502, 503])(
    "answers a backend HTTP %s with fixed text and the 5xx class, not the body",
    async (status) => {
      const { sent } = await callThroughRoute(refusingWith(status));

      expect(sent.status).toBe(500);
      expect(sent.body?.message).toBe(FAILED_5XX);
      expect(JSON.stringify(sent.body)).not.toContain(BODY_SECRET);
    },
  );

  it("answers a connection failure with fixed text that names no address", async () => {
    const refused = new TypeError("fetch failed", {
      cause: Object.assign(new Error("connect ECONNREFUSED 10.1.2.3:8080"), {
        code: "ECONNREFUSED",
        syscall: "connect",
        address: "10.1.2.3",
        port: 8080,
      }),
    });
    const seen = await callThroughRoute(() =>
      makeHttpRefusingBackend([200], {
        serverName: "autotask",
        failWith: refused,
      }),
    );

    expect(seen.sent.status).toBe(500);
    expect(seen.sent.body?.message).toBe(
      "The backend could not be reached, or the connection to it failed. Details are in the gateway log.",
    );
    expect(JSON.stringify(seen.sent.body)).not.toMatch(/10\.1\.2\.3|ECONN/);
    // The raw failure is still in the log for the operator.
    expect(seen.logs).toContain("fetch failed");
  });

  it.each([
    [
      "closes the connection without answering",
      "no_answer",
      `The connection to the backend failed during the call. ${UNKNOWN} Details are in the gateway log.`,
    ],
    [
      "cuts its answer stream",
      "cut_stream",
      `MCP error -32000: Connection closed. ${UNKNOWN}`,
    ],
  ] as const)(
    "says the outcome is unknown when the server %s",
    async (_label, fate: HttpCallFate, message) => {
      const backend = await makeHttpBackend(fate);
      cleanups.push(() => backend.stop());
      const session = await connectHttpBackend(
        connectMetaMcpClient,
        backend.url,
      );

      const { sent } = await callThroughRoute(async () => ({
        session,
        close: () => session.cleanup(),
      }));

      expect(backend.calls).toEqual(["slow_job"]);
      expect(sent.status).toBe(500);
      expect(sent.body).toMatchObject({ error: "Tool execution failed" });
      expect(sent.body?.message).toBe(message);
    },
  );

  it("passes a backend's own JSON-RPC error through unchanged", async () => {
    const seen = await callThroughRoute(() =>
      makeBackend(
        async () => {
          throw new McpError(
            ErrorCode.InvalidParams,
            "ticket_id must be a number",
          );
        },
        { toolName: "slow_job", serverName: "autotask" },
      ),
    );

    expect(seen.sent.status).toBe(500);
    expect(seen.sent.body).toMatchObject({ error: "Tool execution failed" });
    expect(seen.sent.body?.message).toContain("ticket_id must be a number");
  });

  it("passes a backend's isError result text through unchanged", async () => {
    const seen = await callThroughRoute(() =>
      makeBackend(
        async () => ({
          isError: true,
          content: [{ type: "text", text: "ticket_id is required" }],
        }),
        { toolName: "slow_job", serverName: "autotask" },
      ),
    );

    expect(seen.sent.status).toBe(403);
    expect(seen.sent.body?.message).toBe("ticket_id is required");
  });
});
