/**
 * The tool-call audit on the transport relay (`/mcp-proxy/server/*`, the
 * Inspector connected straight to one server).
 *
 * The relay only pumps JSON-RPC, so the outcome of each `tools/call` is read
 * from the answer that crosses it. A real SDK `Client` plays the admin's
 * browser, a real SDK `Server` plays the backend, and the relay (`mcpProxy`)
 * sits between them on in-memory transports, so the SDK's own ids, answers
 * and cancel run for real on both hops. The recorder is the audit sink the
 * real middleware uses (`setAuditRecorderForTesting`).
 *
 * Oracle: the row contract in `auditing.functional.ts` (one row per call,
 * `success` / `error_code` from the classifier or the JSON-RPC code, the
 * caller binding taken whole from one source, arguments never stored) and the
 * JSON-RPC 2.0 rule that a response carries its request's id.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  CallToolResultSchema,
  ErrorCode,
  ListToolsRequestSchema,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));

import mcpProxy, { MAX_PENDING_AUDITED_CALLS } from "./mcp-proxy";
import { runWithCallerContext } from "./metamcp/caller-context-store";
import { setAuditRecorderForTesting } from "./metamcp/metamcp-middleware/auditing.functional";

type Row = Record<string, unknown>;

const OPENER = {
  authMethod: "session",
  userId: "admin-opened",
  callerIp: "203.0.113.5",
  requestId: "req-open",
};

const recorder = vi.fn().mockResolvedValue(undefined);
const cleanups: Array<() => Promise<unknown>> = [];

/** What the backend does for one tool call. */
type Behavior = (args: Record<string, unknown>, signal: AbortSignal) => unknown;

async function relay(
  behaviors: Record<string, Behavior>,
  options: { audit?: boolean } = {},
) {
  const backend = new Server(
    { name: "backend", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  backend.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: Object.keys(behaviors).map((name) => ({
      name,
      inputSchema: { type: "object" as const },
    })),
  }));
  backend.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
    const behavior = behaviors[request.params.name];
    return (await behavior(
      (request.params.arguments ?? {}) as Record<string, unknown>,
      extra.signal,
    )) as never;
  });

  // browser <-> relay <-> backend, each hop a linked in-memory pair.
  const [browserSide, relayClientSide] = InMemoryTransport.createLinkedPair();
  const [relayServerSide, backendSide] = InMemoryTransport.createLinkedPair();
  await backend.connect(backendSide);
  mcpProxy({
    transportToClient: relayClientSide,
    transportToServer: relayServerSide,
    audit:
      options.audit === false
        ? undefined
        : { serverName: "registered-server", fallbackCaller: OPENER },
  });
  const browser = new Client({ name: "inspector", version: "1.0.0" });
  await browser.connect(browserSide);
  cleanups.push(() => browser.close());
  cleanups.push(() => backend.close());
  return { browser, backend };
}

const callTool = (
  browser: Client,
  name: string,
  args: Record<string, unknown> = {},
  signal?: AbortSignal,
) =>
  browser.request(
    { method: "tools/call", params: { name, arguments: args } },
    CallToolResultSchema,
    { signal, timeout: 10_000 },
  );

/** Lets the detached audit writes land, then returns what was recorded. */
async function rows(expected: number): Promise<Row[]> {
  for (let i = 0; i < 400 && recorder.mock.calls.length < expected; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
  // A moment more, so an unexpected extra row would show up too.
  await new Promise((resolve) => setTimeout(resolve, 20));
  return recorder.mock.calls.map(([row]) => row as Row);
}

const OK = { content: [{ type: "text", text: "done" }] };

beforeEach(() => {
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

describe("relay audit: one row per tools/call outcome", () => {
  it("records a success, attributed to the admin session", async () => {
    const { browser } = await relay({ ping: async () => OK });

    await callTool(browser, "ping", { note: "hello" });
    const written = await rows(1);

    expect(written).toHaveLength(1);
    expect(written[0]).toMatchObject({
      server_name: "registered-server",
      tool_name: "ping",
      success: true,
      auth_method: "session",
      user_id: "admin-opened",
      caller_ip: "203.0.113.5",
      request_id: "req-open",
      namespace_uuid: null,
    });
    expect(written[0].error_code).toBeUndefined();
    expect(typeof written[0].params_hash).toBe("string");
    expect(written[0].latency_ms).toEqual(expect.any(Number));
  });

  it("records a tool's isError result as a failure with the tool_error class", async () => {
    const { browser } = await relay({
      refuse: async () => ({
        isError: true,
        content: [{ type: "text", text: "ticket_id is required" }],
      }),
    });

    await callTool(browser, "refuse");
    const written = await rows(1);

    expect(written).toHaveLength(1);
    expect(written[0]).toMatchObject({
      tool_name: "refuse",
      success: false,
      error_code: "tool_error",
    });
    // Result text is never stored.
    expect(JSON.stringify(written[0])).not.toContain("ticket_id is required");
  });

  it("records a JSON-RPC error answer with its code", async () => {
    const { browser } = await relay({
      bad: async () => {
        throw new McpError(
          ErrorCode.InvalidParams,
          "ticket_id must be a number",
        );
      },
    });

    await expect(callTool(browser, "bad")).rejects.toMatchObject({
      code: ErrorCode.InvalidParams,
    });
    const written = await rows(1);

    expect(written).toHaveLength(1);
    expect(written[0]).toMatchObject({
      tool_name: "bad",
      success: false,
      error_code: String(ErrorCode.InvalidParams),
    });
  });

  it("never stores the arguments, only their hash and count-only shape", async () => {
    const { browser } = await relay({ ping: async () => OK });

    await callTool(browser, "ping", {
      password: "hunter2-secret-value",
      note: "x",
    });
    const written = await rows(1);

    const serialized = JSON.stringify(written[0]);
    expect(serialized).not.toContain("hunter2-secret-value");
    expect(serialized).not.toContain("password");
    expect(written[0].args_shape).toEqual({ keys: [], unverified_keys: 2 });
    expect(written[0].params_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("pairs each answer with its own call by JSON-RPC id when calls overlap", async () => {
    const { browser } = await relay({
      slow_fail: async () => {
        await new Promise((resolve) => setTimeout(resolve, 60));
        return { isError: true, content: [{ type: "text", text: "no" }] };
      },
      fast_ok: async () => OK,
    });

    await Promise.all([
      callTool(browser, "slow_fail"),
      callTool(browser, "fast_ok"),
    ]);
    const written = await rows(2);

    const byTool = Object.fromEntries(
      written.map((row) => [row.tool_name as string, row]),
    );
    expect(written).toHaveLength(2);
    expect(byTool.fast_ok).toMatchObject({ success: true });
    expect(byTool.slow_fail).toMatchObject({
      success: false,
      error_code: "tool_error",
    });
  });

  it("attributes a call to the request's own caller scope over the opener", async () => {
    const { browser } = await relay({ ping: async () => OK });

    await runWithCallerContext(
      {
        authMethod: "session",
        userId: "admin-this-request",
        requestId: "req-this-call",
      },
      () => callTool(browser, "ping"),
    );
    const written = await rows(1);

    expect(written[0]).toMatchObject({
      user_id: "admin-this-request",
      request_id: "req-this-call",
    });
    // One source, whole: nothing is mixed in from the opener.
    expect(written[0].caller_ip).toBeNull();
  });

  it("does not record other methods", async () => {
    const { browser } = await relay({ ping: async () => OK });

    await browser.listTools();
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(recorder).not.toHaveBeenCalled();
  });

  it("records nothing when the relay has no audit option", async () => {
    const { browser } = await relay({ ping: async () => OK }, { audit: false });

    await callTool(browser, "ping");
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(recorder).not.toHaveBeenCalled();
  });
});

describe("relay audit: calls that get no answer", () => {
  it("records an unknown tool outcome when the upstream POST returns 502", async () => {
    const [browserSide, relayClientSide] = InMemoryTransport.createLinkedPair();
    const relayServerSide = new StreamableHTTPClientTransport(
      new URL("https://backend.test/mcp"),
      {
        fetch: async () =>
          new Response("Upstream unavailable", { status: 502 }),
      },
    );
    await relayServerSide.start();
    const reply = vi.fn();
    browserSide.onmessage = reply;
    await browserSide.start();
    cleanups.push(() => browserSide.close());
    mcpProxy({
      transportToClient: relayClientSide,
      transportToServer: relayServerSide,
      audit: { serverName: "registered-server", fallbackCaller: OPENER },
    });

    await browserSide.send({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "write" },
    });
    const written = await rows(1);

    expect(reply).toHaveBeenCalledTimes(1);
    expect(reply.mock.calls[0][0]).toMatchObject({
      id: 1,
      error: { code: -32001 },
    });
    expect(written).toHaveLength(1);
    expect(written[0]).toMatchObject({
      tool_name: "write",
      success: false,
      error_code: "-32001",
      error_detail: "outcome_unknown",
    });
  });

  it("records an unknown outcome for a call still open when the session ends", async () => {
    let release: () => void = () => undefined;
    const started = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { browser } = await relay({
      hang: async (_args, signal) => {
        release();
        await new Promise<void>((resolve) =>
          signal.addEventListener("abort", () => resolve(), { once: true }),
        );
        return OK;
      },
    });

    const pending = callTool(browser, "hang").catch(() => undefined);
    await started;
    await browser.close();
    await pending;
    const written = await rows(1);

    expect(written).toHaveLength(1);
    expect(written[0]).toMatchObject({
      tool_name: "hang",
      success: false,
      error_code: "connection_closed",
      error_detail: "outcome_unknown",
    });
  });

  it("records one cancelled row for a caller's cancel, and none more when the backend answers later", async () => {
    let finish: () => void = () => undefined;
    let started: () => void = () => undefined;
    const running = new Promise<void>((resolve) => {
      started = resolve;
    });
    const { browser } = await relay({
      slow: async () => {
        started();
        await new Promise<void>((resolve) => {
          finish = resolve;
        });
        return OK;
      },
    });

    const controller = new AbortController();
    const outcome = callTool(browser, "slow", {}, controller.signal).catch(
      () => undefined,
    );
    await running;
    controller.abort();
    await outcome;
    const afterCancel = await rows(1);
    // The backend finishes after the cancel: its answer must not add a row.
    finish();
    await new Promise((resolve) => setTimeout(resolve, 40));
    const afterAnswer = recorder.mock.calls.map(([row]) => row as Row);

    expect(afterCancel).toHaveLength(1);
    expect(afterCancel[0]).toMatchObject({
      tool_name: "slow",
      success: false,
      error_code: "cancelled",
      error_detail: "outcome_unknown",
    });
    expect(afterAnswer).toHaveLength(1);
  });

  it(`still audits every call beyond ${MAX_PENDING_AUDITED_CALLS} open ones, at once, as unknown`, async () => {
    // The backend never answers; the relay must keep its map bounded.
    const [browserSide, relayClientSide] = InMemoryTransport.createLinkedPair();
    const [relayServerSide, backendSide] = InMemoryTransport.createLinkedPair();
    backendSide.onmessage = () => undefined;
    await backendSide.start();
    mcpProxy({
      transportToClient: relayClientSide,
      transportToServer: relayServerSide,
      audit: { serverName: "s", fallbackCaller: OPENER },
    });
    await browserSide.start();
    cleanups.push(() => browserSide.close());

    const total = MAX_PENDING_AUDITED_CALLS + 5;
    for (let id = 1; id <= total; id += 1) {
      await browserSide.send({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name: "t", arguments: {} },
      });
    }
    const overflow = await rows(5);
    expect(overflow).toHaveLength(5);
    expect(
      overflow.every((row) => row.error_code === "connection_closed"),
    ).toBe(true);

    // Closing settles the tracked ones too: one row per call, none lost.
    await browserSide.close();
    const all = await rows(total);
    expect(all).toHaveLength(total);
  });
});
