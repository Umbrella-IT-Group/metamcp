/**
 * Every failed connect attempt reports a short reason through
 * `onConnectAttemptFailed`, for the servers page's "last connect failed"
 * indicator. The reason is the unwrapped network error or fixed text, never a
 * response body.
 *
 * Real SDK `Client` and `StreamableHTTPClientTransport` with a fake `fetch`
 * (the transport boundary), the same shape as
 * client-connect-auth-rejection.test.ts, so the error shapes are the SDK's
 * own.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../db/repositories/index", () => ({
  mcpServersRepository: {},
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    getServerMaxAttempts: vi.fn().mockResolvedValue(3),
    isServerInErrorState: vi.fn().mockResolvedValue(false),
    recordServerCrash: vi.fn(),
    markSuccess: vi.fn(),
  },
}));

import { connectMetaMcpClient } from "./client";
import { metamcpLogStore } from "./log-store";

const params = {
  uuid: "srv-1",
  name: "wordpress-staging",
  description: "",
  type: "STREAMABLE_HTTP",
  url: "http://stage.example.org/mcp",
  created_at: new Date().toISOString(),
  status: "active",
} as unknown as ServerParameters;

const BODY_SECRET = "backend-body-text-that-must-not-be-shown";

type Answer = "ok" | "dns" | number;

/** The transport boundary: answers like an MCP server, or fails. */
function fakeFetch(answer: Answer): typeof fetch {
  return (async (_url: unknown, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    if (method === "GET") return new Response(null, { status: 405 });
    if (method === "DELETE") return new Response(null, { status: 200 });
    if (answer === "dns") {
      // undici's shape: a generic wrapper with the real failure in `cause`.
      throw new TypeError("fetch failed", {
        cause: Object.assign(
          new Error("getaddrinfo ENOTFOUND stage.example.org"),
          { code: "ENOTFOUND", syscall: "getaddrinfo" },
        ),
      });
    }
    const body = JSON.parse(String(init?.body)) as {
      id?: number;
      method: string;
    };
    if (body.method === "initialize") {
      if (typeof answer === "number") {
        return new Response(BODY_SECRET, { status: answer });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: body.id,
        result: {
          protocolVersion: "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: { name: "fake", version: "1" },
        },
      });
    }
    return new Response(null, { status: 202 });
  }) as typeof fetch;
}

function connectWith(
  answer: Answer,
  onConnectAttemptFailed: (info: { reason: string }) => void,
) {
  const createClient = vi.fn(() => ({
    client: new Client({ name: "metamcp", version: "1.0.0" }),
    transport: new StreamableHTTPClientTransport(new URL(params.url ?? ""), {
      fetch: fakeFetch(answer),
    }),
  }));
  const promise = connectMetaMcpClient(params, undefined, undefined, {
    createClient: createClient as never,
    onConnectAttemptFailed,
  });
  return { promise, createClient };
}

beforeEach(() => {
  vi.spyOn(metamcpLogStore, "record").mockImplementation(() => {});
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("onConnectAttemptFailed", () => {
  it("reports the network error behind a DNS failure, once per attempt", async () => {
    const hook = vi.fn();
    const attempt = connectWith("dns", hook);

    await vi.runAllTimersAsync();
    const result = await attempt.promise;

    expect(result).toBeUndefined();
    expect(attempt.createClient).toHaveBeenCalledTimes(3);
    expect(hook).toHaveBeenCalledTimes(3);
    for (const [info] of hook.mock.calls) {
      expect(info).toEqual({ reason: "getaddrinfo ENOTFOUND" });
    }
  });

  it("names a 5xx by its status and never carries the response body", async () => {
    const hook = vi.fn();
    const attempt = connectWith(502, hook);

    await vi.runAllTimersAsync();
    await attempt.promise;

    expect(hook).toHaveBeenCalledTimes(3);
    for (const [info] of hook.mock.calls) {
      expect(info).toEqual({
        reason: "the backend answered the connect with HTTP 502",
      });
    }
    expect(JSON.stringify(hook.mock.calls)).not.toContain(BODY_SECRET);
  });

  it.each([
    [401, "the backend rejected the gateway's credentials (HTTP 401)"],
    [403, "the backend refused the gateway's access (HTTP 403)"],
  ] as const)(
    "reports the fixed text for a %s, once (the connect stops there)",
    async (status, reason) => {
      const hook = vi.fn();
      const attempt = connectWith(status, hook);

      await attempt.promise;

      expect(hook.mock.calls).toEqual([[{ reason }]]);
    },
  );

  it("is not called for a connect that succeeds", async () => {
    const hook = vi.fn();
    const attempt = connectWith("ok", hook);

    const result = await attempt.promise;

    expect(result).toBeDefined();
    expect(hook).not.toHaveBeenCalled();
    await result?.cleanup();
  });

  it("does not let a throwing hook change the connect's outcome or retries", async () => {
    const hook = vi.fn(() => {
      throw new Error("hook bug");
    });
    const attempt = connectWith("dns", hook);

    await vi.runAllTimersAsync();
    const result = await attempt.promise;

    expect(result).toBeUndefined();
    expect(attempt.createClient).toHaveBeenCalledTimes(3);
    expect(hook).toHaveBeenCalledTimes(3);
  });
});
