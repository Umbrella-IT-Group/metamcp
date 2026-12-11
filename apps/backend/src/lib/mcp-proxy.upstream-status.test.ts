import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { McpError } from "@modelcontextprotocol/sdk/types.js";
import { isRelayedUpstream401 } from "@repo/zod-types";
import { describe, expect, it, vi } from "vitest";

import mcpProxy, { upstreamHttpStatus } from "./mcp-proxy";

// An upstream that answers 401 with an empty body must reach the inspector as
// an error the UI recognises, otherwise it shows "connection error" instead
// of starting the OAuth flow.

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), debug: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

function fakeTransport(sendImpl: (m: JSONRPCMessage) => Promise<void>) {
  return {
    start: vi.fn(async () => {}),
    close: vi.fn(async () => {}),
    send: vi.fn(sendImpl),
  } as unknown as Transport & { send: ReturnType<typeof vi.fn> };
}

async function relayFailure(error: Error) {
  const client = fakeTransport(async () => {});
  const server = fakeTransport(async () => {
    throw error;
  });
  mcpProxy({ transportToClient: client, transportToServer: server });
  client.onmessage?.({
    jsonrpc: "2.0",
    id: 7,
    method: "initialize",
    params: {},
  });
  await vi.waitFor(() => expect(client.send).toHaveBeenCalled());
  return client.send.mock.calls[0][0] as {
    id: number;
    error: { code: number; message: string; data: unknown };
  };
}

describe("mcpProxy upstream error relay", () => {
  it("marks an upstream 401 so the UI can start OAuth", async () => {
    const reply = await relayFailure(
      new StreamableHTTPError(401, "Error POSTing to endpoint: "),
    );
    expect(reply.id).toBe(7);
    expect(reply.error.code).toBe(-32001);
    expect(reply.error.message).toContain("401 Unauthorized");
    expect(reply.error.data).toEqual({
      code: 401,
      httpStatus: 401,
      message: "Streamable HTTP error: Error POSTing to endpoint: ",
    });
  });

  it("keeps the message of other upstream HTTP errors", async () => {
    const reply = await relayFailure(
      new StreamableHTTPError(500, "Error POSTing to endpoint: boom"),
    );
    expect(reply.error.message).toBe(
      "Streamable HTTP error: Error POSTing to endpoint: boom",
    );
    expect(reply.error.data).toMatchObject({ httpStatus: 500 });
  });

  it("does not relay the SDK's -1 content-type code as an HTTP status", async () => {
    // The SDK throws StreamableHTTPError(-1, "Unexpected content type: ...")
    // when a backend answers 200 with a body that is neither JSON nor SSE.
    // -1 is not an HTTP status, so the reply keeps the old shape (the error
    // itself as `data`) and carries no httpStatus.
    const error = new StreamableHTTPError(
      -1,
      "Unexpected content type: text/html",
    );
    const reply = await relayFailure(error);
    expect(reply.error.message).toBe(error.message);
    expect(reply.error.data).toBe(error);
    expect(reply.error.data).not.toHaveProperty("httpStatus");
  });

  it("leaves non-HTTP errors untouched", async () => {
    const reply = await relayFailure(new Error("socket hang up"));
    expect(reply.error.message).toBe("socket hang up");
  });

  it("reads the status only from transport HTTP errors", () => {
    expect(upstreamHttpStatus(new StreamableHTTPError(401, "x"))).toBe(401);
    expect(
      upstreamHttpStatus(Object.assign(new Error("x"), { code: 401 })),
    ).toBe(undefined);
  });

  it("accepts only codes that are real HTTP statuses (100 to 599)", () => {
    for (const code of [100, 401, 599]) {
      expect(upstreamHttpStatus(new StreamableHTTPError(code, "x"))).toBe(code);
    }
    for (const code of [-1, 0, 99, 600, 1.5]) {
      expect(upstreamHttpStatus(new StreamableHTTPError(code, "x"))).toBe(
        undefined,
      );
    }
  });
});

describe("mcpProxy upstream 401 seen by a real MCP client", () => {
  async function connectThroughProxy(upstreamError: Error) {
    const { Client } = await import(
      "@modelcontextprotocol/sdk/client/index.js"
    );
    const { InMemoryTransport } = await import(
      "@modelcontextprotocol/sdk/inMemory.js"
    );
    const { McpError } = await import("@modelcontextprotocol/sdk/types.js");
    const [clientSide, proxySide] = InMemoryTransport.createLinkedPair();
    const upstream = fakeTransport(async () => {
      throw upstreamError;
    });
    mcpProxy({ transportToClient: proxySide, transportToServer: upstream });
    await proxySide.start();
    const client = new Client({ name: "inspector-test", version: "1.0.0" });
    const error = await client.connect(clientSide).then(
      () => undefined,
      (e: unknown) => e,
    );
    return { error, McpError };
  }

  it("rejects connect() with an McpError carrying httpStatus 401", async () => {
    const { error, McpError } = await connectThroughProxy(
      new StreamableHTTPError(401, "Error POSTing to endpoint: "),
    );
    expect(error).toBeInstanceOf(McpError);
    const data = (error as InstanceType<typeof McpError>).data as {
      code: number;
      httpStatus: number;
    };
    expect(data.httpStatus).toBe(401);
    expect(data.code).toBe(401);
    expect((error as Error).message).toContain("401 Unauthorized");
    // The inspector UI starts OAuth on exactly this predicate.
    expect(isRelayedUpstream401(error)).toBe(true);
  });

  it("keeps httpStatus for a non-401 upstream failure", async () => {
    const { error, McpError } = await connectThroughProxy(
      new StreamableHTTPError(503, "Error POSTing to endpoint: down"),
    );
    expect(error).toBeInstanceOf(McpError);
    const data = (error as InstanceType<typeof McpError>).data as {
      httpStatus: number;
    };
    expect(data.httpStatus).toBe(503);
    expect((error as Error).message).not.toContain("401");
    expect(isRelayedUpstream401(error)).toBe(false);
  });
});

describe("isRelayedUpstream401 (UI decision to start OAuth)", () => {
  const data = (httpStatus: number) => ({
    code: httpStatus,
    httpStatus,
    message: "Streamable HTTP error: Error POSTing to endpoint: ",
  });

  it("is true only for an McpError relaying an upstream 401", () => {
    expect(isRelayedUpstream401(new McpError(-32001, "x", data(401)))).toBe(
      true,
    );
  });

  it("is false for other statuses, missing data and plain errors", () => {
    expect(isRelayedUpstream401(new McpError(-32001, "x", data(503)))).toBe(
      false,
    );
    expect(isRelayedUpstream401(new McpError(-32001, "x"))).toBe(false);
    expect(
      isRelayedUpstream401(Object.assign(new Error("x"), { data: data(401) })),
    ).toBe(false);
    expect(isRelayedUpstream401(undefined)).toBe(false);
  });
});
