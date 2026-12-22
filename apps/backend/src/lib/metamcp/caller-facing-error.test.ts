/**
 * What a caller is told when a backend call fails at the HTTP or network
 * layer. The errors are the ones the real SDK transport class and the real Node
 * network stack produce (a fake `fetch` returning a real `Response`, a real
 * refused connection), so a change in an SDK message or code shape fails here
 * instead of silently letting backend text through.
 *
 * Oracle: the SDK source (client/streamableHttp.js) for the error shapes, and
 * the rule in caller-facing-error.ts: only transport failures and upstream 401,
 * 403 and 5xx answers are replaced; a backend's own JSON-RPC answer and the
 * gateway's own errors pass through.
 */
import type { AddressInfo } from "node:net";
import { createServer } from "node:net";
import { inspect } from "node:util";

import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { BackendUnavailableError } from "./backend-unavailable";
import {
  CallerFacingBackendError,
  callerFacingBackendMessage,
  classifyBackendFailureForCaller,
  noteToolCallSendFailure,
  toCallerFacingError,
} from "./caller-facing-error";

const ORIGIN = "https://backend.test/mcp";
const BODY = "upstream-body-text 10.9.8.7:5432 internal-detail";
const INIT = {
  jsonrpc: "2.0" as const,
  id: 1,
  method: "initialize",
  params: {},
};

async function postError(status: number, body = BODY): Promise<Error> {
  const transport = new StreamableHTTPClientTransport(new URL(ORIGIN), {
    fetch: async () => new Response(body, { status }),
  });
  await transport.start();
  try {
    await transport.send(INIT);
  } catch (error) {
    return error as Error;
  }
  throw new Error("expected the POST to fail");
}

async function streamOpenError(status: number): Promise<Error> {
  // The SDK opens the GET stream itself after the initialized notification, so
  // drive the private open directly.
  const transport = new StreamableHTTPClientTransport(new URL(ORIGIN), {
    fetch: async () => new Response(BODY, { status }),
  });
  await transport.start();
  try {
    await (
      transport as unknown as { _startOrAuthSse: (o: object) => Promise<void> }
    )._startOrAuthSse({});
  } catch (error) {
    return error as Error;
  }
  throw new Error("expected the stream open to fail");
}

/** A real refused connection: undici's wrapper over a Node system error. */
async function refusedConnection(): Promise<Error> {
  // A port that was just free and is closed again, so nothing is listening
  // (fetch refuses a few well-known ports outright, which is a different
  // error, so the port is not picked by hand).
  const probe = createServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address() as AddressInfo;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  try {
    await fetch(`http://127.0.0.1:${port}/`);
  } catch (error) {
    return error as Error;
  }
  throw new Error("expected the connection to be refused");
}

describe("classifyBackendFailureForCaller: replaced failures", () => {
  it.each([401, 403] as const)(
    "replaces a Streamable HTTP POST answered with %s",
    async (status) => {
      const failure = classifyBackendFailureForCaller(await postError(status));
      expect(failure?.failureClass).toBe(String(status));
      expect(failure?.message).toContain(`HTTP ${status}`);
    },
  );

  it.each([500, 502, 503, 599])(
    "replaces a Streamable HTTP POST answered with %s as 5xx",
    async (status) => {
      const failure = classifyBackendFailureForCaller(await postError(status));
      expect(failure?.failureClass).toBe("5xx");
      expect(failure?.message).toContain("HTTP 5xx");
    },
  );

  it("replaces a Streamable HTTP stream open answered with 503", async () => {
    expect(
      classifyBackendFailureForCaller(await streamOpenError(503))?.failureClass,
    ).toBe("5xx");
  });

  it("replaces a refused connection, which names the address it dialled", async () => {
    const error = await refusedConnection();
    // The raw error does carry the address somewhere in its chain (so the
    // absence below is not vacuous); the replacement must not.
    expect(inspect(error, { depth: 6 })).toContain("127.0.0.1");
    const failure = classifyBackendFailureForCaller(error);
    expect(failure?.failureClass).toBe("transport");
    expect(failure?.message).not.toMatch(/127\.0\.0\.1|ECONNREFUSED/);
  });

  it("finds the network failure behind a wrapper's cause", () => {
    const leaf = Object.assign(new Error("connect ETIMEDOUT 10.1.2.3:443"), {
      code: "ETIMEDOUT",
      syscall: "connect",
    });
    const wrapped = new Error("request failed", { cause: leaf });
    expect(classifyBackendFailureForCaller(wrapped)?.failureClass).toBe(
      "transport",
    );
  });

  it("never carries any part of the raw text or body", async () => {
    for (const error of [
      await postError(500),
      await postError(403),
      await refusedConnection(),
    ]) {
      const message = callerFacingBackendMessage(error) ?? "";
      expect(message).not.toContain("upstream-body-text");
      expect(message).not.toContain("10.9.8.7");
      expect(message).not.toContain("internal-detail");
    }
  });
});

describe("classifyBackendFailureForCaller: answers that pass through", () => {
  it("leaves a backend's own JSON-RPC error alone", () => {
    const error = new McpError(
      ErrorCode.InvalidParams,
      "ticket_id must be a number",
    );
    expect(classifyBackendFailureForCaller(error)).toBeUndefined();
    expect(toCallerFacingError(error)).toBe(error);
  });

  it("leaves the SDK's timeout and connection-closed rejections alone", () => {
    for (const code of [ErrorCode.RequestTimeout, ErrorCode.ConnectionClosed]) {
      const error = new McpError(code, "Request timed out");
      expect(classifyBackendFailureForCaller(error)).toBeUndefined();
    }
  });

  it("leaves an McpError whose text quotes a status alone", () => {
    const error = new McpError(
      ErrorCode.InternalError,
      "Streamable HTTP error: Error POSTing to endpoint: 500 upstream",
    );
    expect(classifyBackendFailureForCaller(error)).toBeUndefined();
  });

  it.each([400, 404, 409, 422, 429])(
    "leaves an HTTP %s answer alone: a backend's own answer to the call",
    async (status) => {
      expect(classifyBackendFailureForCaller(await postError(status))).toBe(
        undefined,
      );
    },
  );

  it("does not read a status quoted in free text", () => {
    expect(
      classifyBackendFailureForCaller(new Error("backend said HTTP 500 once")),
    ).toBeUndefined();
    // A numeric code with a message the SDK did not write is not an SDK shape.
    const lookalike = Object.assign(new Error("something HTTP 502"), {
      code: 502,
    });
    expect(classifyBackendFailureForCaller(lookalike)).toBeUndefined();
  });

  it("leaves the gateway's own errors alone", () => {
    const own = [
      new BackendUnavailableError("autotask__x", "autotask", "no_session"),
      new Error("Unknown tool: autotask__missing"),
      new Error("Not connected"),
      new Error("Access denied to tool x: not mounted"),
    ];
    for (const error of own) {
      expect(classifyBackendFailureForCaller(error)).toBeUndefined();
      expect(toCallerFacingError(error)).toBe(error);
    }
  });

  it("ignores values that are not errors", () => {
    for (const value of [undefined, null, "fetch failed", 502, {}]) {
      expect(classifyBackendFailureForCaller(value)).toBeUndefined();
      expect(toCallerFacingError(value)).toBe(value);
    }
  });
});

describe("toCallerFacingError", () => {
  it("throws an internal-error carrier with fixed text and the class", async () => {
    const replaced = toCallerFacingError(await postError(502));
    expect(replaced).toBeInstanceOf(CallerFacingBackendError);
    const carrier = replaced as CallerFacingBackendError;
    // What the SDK server reads to build the JSON-RPC answer.
    expect(carrier.code).toBe(ErrorCode.InternalError);
    expect(carrier.data).toEqual({ statusClass: "5xx" });
    expect(carrier.message).not.toContain("upstream-body-text");
    // Not an McpError: the SDK would prefix its message a second time.
    expect(carrier).not.toBeInstanceOf(McpError);
  });
});

describe("a failure from sending a tools/call", () => {
  const UNKNOWN = "The outcome is unknown";

  /** What `error` reads as after the send of a tools/call threw it. */
  function sent(error: Error): string {
    noteToolCallSendFailure(error);
    return callerFacingBackendMessage(error) ?? "";
  }

  /** undici's wrapper around a Node system error. */
  function fetchFailed(cause: Partial<NodeJS.ErrnoException>): Error {
    return new TypeError("fetch failed", {
      cause: Object.assign(new Error("network"), cause),
    });
  }

  it("does not claim a refused connection may have run", async () => {
    const message = sent(await refusedConnection());
    expect(message).toContain("could not be reached");
    expect(message).not.toContain(UNKNOWN);
  });

  it.each([
    [
      "a name that does not resolve",
      { code: "ENOTFOUND", syscall: "getaddrinfo" },
    ],
    ["an unreachable host", { code: "EHOSTUNREACH", syscall: "connect" }],
    ["a connect timeout", { code: "UND_ERR_CONNECT_TIMEOUT" }],
    ["a certificate the gateway rejects", { code: "CERT_HAS_EXPIRED" }],
  ])("does not claim %s may have run", (_label, cause) => {
    expect(sent(fetchFailed(cause))).not.toContain(UNKNOWN);
  });

  it("does not claim a connect tried on several addresses may have run", () => {
    const attempts = new AggregateError([
      Object.assign(new Error("a"), {
        code: "ECONNREFUSED",
        syscall: "connect",
      }),
    ]);
    const error = new TypeError("fetch failed", { cause: attempts });
    expect(sent(error)).not.toContain(UNKNOWN);
  });

  it.each([
    ["a reset while reading", { code: "ECONNRESET", syscall: "read" }],
    ["a socket the server closed", { code: "UND_ERR_SOCKET" }],
    ["no answer headers in time", { code: "UND_ERR_HEADERS_TIMEOUT" }],
  ])("says the outcome is unknown after %s", (_label, cause) => {
    expect(sent(fetchFailed(cause))).toContain(UNKNOWN);
  });

  it.each([401, 403])(
    "says nothing of the outcome for a %s",
    async (status) => {
      expect(sent(await postError(status))).not.toContain(UNKNOWN);
    },
  );

  it("claims nothing for a failure that did not come from a send", async () => {
    // A listing or a reconnect: no call was put on the wire.
    for (const error of [
      await postError(503),
      fetchFailed({ code: "UND_ERR_SOCKET" }),
    ]) {
      expect(callerFacingBackendMessage(error)).not.toContain(UNKNOWN);
    }
    const closed = new McpError(
      ErrorCode.ConnectionClosed,
      "Connection closed",
    );
    expect(toCallerFacingError(closed)).toBe(closed);
  });

  it("leaves a tool server's own error with that code as it is", () => {
    const own = new McpError(ErrorCode.ConnectionClosed, "Printer offline");
    noteToolCallSendFailure(own);
    expect(toCallerFacingError(own)).toBe(own);
  });

  it("keeps the code and data of a connection closed under the call", () => {
    const closed = new McpError(
      ErrorCode.ConnectionClosed,
      "Connection closed",
      { server: "kept" },
    );
    noteToolCallSendFailure(closed);
    const answer = toCallerFacingError(closed) as McpError;
    expect(answer.code).toBe(ErrorCode.ConnectionClosed);
    expect(answer.data).toEqual({ server: "kept" });
    expect(answer.message).toContain(
      `MCP error -32000: Connection closed. ${UNKNOWN}`,
    );
  });
});
