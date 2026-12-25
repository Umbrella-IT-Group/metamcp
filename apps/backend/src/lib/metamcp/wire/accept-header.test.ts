/**
 * `MCP_NORMALIZE_ACCEPT_HEADER` over real HTTP: a caller whose `Accept` header
 * is missing or incomplete can open a session and call a tool with it on, and
 * is refused with it off. It is about POST only; a GET still has to ask for the
 * event stream it would open.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { type Gateway, startGateway } from "./gateway.test-util";
import { ToolServer } from "./tool-server.test-util";

const INITIALIZE = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "partial-accept", version: "1.0.0" },
  },
};

const INCOMPLETE = [
  ["no Accept", undefined],
  ["application/json alone", "application/json"],
  ["text/event-stream alone", "text/event-stream"],
  ["*/*", "*/*"],
] as const;

let gateway: Gateway;

beforeEach(async () => {
  gateway = await startGateway([await ToolServer.start()]);
});

afterEach(async () => {
  vi.unstubAllEnvs();
  await gateway.stop();
});

describe("with the setting on", () => {
  beforeEach(() => vi.stubEnv("MCP_NORMALIZE_ACCEPT_HEADER", "true"));

  it.each(INCOMPLETE)(
    "opens a session and answers a tool call for %s, as an event stream",
    async (_label, accept) => {
      const opened = await gateway.http("POST", {
        headers: { accept },
        body: INITIALIZE,
      }).done;
      const called = await gateway.http("POST", {
        headers: {
          accept,
          "mcp-session-id": opened.headers["mcp-session-id"] as string,
          "mcp-protocol-version": "2025-11-25",
        },
        body: {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "alpha__work", arguments: {} },
        },
      }).done;

      expect(opened.status).toBe(200);
      expect(called.status).toBe(200);
      expect(called.headers["content-type"]).toBe("text/event-stream");
      expect(called.messages).toMatchObject([
        { id: 2, result: { content: [{ type: "text", text: "ok" }] } },
      ]);
    },
  );

  // Were the header completed here too, a caller that cannot read an event
  // stream would wait on one that never ends, take the session's only
  // listening stream, and keep the idle sweeper off the session.
  it.each(INCOMPLETE.filter(([, accept]) => accept !== "text/event-stream"))(
    "still refuses a GET with %s, and leaves the listening stream free",
    async (_label, accept) => {
      const caller = await gateway.connect();

      // The head first: a stream that is wrongly opened never ends.
      const refused = await caller.http("GET", { headers: { accept } }).head();
      const stream = await caller.listen();

      expect(refused.status).toBe(406);
      expect(stream.status).toBe(200);
    },
  );
});

it.each(INCOMPLETE)(
  "answers 406 and opens nothing for %s with the setting off",
  async (_label, accept) => {
    const refused = await gateway.http("POST", {
      headers: { accept },
      body: INITIALIZE,
    }).done;

    expect(refused.status).toBe(406);
    expect(refused.headers["mcp-session-id"]).toBeUndefined();
  },
);
