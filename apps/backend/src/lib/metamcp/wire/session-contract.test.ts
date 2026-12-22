/**
 * What a caller is promised about its session and the protocol version on the
 * public route. The gateway speaks the session protocol, 2025-11-25 at the
 * latest, also to a caller that asks for a later revision. The answer to a
 * `server/discover` without a session is pinned in
 * routers/public-metamcp/streamable-http.body-limit.test.ts.
 */
import { afterEach, beforeEach, expect, it } from "vitest";

import { eventually, type Gateway, startGateway } from "./gateway.test-util";
import { ToolServer } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
});

afterEach(() => gateway.stop());

const refusal = (message: string) => ({
  jsonrpc: "2.0",
  id: null,
  error: { code: -32000, message },
});

it.each([
  ["2024-10-07", "2024-10-07"],
  ["2024-11-05", "2024-11-05"],
  ["2025-03-26", "2025-03-26"],
  ["2025-06-18", "2025-06-18"],
  ["2025-11-25", "2025-11-25"],
  ["2026-07-28", "2025-11-25"],
  ["9999", "2025-11-25"],
])(
  "answers an initialize for version %s with %s and a session id",
  async (asked, answered) => {
    const caller = await gateway.connect(asked);

    expect(caller.protocolVersion).toBe(answered);
    expect(caller.sessionId).toMatch(/.+/);
  },
);

it("refuses a request whose version header says 2026-07-28", async () => {
  const caller = await gateway.connect();

  const refused = await caller.http("POST", {
    headers: { "mcp-protocol-version": "2026-07-28" },
    body: { jsonrpc: "2.0", id: "ping", method: "ping" },
  }).done;

  expect(refused.status).toBe(400);
  expect(JSON.parse(refused.text)).toEqual(
    refusal(
      "Bad Request: Unsupported protocol version: 2026-07-28 (supported " +
        "versions: 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05, 2024-10-07)",
    ),
  );
});

it("answers server/discover inside a session with method not found", async () => {
  const caller = await gateway.connect();

  const answer = await caller.request("server/discover", {});

  expect(answer.error).toEqual({ code: -32601, message: "Method not found" });
});

it("sends the first bytes of a listening stream when it opens", async () => {
  const caller = await gateway.connect();

  const stream = await caller.listen();

  // The SDK's own first bytes are its keepalive, 15 s after the opening.
  await eventually(() => expect(stream.text).toBe(": open\n\n"));
});

it("refuses a second listening stream of a session with HTTP 409", async () => {
  const caller = await gateway.connect();
  const first = await caller.listen();

  // The head first: a second stream that is wrongly accepted never ends.
  const second = await caller.http("GET").head();

  expect(first.status).toBe(200);
  expect(second.status).toBe(409);
  expect(JSON.parse((await second.done).text)).toEqual(
    refusal("Conflict: Only one SSE stream is allowed per session"),
  );
});

it("serves list, call and GET on a session recovered after a gateway restart", async () => {
  const caller = await gateway.connect();
  await gateway.forgetCallers();

  const listed = await caller.request("tools/list");
  const called = await caller.call("alpha__work");
  const stream = await caller.listen();
  await eventually(() => expect(toolServer.openStreams).toBe(1));
  toolServer.notify("notifications/tools/list_changed");

  expect(listed.result.tools).toMatchObject([{ name: "alpha__work" }]);
  expect(called.result).toEqual({ content: [{ type: "text", text: "ok" }] });
  expect(stream.status).toBe(200);
  await stream.message((m) => m.method === "notifications/tools/list_changed");
});
