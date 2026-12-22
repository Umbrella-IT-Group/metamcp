/**
 * A tool server's failure at the HTTP layer reaches the caller as fixed text
 * and a status class, never as what the server wrote in its body, and one
 * refused call does not cost the connection.
 */
import { afterEach, beforeEach, expect, it } from "vitest";

import { type Gateway, startGateway } from "./gateway.test-util";
import { ToolServer } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
});

afterEach(() => gateway.stop());

const MARKER = "marker-written-by-the-tool-server";

const FAILED =
  "The backend failed the request (HTTP 5xx). The outcome is unknown: the " +
  "tool may have applied the change, partly applied it, or still be " +
  "finishing. If this tool changes anything, read the target's current state " +
  "before retrying: a repeat call can apply the change twice. A read-only " +
  "call is safe to retry. Details are in the gateway log.";
const REFUSED =
  "The backend refused the request (HTTP 403). Details are in the gateway log.";

it.each<[string, number, Record<string, string>, string, string]>([
  ["HTTP 500", 500, {}, "5xx", FAILED],
  ["HTTP 403", 403, {}, "403", REFUSED],
  [
    "HTTP 403 and a scope challenge",
    403,
    {
      "www-authenticate":
        'Bearer error="insufficient_scope", scope="work:write"',
    },
    "403",
    REFUSED,
  ],
])(
  "keeps the body to itself and keeps the connection when the tool server answers %s",
  async (_answer, status, headers, statusClass, message) => {
    const caller = await gateway.connect();
    toolServer.on("tools/call", (turn) =>
      turn.http(status, JSON.stringify({ error: MARKER }), headers),
    );

    const failed = caller.start("tools/call", {
      name: "alpha__work",
      arguments: {},
    });

    expect((await failed.answer()).error).toEqual({
      code: -32603,
      message,
      data: { statusClass },
    });
    expect((await failed.exchange.done).text).not.toContain(MARKER);

    toolServer.on("tools/call");
    expect((await caller.call("alpha__work")).result).toEqual({
      content: [{ type: "text", text: "ok" }],
    });
    // Still open: the next call needed no new session.
    expect(toolServer.received("initialize")).toHaveLength(1);
    expect(toolServer.received("DELETE")).toHaveLength(0);
  },
);
