/**
 * A tool call that may have run is never sent a second time, whatever the
 * failure says about itself. The texts below are the ones the gateway accepts
 * as proof that a call did not run, when they come from the right place; here
 * they come from the tool server's answer, which proves the opposite.
 */
import { afterEach, beforeEach, expect, it } from "vitest";

import { type Gateway, startGateway } from "./gateway.test-util";
import { type Answer, ToolServer } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
});

afterEach(() => gateway.stop());

const QUOTED = '{"error":{"code":-32001,"message":"Session not found"}}';

it.each<[string, Answer, number]>([
  [
    'answers with its own error "Not connected"',
    (turn) => turn.error(-32000, "Not connected"),
    -32000,
  ],
  [
    'answers HTTP 500 and quotes "Session not found"',
    (turn) => turn.http(500, QUOTED),
    -32603,
  ],
  [
    'answers HTTP 502 and quotes "Session not found"',
    (turn) => turn.http(502, QUOTED),
    -32603,
  ],
  [
    "cuts its answer stream",
    (turn) => {
      turn.openStream();
      turn.cut();
    },
    -32000,
  ],
])("sends a call once when the tool server %s", async (_how, fail, code) => {
  const caller = await gateway.connect();
  toolServer.on("tools/call", fail);

  const failed = await caller.call("alpha__work", { id: "failed" });
  toolServer.on("tools/call");
  const next = await caller.call("alpha__work", { id: "next" });

  expect(failed.error?.code).toBe(code);
  expect(next.result).toEqual({ content: [{ type: "text", text: "ok" }] });
  // The next call has been answered, so a repeat would be here by now.
  expect(
    toolServer.received("tools/call").map((r) => r.body?.params.arguments.id),
  ).toEqual(["failed", "next"]);
});
