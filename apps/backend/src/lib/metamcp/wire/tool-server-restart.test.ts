/**
 * A tool server restarts and forgets every session. The caller of the next
 * tool call must not notice: the refused call never ran, so the gateway opens
 * one new session and sends it once more.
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

it("answers the first call after a tool server restart as if nothing happened", async () => {
  const caller = await gateway.connect();
  const before = await caller.call("alpha__work");
  toolServer.forgetSessions();
  toolServer.requests.length = 0;

  const after = await caller.call("alpha__work");

  expect(after).toEqual({ ...before, id: after.id });
  expect(after.result).toEqual({ content: [{ type: "text", text: "ok" }] });
  expect(toolServer.received("initialize")).toHaveLength(1);
  // Refused on the forgotten session, then run on the new one.
  expect(toolServer.received("tools/call").map((r) => r.session)).toEqual([
    "alpha-session-1",
    "alpha-session-2",
  ]);
});
