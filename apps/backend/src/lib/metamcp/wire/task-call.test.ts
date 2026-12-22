/**
 * The gateway does not run tools as tasks. A `tools/call` that asks for one is
 * refused, and the tool is not run.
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

it("refuses a tool call that asks to run as a task, without running it", async () => {
  const caller = await gateway.connect();

  const refused = await caller.call(
    "alpha__work",
    {},
    { task: { ttl: 60_000 } },
  );

  expect(refused.error).toEqual({
    code: -32603,
    message: "Server does not support task creation (required for tools/call)",
  });
  expect(toolServer.received("tools/call")).toHaveLength(0);
  // The same call without the task does run, so the count above can rise.
  expect((await caller.call("alpha__work")).result).toBeDefined();
  expect(toolServer.received("tools/call")).toHaveLength(1);
});
