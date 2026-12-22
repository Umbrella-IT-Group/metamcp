/**
 * Cancels across both hops. The tool server hears `notifications/cancelled`
 * when the gateway gives a call up on purpose, and only then; a caller that
 * cancelled is told nothing more.
 */
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import {
  type Caller,
  eventually,
  type Gateway,
  type RunningRequest,
  startGateway,
} from "./gateway.test-util";
import { ToolServer, type Turn } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
  // SDK 1.x also sends a cancel when the wait for one answer runs out, even
  // after the call has ended. That wait outlasts every test here, so a cancel
  // seen below was sent for the reason the test names.
  gateway.config.MCP_TIMEOUT = 60_000;
});

afterEach(async () => {
  await gateway.stop();
  vi.unstubAllEnvs();
});

/** Leaves the next tool call unanswered; resolves when it arrives. */
const heldCall = () =>
  new Promise<Turn>((resolve) => toolServer.on("tools/call", resolve));

/** The request ids the tool server was told to stop. */
const cancelled = () =>
  toolServer
    .received("notifications/cancelled")
    .map((r) => r.body?.params.requestId);

const start = (caller: Caller, more: object = {}) =>
  caller.start("tools/call", { name: "alpha__work", arguments: {}, ...more });

it("tells the tool server to stop a call that reaches the longest time a call may take", async () => {
  gateway.config.MCP_MAX_TOTAL_TIMEOUT = 300;
  const caller = await gateway.connect();
  const held = heldCall();
  const running = start(caller);
  const turn = await held;
  // The cap is looked at when progress arrives, so the tool keeps reporting.
  let progress = 0;
  const reports = setInterval(() => turn.progress(++progress), 20);
  turn.res.on("close", () => clearInterval(reports));

  const { error } = await running.answer();

  expect(error?.code).toBe(-32001);
  expect(error?.message).toContain("Maximum total timeout exceeded");
  await eventually(() => expect(cancelled()).toEqual([turn.received.body?.id]));
});

it("passes a caller's cancel on to the tool server", async () => {
  const caller = await gateway.connect();
  const held = heldCall();
  const running = start(caller);
  const turn = await held;

  await caller.cancel(running.id);

  await eventually(() => expect(cancelled()).toEqual([turn.received.body?.id]));
});

it.each<[string, (caller: Caller, running: RunningRequest) => unknown]>([
  ["drops its connection", (_caller, running) => running.exchange.drop()],
  ["ends its session", (caller) => caller.end()],
])(
  "lets a call finish, and sends no cancel, when the caller %s",
  async (_how, leave) => {
    const caller = await gateway.connect();
    const held = heldCall();
    const running = start(caller);
    const turn = await held;

    await leave(caller, running);
    // Another caller's whole round trip: the gateway has seen the first one go.
    toolServer.on("tools/call");
    await (await gateway.connect()).call("alpha__work");
    turn.result({ content: [] });

    await eventually(() =>
      expect(gateway.auditRows.map((row) => row.success)).toEqual([true, true]),
    );
    expect(cancelled()).toEqual([]);
  },
);

// With passing cancels on switched off, the tool's progress keeps arriving at
// the gateway, and only the gateway's side toward the caller can hold it back.
it.each([
  ["passed on to the tool server", "true", 1],
  ["kept from the tool server", "off", 0],
])(
  "writes nothing more to a caller after its cancel, %s",
  async (_case, passOn, cancels) => {
    vi.stubEnv("MCP_TOOL_CALL_CANCEL", passOn);
    const caller = await gateway.connect();
    const held = heldCall();
    const running = start(caller, { _meta: { progressToken: "mine" } });
    const turn = await held;
    turn.progress(1);
    const before = await running.exchange.message(
      (m) => m.method === "notifications/progress",
    );

    await caller.cancel(running.id);
    await eventually(() => expect(cancelled()).toHaveLength(cancels));
    // The tool takes no notice and carries on.
    turn.progress(2);
    turn.result({ content: [] });
    // By the end of another call the gateway has read both.
    toolServer.on("tools/call");
    await caller.call("alpha__work");
    await eventually(() => expect(gateway.auditRows).toHaveLength(2));

    expect(running.exchange.messages).toEqual([before]);
    expect(cancelled()).toHaveLength(cancels);
  },
);
