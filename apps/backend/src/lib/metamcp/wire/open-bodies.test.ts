/**
 * A tool server may never end the body of an answer. Where the gateway has no
 * use for that body it must not wait for it: a connect has no time limit of its
 * own, so only the HTTP idle limit would end the wait, or nothing.
 */
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { eventually, type Gateway, startGateway } from "./gateway.test-util";
import { type Answer, ToolServer } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
  gateway.config.MCP_TIMEOUT = 2_000;
});

afterEach(() => gateway.stop());

const leftOpen =
  (status: number, contentType = "text/plain"): Answer =>
  (turn) =>
    turn.open(status, { "content-type": contentType }, ": more to come\n\n");

const OK = { content: [{ type: "text", text: "ok" }] };

it.each([
  ["202", 202, "text/plain"],
  ["200 with an event stream", 200, "text/event-stream"],
])(
  "connects when the %s answer to initialized never ends",
  async (_answer, status, contentType) => {
    toolServer.on("notifications/initialized", leftOpen(status, contentType));
    const caller = await gateway.connect();

    const called = await caller.call("alpha__work");

    expect(called.result).toEqual(OK);
  },
);

it("fails a call at once when its answer has the wrong content type and never ends", async () => {
  const caller = await gateway.connect();
  toolServer.on("tools/call", leftOpen(200));

  const failed = await caller.call("alpha__work");

  // A call that waited for the body would end as "Request timed out".
  expect(failed.error).toBeDefined();
  expect(failed.error?.message).not.toContain("timed out");
  expect(toolServer.received("tools/call")).toHaveLength(1);
});

it("notices a refused listening stream whose answer never ends, and connects anew", async () => {
  const { alpha } = gateway.serverRows;
  toolServer.on("GET", leftOpen(503));
  await gateway.pool.ensureIdleSessions({ [alpha.uuid]: alpha });
  await eventually(() =>
    expect(gateway.events.map((event) => event.message)).toContainEqual(
      expect.stringContaining("backend drop"),
    ),
  );
  toolServer.on("GET");

  const caller = await gateway.connect();
  const called = await caller.call("alpha__work");

  expect(called.result).toEqual(OK);
  expect(toolServer.received("initialize")).toHaveLength(2);
});

it("closes a connection without waiting when the DELETE answer never ends", async () => {
  const { default: logger } = await import("@/utils/logger");
  toolServer.on("DELETE", leftOpen(200));
  const caller = await gateway.connect();
  await caller.call("alpha__work");
  vi.mocked(logger.warn).mockClear();

  await gateway.closePooledConnections();

  expect(toolServer.received("DELETE")).toHaveLength(1);
  // A DELETE that does not return is given up after 2 s, with a warning.
  expect(logger.warn).not.toHaveBeenCalled();
});
