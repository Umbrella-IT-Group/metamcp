/**
 * What an operator finds after a call failed: the code in the audit row and
 * the gateway's events about the connection. Searches and dashboards match
 * both, so neither changes by accident.
 */
import { afterEach, beforeEach, expect, it } from "vitest";

import { eventually, type Gateway, startGateway } from "./gateway.test-util";
import { type Answer, ToolServer } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
});

afterEach(() => gateway.stop());

/** The stored events about connections, without how old a connection was. */
const connectionEvents = () =>
  gateway.events
    .filter((event) => event.category === "connection")
    .map(({ message, metadata }) => ({
      message: message.replace(/established \d+s ago/, "established Ns ago"),
      ...(metadata ? { metadata } : {}),
    }));

const DROPPED = "SSE stream disconnected: TypeError: terminated";

it.each<
  [
    string,
    Answer,
    string,
    { message: string; metadata?: object }[],
    Gateway["config"]?,
  ]
>([
  ["a call that timed out", () => {}, "-32001", [], { MCP_TIMEOUT: 200 }],
  [
    "an HTTP 502 answer",
    (turn) => turn.http(502, "bad gateway"),
    "502",
    [
      {
        message:
          "A request to the backend was answered with HTTP 502; the connection is alive, so it stays pooled",
      },
    ],
  ],
  [
    "a dropped answer stream",
    (turn) => {
      turn.openStream();
      turn.cut();
    },
    "-32000",
    [
      {
        message: `Transport error (backend drop, ${DROPPED}, established Ns ago)`,
        metadata: { error: DROPPED },
      },
    ],
  ],
])(
  "records %s with the same audit code and event text",
  async (_what, fail, code, events, config) => {
    Object.assign(gateway.config, config);
    const caller = await gateway.connect();
    toolServer.on("tools/call", fail);

    await caller.call("alpha__work");

    await eventually(() =>
      expect(gateway.auditRows.map((row) => row.error_code)).toEqual([code]),
    );
    await eventually(() =>
      expect(connectionEvents()).toEqual([{ message: "Connected" }, ...events]),
    );
  },
);
