/**
 * The gateway's own connections to a tool server. One that was closed before a
 * request is replaced: the caller is never told that the server has no tools
 * or that a tool does not exist. The health ping the gateway sends on them
 * neither holds a connection open nor condemns a server that does not know it.
 */
import { afterEach, beforeEach, expect, it } from "vitest";

import {
  type Caller,
  eventually,
  type Gateway,
  startGateway,
} from "./gateway.test-util";
import { ToolServer } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
});

afterEach(() => gateway.stop());

const OK = { content: [{ type: "text", text: "ok" }] };

/** The status and the JSON body of one request to the OpenAPI door. */
async function openApi(method: string, path: string, body?: object) {
  const { status, text } = await gateway.http(method, { path, body }).done;
  return { status, body: JSON.parse(text) };
}

it.each<[string, string, (caller: Caller) => Promise<unknown>, unknown]>([
  [
    "tools/list",
    "tools/list",
    async (caller) => (await caller.request("tools/list")).result,
    { tools: [{ name: "alpha__work", inputSchema: { type: "object" } }] },
  ],
  [
    "tools/call",
    "tools/call",
    async (caller) => (await caller.call("alpha__work")).result,
    OK,
  ],
  [
    "the OpenAPI tool list",
    "tools/list",
    async () => {
      const { status, body } = await openApi("GET", "/api/openapi.json");
      return { status, paths: Object.keys(body.paths) };
    },
    { status: 200, paths: ["/alpha__work"] },
  ],
  [
    "an OpenAPI call",
    "tools/call",
    () => openApi("POST", "/api/alpha__work", {}),
    { status: 200, body: OK },
  ],
])(
  "serves %s on a new connection when the pooled one was closed",
  async (_door, method, ask, expected) => {
    const caller = await gateway.connect();
    expect(await ask(caller)).toEqual(expected);
    await gateway.closePooledConnections();
    toolServer.requests.length = 0;

    expect(await ask(caller)).toEqual(expected);
    expect(toolServer.received("initialize")).toHaveLength(1);
    expect(toolServer.received(method)).toHaveLength(1);
  },
);

/** The pool's own health check, which otherwise runs once a minute. */
const checkHealth = () =>
  (
    gateway.pool as unknown as {
      checkActiveSessionHealth: () => Promise<void>;
    }
  ).checkActiveSessionHealth();

it("closes a connection it gives up without waiting for its own health ping", async () => {
  const caller = await gateway.connect();
  await caller.call("alpha__work");
  toolServer.on("ping", () => {});
  const checked = checkHealth();
  await eventually(() => expect(toolServer.received("ping")).toHaveLength(1));

  await gateway.pool.invalidateServerConnection(
    caller.sessionId,
    gateway.serverRows.alpha.uuid,
  );

  // An unanswered request of a caller would have kept it open.
  expect(toolServer.received("DELETE")).toHaveLength(1);
  await checked;
});

it("keeps the connection to a tool server that answers ping with method not found", async () => {
  toolServer.on("ping", (turn) => turn.error(-32601, "Method not found"));
  const caller = await gateway.connect();
  await caller.call("alpha__work");
  toolServer.requests.length = 0;

  // Two sweeps without an answer would close it.
  await checkHealth();
  await checkHealth();

  expect((await caller.call("alpha__work")).result).toEqual(OK);
  expect(toolServer.requests.map((r) => r.method ?? r.http)).toEqual([
    "ping",
    "ping",
    "tools/call",
  ]);
});
