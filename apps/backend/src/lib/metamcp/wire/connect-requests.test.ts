/**
 * What a tool server receives when the gateway connects to it: the handshake at
 * protocol 2025-11-25, then the listening stream, and nothing else.
 */
import { afterEach, beforeEach, expect, it } from "vitest";

import { eventually, type Gateway, startGateway } from "./gateway.test-util";
import { type ReceivedRequest, ToolServer } from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
});

afterEach(() => gateway.stop());

/** Set by the HTTP runtime and the address, not by the gateway or its SDK. */
const RUNTIME_HEADERS = new Set([
  "accept-encoding",
  "accept-language",
  "connection",
  "content-length",
  "host",
  "sec-fetch-mode",
  "user-agent",
]);

const asSent = ({ http, headers, body }: ReceivedRequest) => ({
  http,
  headers: Object.fromEntries(
    Object.entries(headers).filter(([name]) => !RUNTIME_HEADERS.has(name)),
  ),
  body,
});

it("connects with initialize, initialized and GET, and sends nothing else", async () => {
  const { alpha } = gateway.serverRows;
  alpha.headers = { "x-row-header": "made-up" };

  await gateway.pool.ensureIdleSessions({ [alpha.uuid]: alpha });
  await eventually(() => expect(toolServer.received("GET")).toHaveLength(1));
  // What a first call adds shows that the connect left nothing still to come.
  const caller = await gateway.connect();
  await caller.call("alpha__work");

  const posted = {
    accept: "application/json, text/event-stream",
    "content-type": "application/json",
    "x-row-header": "made-up",
  };
  const inSession = {
    "mcp-protocol-version": "2025-11-25",
    "mcp-session-id": "alpha-session-1",
  };
  expect(toolServer.requests.slice(0, 3).map(asSent)).toEqual([
    {
      http: "POST",
      headers: posted,
      body: {
        jsonrpc: "2.0",
        id: expect.any(Number),
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "metamcp-client", version: "2.0.0" },
        },
      },
    },
    {
      http: "POST",
      headers: { ...posted, ...inSession },
      body: { jsonrpc: "2.0", method: "notifications/initialized" },
    },
    {
      http: "GET",
      headers: {
        accept: "text/event-stream",
        "x-row-header": "made-up",
        ...inSession,
      },
    },
  ]);
  expect(toolServer.requests.slice(3).map((r) => r.method)).toEqual([
    "tools/list",
    "tools/call",
  ]);
});
