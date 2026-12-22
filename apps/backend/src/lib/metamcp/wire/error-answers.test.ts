/**
 * The error object a caller of /mcp is answered with, whole, for each way a
 * call or a request fails. Clients branch on the code and agents read the
 * text, so both are part of what the gateway promises.
 */
import { afterEach, beforeEach, expect, it } from "vitest";

import { type Gateway, startGateway } from "./gateway.test-util";
import {
  type Answer,
  type RpcMessage,
  ToolServer,
} from "./tool-server.test-util";

let toolServer: ToolServer;
let gateway: Gateway;

beforeEach(async () => {
  toolServer = await ToolServer.start();
  gateway = await startGateway([toolServer]);
});

afterEach(() => gateway.stop());

type ErrorObject = NonNullable<RpcMessage["error"]>;

const OUTCOME_UNKNOWN =
  "The outcome is unknown: the tool may have applied the change, partly " +
  "applied it, or still be finishing. If this tool changes anything, read the " +
  "target's current state before retrying: a repeat call can apply the " +
  "change twice. A read-only call is safe to retry.";

// A message that fails a schema is answered with the validator's own report.
const report = (issues: object[]) => JSON.stringify(issues, null, 2);
const wrongType = (expected: string, received: string, path: string[]) => ({
  expected,
  code: "invalid_type",
  path,
  message: `Invalid input: expected ${expected}, received ${received}`,
});

it.each<[string, Answer, ErrorObject, Gateway["config"]?]>([
  [
    "a call that timed out",
    () => {},
    {
      code: -32001,
      message: `MCP error -32001: Request timed out. ${OUTCOME_UNKNOWN}`,
      data: { timeout: 200 },
    },
    { MCP_TIMEOUT: 200 },
  ],
  [
    "a connection that closed under the call",
    (turn) => {
      turn.openStream();
      turn.cut();
    },
    {
      code: -32000,
      message: `MCP error -32000: Connection closed. ${OUTCOME_UNKNOWN}`,
    },
  ],
  [
    "the tool server's own error",
    (turn) => turn.error(-32602, "no such tray", { tray: 4 }),
    {
      code: -32602,
      message: "MCP error -32602: no such tray",
      data: { tray: 4 },
    },
  ],
  [
    'a "resource not found" error with data',
    (turn) =>
      turn.error(-32002, "Resource not found", {
        uri: "file:///notes.txt",
        hint: "list the folder first",
      }),
    {
      code: -32002,
      message: "MCP error -32002: Resource not found",
      data: { uri: "file:///notes.txt", hint: "list the folder first" },
    },
  ],
  [
    'a "missing capability" error with more data than the code defines',
    (turn) =>
      turn.error(-32021, "Missing capability", {
        requiredCapabilities: { sampling: {} },
        hint: "turn sampling on",
      }),
    {
      code: -32021,
      message: "MCP error -32021: Missing capability",
      data: {
        requiredCapabilities: { sampling: {} },
        hint: "turn sampling on",
      },
    },
  ],
  [
    "a result that is not a tool result",
    (turn) => turn.result({ content: "done" }),
    {
      code: -32603,
      // Neither of the two shapes a result may have fits.
      message: report([
        {
          code: "invalid_union",
          errors: [
            [wrongType("array", "string", ["content"])],
            [
              {
                code: "invalid_type",
                expected: "nonoptional",
                path: ["toolResult"],
                message:
                  "Invalid input: expected nonoptional, received undefined",
              },
            ],
          ],
          path: [],
          message: "Invalid input",
        },
      ]),
    },
  ],
])(
  "answers %s with the same code, text and data",
  async (_what, answer, error, config) => {
    Object.assign(gateway.config, config);
    const caller = await gateway.connect();
    toolServer.on("tools/call", answer);

    const failed = await caller.call("alpha__work");

    expect(failed).toStrictEqual({ jsonrpc: "2.0", id: failed.id, error });
  },
);

it.each<[string, string, object, ErrorObject]>([
  [
    "a tool nobody serves",
    "tools/call",
    { name: "alpha__missing", arguments: {} },
    { code: -32603, message: "Unknown tool: alpha__missing" },
  ],
  [
    "a list cursor that is not text",
    "tools/list",
    { cursor: 1 },
    {
      code: -32603,
      message: report([wrongType("string", "number", ["params", "cursor"])]),
    },
  ],
  [
    "call arguments that are not an object",
    "tools/call",
    { name: "alpha__work", arguments: "all" },
    {
      code: -32603,
      message: report([wrongType("record", "string", ["params", "arguments"])]),
    },
  ],
])(
  "refuses %s with the same code and text",
  async (_what, method, params, error) => {
    const caller = await gateway.connect();

    const refused = await caller.request(method, params);

    expect(refused).toStrictEqual({ jsonrpc: "2.0", id: refused.id, error });
    expect(toolServer.received("tools/call")).toEqual([]);
  },
);
