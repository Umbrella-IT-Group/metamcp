/**
 * What crosses the gateway between a caller and a tool server: a listed tool
 * and a result compared as text, shapes the gateway refuses, and the `_meta`
 * of a request.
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

it("lists a tool as the same text: its known fields in a fixed order", async () => {
  toolServer.tools = [
    {
      name: "work",
      title: "Work",
      vendorKey: true,
      description: "Does the work",
      inputSchema: {
        properties: { query: { type: "string", "x-hint": "short" } },
        type: "object",
        additionalProperties: false,
        $defs: { id: { type: "string" } },
      },
      outputSchema: {
        properties: { count: { type: "number" } },
        type: "object",
        additionalProperties: false,
      },
      icons: [
        {
          src: "https://example.test/work.png",
          mimeType: "image/png",
          sizes: ["48x48"],
          vendorKey: true,
        },
      ],
      execution: { taskSupport: "forbidden", vendorKey: true },
      annotations: { title: "Work", readOnlyHint: true, vendorKey: true },
      _meta: { "example.test/tag": "blue" },
    },
  ];
  const caller = await gateway.connect();

  const listed = await caller.request("tools/list");

  expect(JSON.stringify(listed.result)).toBe(
    JSON.stringify({
      tools: [
        {
          name: "alpha__work",
          title: "Work",
          icons: [
            {
              src: "https://example.test/work.png",
              mimeType: "image/png",
              sizes: ["48x48"],
            },
          ],
          description: "Does the work",
          inputSchema: {
            type: "object",
            properties: { query: { type: "string", "x-hint": "short" } },
            additionalProperties: false,
            $defs: { id: { type: "string" } },
          },
          outputSchema: {
            type: "object",
            properties: { count: { type: "number" } },
            additionalProperties: false,
          },
          // The gateway itself drops `annotations.title`.
          annotations: { readOnlyHint: true },
          execution: { taskSupport: "forbidden" },
          _meta: { "example.test/tag": "blue" },
        },
      ],
    }),
  );
});

it("passes a result on as the same text, with the result's own unknown fields", async () => {
  const image = { type: "image", data: "aGk=", mimeType: "image/png" };
  const audio = { type: "audio", data: "aGk=", mimeType: "audio/wav" };
  const icons = [{ src: "https://example.test/a.png" }];
  toolServer.on("tools/call", (turn) =>
    turn.result({
      vendorKey: [1],
      resultType: "complete",
      content: [
        {
          type: "text",
          text: "two",
          vendorKey: 1,
          annotations: { audience: ["user"], priority: 1, vendorKey: 1 },
          _meta: { "example.test/part": 1 },
        },
        { ...image, vendorKey: 1 },
        audio,
        {
          type: "resource_link",
          uri: "file:///a.txt",
          name: "a",
          icons,
          vendorKey: 1,
        },
        {
          type: "resource",
          resource: { uri: "file:///b.txt", text: "b", vendorKey: 1 },
        },
      ],
      structuredContent: { count: 2, nested: { z: 1, a: 2 } },
      isError: false,
      _meta: {
        "example.test/trace": "t-1",
        "io.modelcontextprotocol/related-task": {
          taskId: "task-1",
          vendorKey: 1,
        },
      },
    }),
  );
  const caller = await gateway.connect();

  const answered = await caller.call("alpha__work");

  expect(JSON.stringify(answered.result)).toBe(
    JSON.stringify({
      _meta: {
        "io.modelcontextprotocol/related-task": { taskId: "task-1" },
        "example.test/trace": "t-1",
      },
      content: [
        {
          type: "text",
          text: "two",
          annotations: { audience: ["user"], priority: 1 },
          _meta: { "example.test/part": 1 },
        },
        image,
        audio,
        {
          name: "a",
          icons,
          uri: "file:///a.txt",
          type: "resource_link",
        },
        { type: "resource", resource: { uri: "file:///b.txt", text: "b" } },
      ],
      structuredContent: { count: 2, nested: { z: 1, a: 2 } },
      isError: false,
      vendorKey: [1],
      resultType: "complete",
    }),
  );
});

it.each<[string, object]>([
  [
    "a property schema that is only `true`",
    { inputSchema: { type: "object", properties: { any: true } } },
  ],
  [
    "an output schema that is not an object",
    { inputSchema: { type: "object" }, outputSchema: { type: "array" } },
  ],
])("does not list a tool with %s", async (_what, schemas) => {
  toolServer.tools = [{ name: "work", ...schemas }];
  const caller = await gateway.connect();

  const listed = await caller.request("tools/list");

  // Today the whole list fails; leaving out only this tool would do as well.
  expect(listed.result?.tools ?? []).toEqual([]);
});

it.each<[string, unknown, string]>([
  ["an array", [1], "array"],
  ["null", null, "null"],
])(
  "refuses a result whose structured content is %s",
  async (_what, structuredContent, received) => {
    toolServer.on("tools/call", (turn) =>
      turn.result({ content: [], structuredContent }),
    );
    const caller = await gateway.connect();

    const refused = await caller.call("alpha__work");

    expect(refused.result).toBeUndefined();
    expect(refused.error?.code).toBe(-32603);
    expect(refused.error?.message).toContain(
      `expected record, received ${received}`,
    );
  },
);

// The protocol keeps the `io.modelcontextprotocol/` names for itself; the
// gateway still hands on what a caller put there.
const CALLER_META = {
  "io.modelcontextprotocol/protocolVersion": "2025-11-25",
  "io.modelcontextprotocol/clientInfo": { name: "caller", version: "1.0.0" },
  "io.modelcontextprotocol/clientCapabilities": {},
  "io.modelcontextprotocol/logLevel": "debug",
  "example.test/trace": "t-1",
};

it.each<[string, object, object]>([
  [
    "tools/call",
    { name: "alpha__work", arguments: {} },
    // The gateway asks the tool server for progress under its own token.
    { progressToken: expect.any(Number) },
  ],
  ["tools/list", {}, {}],
])(
  "gives the tool server every _meta key a caller sent with %s",
  async (method, params, added) => {
    const caller = await gateway.connect();

    await caller.request(method, { ...params, _meta: CALLER_META });

    expect(
      toolServer.received(method).map((r) => r.body?.params._meta),
    ).toEqual([{ ...CALLER_META, ...added }]);
  },
);
