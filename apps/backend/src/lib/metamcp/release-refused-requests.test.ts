/**
 * A request the tool server refuses must leave nothing on its connection
 * (release-refused-requests.ts). The client comes from the production factory
 * and the SDK is the real one, so an SDK upgrade that renames the private
 * fields, or a factory that stops applying the cleanup, fails here. Only the
 * transport is replaced.
 */
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  CallToolResultSchema,
  isJSONRPCRequest,
} from "@modelcontextprotocol/sdk/types.js";
import { ServerParameters } from "@repo/zod-types";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../../db/repositories/index", () => ({ mcpServersRepository: {} }));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: {},
}));
vi.mock("../config.service", () => ({ configService: {} }));

import { createMetaMcpClient } from "./client";

const closers: Array<() => Promise<unknown>> = [];
afterEach(async () => {
  for (const close of closers.splice(0)) await close();
});

/** What the SDK still holds for requests nobody is waiting on any more. */
const heldBy = (client: Client) => {
  const state = client as unknown as {
    _responseHandlers: Map<number, unknown>;
    _progressHandlers: Map<number, unknown>;
  };
  return {
    responses: state._responseHandlers.size,
    progress: state._progressHandlers.size,
  };
};

const REFUSED = new Error("Error POSTing to endpoint (HTTP 403): Forbidden");

/** A pooled client whose tool server refuses each call named `refused`. */
async function connected() {
  const server = new Server(
    { name: "ninja", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  const running: Array<() => void> = [];
  server.setRequestHandler(
    CallToolRequestSchema,
    (request) =>
      new Promise((resolve) => {
        const answer = () =>
          resolve({ content: [{ type: "text", text: request.params.name }] });
        if (request.params.name === "slow") running.push(answer);
        else answer();
      }),
  );
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const sent: string[] = [];
  const send = clientSide.send.bind(clientSide);
  clientSide.send = async (message, options) => {
    if ("method" in message) sent.push(message.method);
    if (isJSONRPCRequest(message) && message.params?.name === "refused") {
      throw REFUSED;
    }
    return send(message, options);
  };
  const { client } = createMetaMcpClient({
    uuid: "server-ninja",
    name: "ninja",
    description: "",
    type: "STREAMABLE_HTTP",
    url: "http://ninja:3000/mcp",
    created_at: "2026-12-21T00:00:00.000Z",
    status: "ACTIVE",
    headers: {},
  } as unknown as ServerParameters);
  if (!client) throw new Error("the factory built no client");
  await client.connect(clientSide);
  closers.push(() => client.close());
  const call = (name: string, signal?: AbortSignal) =>
    client.request(
      { method: "tools/call", params: { name, arguments: {} } },
      CallToolResultSchema,
      { onprogress: () => undefined, signal },
    );
  return { client, call, running, sent };
}

describe("a request the tool server refused", () => {
  it("leaves no handler behind, and no cancel is sent for it", async () => {
    const { client, call, sent } = await connected();
    for (let i = 0; i < 10; i += 1) {
      await expect(call("refused")).rejects.toBe(REFUSED);
    }
    expect(heldBy(client)).toEqual({ responses: 0, progress: 0 });
    expect(sent).not.toContain("notifications/cancelled");
  });

  it("does not touch a call still running on the same connection", async () => {
    const { client, call, running } = await connected();
    const slow = call("slow");
    await vi.waitFor(() => expect(running).toHaveLength(1));

    await expect(call("refused")).rejects.toBe(REFUSED);
    expect(heldBy(client)).toEqual({ responses: 1, progress: 1 });

    running[0]();
    expect((await slow).content).toEqual([{ type: "text", text: "slow" }]);
    expect(heldBy(client)).toEqual({ responses: 0, progress: 0 });
  });

  it("a call refused before it is sent leaves the running one alone", async () => {
    const { client, call, running } = await connected();
    const slow = call("slow");
    await vi.waitFor(() => expect(running).toHaveLength(1));

    const reason = new Error("left");
    await expect(call("quick", AbortSignal.abort(reason))).rejects.toBe(reason);
    expect(heldBy(client)).toEqual({ responses: 1, progress: 1 });

    running[0]();
    await slow;
  });

  it("answers and failures of accepted calls are unchanged", async () => {
    const { client, call } = await connected();
    expect((await call("quick")).content).toEqual([
      { type: "text", text: "quick" },
    ]);
    await expect(client.ping()).resolves.toEqual({});
    expect(heldBy(client)).toEqual({ responses: 0, progress: 0 });
  });
});
