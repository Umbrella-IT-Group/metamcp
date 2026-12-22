/**
 * A request the tool server refuses must leave nothing on its connection
 * (release-refused-requests.ts), and a connection that was given up must end
 * the calls it has and take no others (running-requests.ts). The client comes from the production factory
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
import { asHousekeeping } from "./running-requests";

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
  const { client, requests } = createMetaMcpClient({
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
  /** Give the connection up, as the pool does. */
  const finish = () => requests?.finish();
  return { client, finish, call, running, sent };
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

describe("a connection that was given up", () => {
  const refusal = expect.objectContaining({ message: "Not connected" });

  it("answers the calls it has, sends no other, and reports when the last has ended", async () => {
    const { client, finish, call, running, sent } = await connected();
    const slow = [call("slow"), call("slow")];
    await vi.waitFor(() => expect(running).toHaveLength(2));

    const ended = vi.fn();
    void finish()?.then(ended);
    const sentBefore = sent.length;
    await expect(call("quick")).rejects.toEqual(refusal);
    await expect(client.ping()).rejects.toEqual(refusal);
    expect(sent).toHaveLength(sentBefore);

    running[0]();
    expect((await slow[0]).content).toEqual([{ type: "text", text: "slow" }]);
    expect(ended).not.toHaveBeenCalled();
    running[1]();
    expect((await slow[1]).content).toEqual([{ type: "text", text: "slow" }]);
    await vi.waitFor(() => expect(ended).toHaveBeenCalledTimes(1));
  });

  it("does not wait for a request the gateway made for itself", async () => {
    const { client, finish, sent } = await connected();
    // The ping is on its way and has no answer yet.
    const ping = client.ping(asHousekeeping({ timeout: 5_000 }));
    expect(sent.at(-1)).toBe("ping");
    expect(finish()).toBeUndefined();
    await ping;
  });

  it("waits for a call until it is cancelled", async () => {
    const { finish, call, running } = await connected();
    const abort = new AbortController();
    const slow = call("slow", abort.signal).catch((error: unknown) => error);
    await vi.waitFor(() => expect(running).toHaveLength(1));

    const ended = finish();
    expect(ended).toBeDefined();
    abort.abort(new Error("stop"));
    await ended;
    expect(await slow).toBeInstanceOf(Error);
  });
});
