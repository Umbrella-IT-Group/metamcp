import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ErrorCode } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { RunningRequests } from "./running-requests";

// The behaviour over real HTTP is in metamcp-proxy.running-calls.test.ts.
describe("RunningRequests", () => {
  it.each(["text/event-stream", "Text/Event-Stream; charset=utf-8"])(
    "fails a call whose answer stream (%s) ended without the answer",
    async (contentType) => {
      const requests = new RunningRequests();
      const send = requests.watch(
        async () =>
          new Response("", { headers: { "content-type": contentType } }),
      );
      // Like the SDK: reads the stream to its end and keeps waiting.
      const client = {
        request: async () => {
          await (await send("http://tool-server.test/mcp")).text();
          return new Promise(() => {});
        },
      };
      requests.track(client as unknown as Client);

      const running = client.request();
      const ended = requests.finish();

      await expect(running).rejects.toMatchObject({
        code: ErrorCode.ConnectionClosed,
      });
      await ended;
    },
  );
});
