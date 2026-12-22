import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it, vi } from "vitest";

import { CANCEL_GRACE_MS, RunningRequests } from "./running-requests";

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

  describe("when the last call has ended", () => {
    afterEach(() => vi.useRealTimers());

    /** Two calls on a connection that is given up while they run. */
    function twoRunningCalls() {
      vi.useFakeTimers();
      const requests = new RunningRequests();
      const calls: { answer: () => void; fail: (error: Error) => void }[] = [];
      const client = {
        request: () =>
          new Promise<void>((resolve, reject) => {
            calls.push({
              answer: resolve,
              fail: reject,
            });
          }),
      };
      requests.track(client as unknown as Client);
      const stop = new AbortController();
      const request = client.request as (...args: unknown[]) => Promise<void>;
      request({}, {}, { signal: stop.signal }).catch(() => undefined);
      request({}, {}, {}).catch(() => undefined);
      const ended = vi.fn();
      void requests.finish()?.then(ended);
      return { calls, ended, stop };
    }

    it("reports it at once if none was stopped", async () => {
      const { calls, ended } = twoRunningCalls();
      calls[0].fail(new Error("fetch failed"));
      await vi.advanceTimersByTimeAsync(0);
      expect(ended).not.toHaveBeenCalled();
      calls[1].answer();
      await vi.advanceTimersByTimeAsync(0);
      expect(ended).toHaveBeenCalledTimes(1);
    });

    // The SDK sends the cancel at the moment the call is stopped, so the end
    // of the session must not overtake it: the tool would run on.
    it.each(["stopped by its caller", "timed out"])(
      "leaves a cancel time to arrive when a call %s",
      async (why) => {
        const { calls, ended, stop } = twoRunningCalls();
        if (why === "timed out") {
          calls[0].fail(new McpError(ErrorCode.RequestTimeout, "Timed out"));
        } else {
          stop.abort();
          calls[0].fail(new Error("AbortError"));
        }
        calls[1].answer();
        await vi.advanceTimersByTimeAsync(CANCEL_GRACE_MS - 1);
        expect(ended).not.toHaveBeenCalled();
        await vi.advanceTimersByTimeAsync(1);
        expect(ended).toHaveBeenCalledTimes(1);
      },
    );
  });
});
