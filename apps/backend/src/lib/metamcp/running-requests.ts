import { AsyncLocalStorage } from "node:async_hooks";

import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import type { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";

/** A caller's request that is sent and not answered yet. */
interface RunningRequest {
  /** The stream that was to bring its answer is over, and none replaced it. */
  unanswerable: boolean;
}

/**
 * The request being sent, so that the fetch below knows whose answer a
 * response carries. The SDK's attempts to resume a stream run in the same
 * scope, so they count as that request's too. A socket opened here keeps the
 * object for as long as it lives, which is why it holds nothing of the call.
 */
const sending = new AsyncLocalStorage<RunningRequest>();

const housekeeping = new WeakSet<object>();

/**
 * How long a connection that was given up stays open after a call on it was
 * stopped by its caller or timed out. The SDK sends the tool server a cancel
 * at that same moment. If the session ended first,
 * the tool would run on although its caller was told it had stopped.
 */
export const CANCEL_GRACE_MS = 1000;

/**
 * Options for a request the gateway makes for itself (a health ping, the tool
 * sweep). It never keeps a connection open: no caller waits for its answer.
 */
export function asHousekeeping(options: RequestOptions): RequestOptions {
  housekeeping.add(options);
  return options;
}

/**
 * The callers' requests running on one tool-server connection, so that the
 * pool can give a connection up without cutting them (closeDetachedClients in
 * mcp-server-pool.ts).
 *
 * WHY THE ANSWER STREAMS ARE WATCHED. The SDK does nothing when the response
 * stream of a request ends without the answer, which is what a tool server
 * that is stopped leaves behind. Such a call used to fail within a second or
 * two, because its connection was closed. Waiting for it instead would turn
 * that into a full request timeout.
 */
export class RunningRequests {
  /** Each running request, with what tells its caller that it is lost. */
  private readonly running = new Map<RunningRequest, () => void>();
  private givenUp = false;
  /** Until when a cancel may still be on its way. */
  private cancelsUntil = 0;
  private lastEnded = () => {};

  /** Whether the connection was given up and only ends its calls. */
  get finishing(): boolean {
    return this.givenUp;
  }

  /**
   * Take no new request, and report when the last running one has ended.
   * Undefined when none is running: the connection can close at once.
   */
  finish(): Promise<void> | undefined {
    this.givenUp = true;
    for (const [request, fail] of this.running) {
      if (request.unanswerable) fail();
    }
    if (this.running.size === 0) return undefined;
    return new Promise((resolve) => {
      this.lastEnded = resolve;
    });
  }

  /** Follow every request sent through `client`. */
  track(client: Client): void {
    const send = client.request.bind(client) as (
      ...args: unknown[]
    ) => Promise<unknown>;

    const request = (...args: unknown[]): Promise<unknown> => {
      // The SDK's own words for a closed connection: nothing was sent, so the
      // caller takes another connection and sends it there.
      if (this.givenUp) return Promise.reject(new Error("Not connected"));
      if (housekeeping.has(args[2] as object)) return send(...args);
      return new Promise((resolve, reject) => {
        const entry: RunningRequest = { unanswerable: false };
        this.running.set(entry, () => {
          // As the SDK words it for a request whose connection closed.
          reject(new McpError(ErrorCode.ConnectionClosed, "Connection closed"));
          this.settle(entry);
        });
        void sending
          .run(entry, () => send(...args))
          .then(resolve, (error) => {
            const options = args[2] as RequestOptions | undefined;
            if (
              options?.signal?.aborted ||
              (error instanceof McpError &&
                error.code === (ErrorCode.RequestTimeout as number))
            ) {
              this.cancelsUntil = Date.now() + CANCEL_GRACE_MS;
            }
            reject(error);
          })
          .finally(() => this.settle(entry));
      });
    };
    client.request = request as Client["request"];
  }

  /** Follow the response streams that bring the answers. */
  watch(baseFetch: FetchLike): FetchLike {
    return async (url, init) => {
      const response = await baseFetch(url, init);
      const request = sending.getStore();
      if (
        !request ||
        !this.running.has(request) ||
        !response.body ||
        !isEventStream(response)
      ) {
        return response;
      }
      request.unanswerable = false;
      const ended = () => {
        // The answer may be in the last chunk, which the SDK has yet to read.
        setImmediate(() => {
          request.unanswerable = true;
          if (this.givenUp) this.running.get(request)?.();
        });
      };
      return new Response(untilEnd(response.body, ended), response);
    };
  }

  private settle(request: RunningRequest): void {
    if (!this.running.delete(request) || this.running.size > 0) return;
    const wait = this.cancelsUntil - Date.now();
    if (wait > 0) setTimeout(() => this.lastEnded(), wait).unref();
    else this.lastEnded();
  }
}

/** As the SDK decides it: a media type has no case and may have parameters. */
function isEventStream(response: Response): boolean {
  const type = response.headers.get("content-type") ?? "";
  return type.split(";")[0].trim().toLowerCase() === "text/event-stream";
}

/** `body` unchanged, with a call to `ended` once it is over or breaks. */
function untilEnd(
  body: ReadableStream<Uint8Array>,
  ended: () => void,
): ReadableStream<Uint8Array> {
  const source = body.getReader();
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await source.read();
        if (!done) {
          controller.enqueue(value);
          return;
        }
        controller.close();
      } catch (error) {
        controller.error(error);
      }
      ended();
    },
    cancel(reason) {
      ended();
      return source.cancel(reason);
    },
  });
}
