import type { Client } from "@modelcontextprotocol/sdk/client/index.js";

/**
 * Forget a request the tool server refused to take.
 *
 * The SDK (1.x) drops a request's response and progress handlers when its
 * answer arrives, when it times out and when it is cancelled, but not when the
 * send itself fails: an HTTP 403 or 5xx to the POST leaves both behind until
 * the connection closes (shared/protocol.js, the `.catch` after
 * `_transport.send`). They hold the caller's progress relay and through it the
 * caller's session. A connection used to live no longer than its session; a
 * shared one (MCP_SHARE_BACKEND_CONNECTIONS) stays open for days, so every
 * refused call would add to it.
 *
 * Reaches into private SDK state because the only public way out, aborting the
 * request's signal, also posts a `notifications/cancelled` for a request the
 * server never took. release-refused-requests.test.ts drives the real SDK and
 * fails when an upgrade renames these fields.
 */
interface RequestState {
  _requestMessageId: number;
  _responseHandlers: Map<number, unknown>;
  _progressHandlers: Map<number, unknown>;
}

export function releaseRefusedRequests(client: Client): void {
  const state = client as unknown as RequestState;
  const send = client.request.bind(client) as (
    ...args: unknown[]
  ) => Promise<unknown>;

  const request = async (...args: unknown[]): Promise<unknown> => {
    // The SDK takes the id synchronously inside the call, so nothing else can
    // take it in between. Unchanged means the request was refused locally
    // (not connected, already aborted) and left nothing behind.
    const id = state._requestMessageId;
    const answer = send(...args);
    if (state._requestMessageId === id) return answer;
    try {
      return await answer;
    } catch (error) {
      state._responseHandlers.delete(id);
      state._progressHandlers.delete(id);
      throw error;
    }
  };
  client.request = request as Client["request"];
}
