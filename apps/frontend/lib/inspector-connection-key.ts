import type { McpServer } from "@repo/zod-types";

import type { ConnectionStatus } from "./constants";

/**
 * The fields of a registered server that decide what an Inspector connection
 * talks to and how, and nothing else.
 *
 * The Inspector page connects through the gateway's proxy, and the proxy
 * rebuilds the connection from the stored `mcp_servers` row at connect time
 * (see `findRegisteredRemoteServer` in
 * `apps/backend/src/routers/mcp-proxy/server.ts`). So the settings that matter
 * are the ones the proxy reads, not only the ones the page passes to
 * `useConnection`:
 *
 *   uuid         which row the proxy resolves, and which OAuth state the hook
 *                keys on.
 *   type         whether the page connects at all: only Streamable HTTP is
 *                supported, and an older row switched to it connects then.
 *   url          the destination.
 *   bearerToken  This fork's list serializer always returns it as null (the
 *                token is never sent to the browser), so the field cannot
 *                change the key. The proxy reads the row's own credential at
 *                connect time (`registeredServerToken`: its OAuth token, else
 *                its stored bearer), so a bearer-only edit takes effect on the
 *                next connect, but it does not change this key and does not
 *                reconnect a session that is already open. It stays in the key
 *                because the page passes it to the hook, so the key follows
 *                the page if the serializer ever returns it.
 *   headers      stored request headers the proxy merges into every outbound
 *                request.
 *
 * Deliberately left out: `name` and `description` (labels), `created_at` and
 * `user_id` (bookkeeping), and `last_connect_failure`, the gateway's
 * display-only indicator of its latest failed connect: it appears and clears as
 * the list refreshes.
 *
 * When `McpServerSchema` gains a field, `inspector-connection-key.test.ts`
 * fails until the field is classified as keyed or ignored there.
 */
export type InspectorConnectionFields = Pick<
  McpServer,
  "uuid" | "type" | "url" | "bearerToken" | "headers"
>;

// Key order of a stored jsonb object is not part of its meaning. Sort by code
// unit (not locale) so the order is the same in every browser.
function sortedEntries(
  record: Record<string, string> | null | undefined,
): [string, string][] {
  return Object.entries(record ?? {}).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
}

/**
 * A primitive that changes when the Inspector must open a new connection: a
 * different server, or different settings on the same server. Returns "" when
 * no server is selected.
 *
 * The list query returns a new `servers` array whenever ANY row in the list
 * changes (the query cache keeps an unchanged row's object, so
 * `selectedServer` is new only when its own row changes). An effect that
 * depends on `servers` therefore reconnects on every unrelated update. React
 * compares a string dependency by value, which is what that effect needs.
 *
 * `null` and `""` are the same setting here because the page hands the hook
 * `|| ""` for `url`. The key holds the server's headers and bearer token, so it
 * stays in memory as an effect dependency: never log or render it.
 */
export function buildInspectorConnectionKey(
  server: InspectorConnectionFields | null | undefined,
): string {
  if (!server) return "";
  return JSON.stringify([
    server.uuid,
    server.type,
    server.url ?? "",
    server.bearerToken ?? "",
    sortedEntries(server.headers),
  ]);
}

/**
 * What the Inspector page does when its connection key changes (or the server
 * list finishes loading), given the hook's current status.
 *
 *   "reconnect"  connected to the previous server or settings: disconnect, then
 *                connect.
 *   "connect"    the hook holds no client, so connect. This includes the two
 *                error states: after a failed connect the failure belongs to
 *                the previous server or settings, so a changed key is a reason
 *                to try again. It cannot loop, because a failed connect does
 *                not change the key. It also includes "connecting": the hook
 *                reports it for the whole of a connect, so a changed key means
 *                the attempt in flight was started for the previous server or
 *                settings. The new connect() supersedes it (the hook closes
 *                what the old attempt opened and ignores its result), where
 *                leaving it alone would let it finish as the connection the
 *                page holds while the new selection is on screen.
 *
 * Kept as a pure function so the error branch has a regression test: the page
 * effect itself is not unit tested.
 */
export function inspectorConnectAction(
  status: ConnectionStatus,
): "reconnect" | "connect" {
  switch (status) {
    case "connected":
      return "reconnect";
    case "disconnected":
    case "error":
    case "error-connecting-to-proxy":
    case "connecting":
      return "connect";
  }
}
