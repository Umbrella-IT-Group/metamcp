import type { ConnectionStatus } from "@/lib/constants";

/**
 * What the server page's tools panel shows.
 *
 *   unsupported       a connection type the gateway no longer opens; the page
 *                     does not connect.
 *   tools             connected; the tool list itself.
 *   connecting        a connect is under way; the loading placeholder.
 *   connection-error  the connect failed; an error, not the placeholder.
 *   idle              not connected yet; the placeholder and a prompt.
 *
 * A failed connect used to fall through to the loading placeholder, so a
 * server the proxy refused looked like one still loading, with no end.
 */
export type ToolsPanelView =
  | "unsupported"
  | "tools"
  | "connecting"
  | "connection-error"
  | "idle";

export function toolsPanelView(
  supportedType: boolean,
  connectionStatus: ConnectionStatus,
): ToolsPanelView {
  if (!supportedType) return "unsupported";
  switch (connectionStatus) {
    case "connected":
      return "tools";
    case "connecting":
      return "connecting";
    case "error":
    case "error-connecting-to-proxy":
      return "connection-error";
    case "disconnected":
      return "idle";
  }
}
