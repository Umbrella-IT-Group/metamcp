/**
 * Documents that host the MCP Inspector connection (`useConnection`) and so may
 * start the browser OAuth flow for an upstream server.
 *
 * WHY THESE PAGES NEED MORE THAN `connect-src 'self'`. When a Streamable HTTP
 * backend answers 401, the Inspector calls the SDK's `auth()` in the browser.
 * Before it can redirect to the upstream authorization server, `auth()` FETCHES
 * the protected-resource metadata (RFC 9728), the authorization-server metadata
 * (RFC 8414 / OIDC discovery) and, on first use, POSTs a dynamic client
 * registration (RFC 7591). All of those live on the upstream's own origins, so
 * under `connect-src 'self'` the browser refuses every one of them, `auth()`
 * throws "Failed to fetch", and the user only ever sees the relayed 401
 * ("OAuth sign-in is required for this endpoint") with no redirect.
 *
 * `/fe-oauth/callback` was already widened for the token exchange that ends the
 * flow; this covers the documents that START it: the server detail page
 * (`/[locale]/mcp-servers/[uuid]`, its Connect button) and the Inspector page
 * (`/[locale]/mcp-inspector`). The list page `/[locale]/mcp-servers` is in the
 * same segment, which is intended: a client-side navigation from the list to a
 * server keeps the list document's policy, so the list must carry it too.
 *
 * Only connect-src changes. script-src stays nonce-only, so the wider fetch
 * scope does not open a script-injection path; it is the same `https:` scope
 * the callback document already has.
 */
export const INSPECTOR_CONNECT_SOURCES = ["https:"] as const;

const INSPECTOR_SEGMENTS = ["mcp-servers", "mcp-inspector"] as const;

/**
 * True for `/mcp-servers`, `/mcp-inspector` and anything under them, with or
 * without a leading locale segment (`/en/mcp-servers/<uuid>`). Matching is on a
 * segment boundary, so `/en/mcp-servers-old` is not a match.
 */
export function isInspectorPage(
  pathname: string,
  locales: readonly string[],
): boolean {
  const parts = pathname.split("/");
  // parts[0] is "" for an absolute path.
  const first = locales.includes(parts[1] ?? "") ? parts[2] : parts[1];
  return (INSPECTOR_SEGMENTS as readonly string[]).includes(first ?? "");
}
