import { isSupportedMcpServerType, type McpServer } from "@repo/zod-types";

/**
 * The servers page's JSON export, in the shape its import reads.
 *
 * A server of a connection type that is not supported any more is left out and
 * named in `leftOut`: the import refuses a file that holds one, so exporting
 * it would make the whole file unusable, and dropping it silently would hide
 * that it is missing.
 */
export function buildServersExport(servers: readonly McpServer[]): {
  exported: { mcpServers: Record<string, Record<string, unknown>> };
  leftOut: string[];
} {
  const mcpServers: Record<string, Record<string, unknown>> = {};
  const leftOut: string[] = [];

  for (const server of servers) {
    if (!isSupportedMcpServerType(server.type)) {
      leftOut.push(server.name);
      continue;
    }
    const config: Record<string, unknown> = { type: server.type };
    if (server.description) {
      config.description = server.description;
    }
    if (server.url) {
      config.url = server.url;
    }
    if (server.bearerToken) {
      config.bearerToken = server.bearerToken;
    }
    if (server.headers && Object.keys(server.headers).length > 0) {
      config.headers = server.headers;
    }
    mcpServers[server.name] = config;
  }

  return { exported: { mcpServers }, leftOut };
}
