import {
  DatabaseMcpServer,
  isSupportedMcpServerType,
  ServerParameters,
} from "@repo/zod-types";

import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { oauthSessionsRepository } from "../../db/repositories/oauth-sessions.repo";

export function sanitizeName(name: string): string {
  return name.replace(/[^a-zA-Z0-9_-]/g, "");
}

// The unsupported servers already named in the log, so each is named once.
const loggedUnsupportedServers = new Set<string>();

/**
 * Converts a database MCP server record to ServerParameters format
 * @param server Database MCP server record
 * @returns ServerParameters object, or null when the server cannot be
 * connected (a connection type no longer supported, no URL) or the conversion
 * fails
 */
export async function convertDbServerToParams(
  server: DatabaseMcpServer,
): Promise<ServerParameters | null> {
  if (!isSupportedMcpServerType(server.type)) {
    if (!loggedUnsupportedServers.has(server.uuid)) {
      loggedUnsupportedServers.add(server.uuid);
      logger.warn(
        `MCP server ${server.name} (${server.uuid}) is stored as ${server.type}, which is no longer supported, and will not be connected. Switch it to Streamable HTTP or delete it.`,
      );
    }
    return null;
  }
  if (!server.url) {
    logger.warn(
      `MCP server ${server.name} (${server.uuid}) is missing url field, skipping`,
    );
    return null;
  }
  try {
    // Fetch OAuth tokens from OAuth sessions table
    const oauthSession = await oauthSessionsRepository.findByMcpServerUuid(
      server.uuid,
    );
    let oauthTokens = null;

    if (oauthSession && oauthSession.tokens) {
      oauthTokens = {
        access_token: oauthSession.tokens.access_token,
        token_type: oauthSession.tokens.token_type,
        expires_in: oauthSession.tokens.expires_in,
        scope: oauthSession.tokens.scope,
        refresh_token: oauthSession.tokens.refresh_token,
      };
    }

    return {
      uuid: server.uuid,
      name: server.name,
      description: server.description || "",
      type: server.type,
      url: server.url,
      created_at: server.created_at?.toISOString() || new Date().toISOString(),
      status: "active", // Default status for non-namespace servers
      oauth_tokens: oauthTokens,
      bearerToken: server.bearerToken,
      headers: server.headers || {},
    };
  } catch (error) {
    logger.error(
      `Error converting server ${server.uuid} to parameters:`,
      describeDbError(error),
    );
    return null;
  }
}
