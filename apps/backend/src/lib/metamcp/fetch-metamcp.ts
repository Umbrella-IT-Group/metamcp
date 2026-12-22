import {
  isSupportedMcpServerType,
  McpServerStatusEnum,
  type McpServerType,
  ServerParameters,
} from "@repo/zod-types";
import { and, eq } from "drizzle-orm";

import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { db } from "../../db/index";
import { oauthSessionsRepository } from "../../db/repositories/index";
import { mcpServersTable, namespaceServerMappingsTable } from "../../db/schema";

/** One server mounted in a namespace, whatever its mount status and type. */
export interface NamespaceServerState {
  uuid: string;
  name: string;
  /** namespace_server_mappings.status: ACTIVE or INACTIVE. */
  mountStatus: string;
  /** mcp_servers.type: a STDIO or SSE server is mounted but never connected. */
  type: McpServerType;
}

/**
 * Every server mounted in the namespace, INCLUDING the ones of an unsupported
 * type `getMcpServers` leaves out, with each one's mount status and type.
 *
 * tools/call routing uses it only after a miss, to tell a name whose server is
 * mounted but not connectable ("backend unavailable") from a name no mounted
 * server carries ("Unknown tool"); see tool-call-routing.ts.
 *
 * Unlike `getMcpServers`, a database error is NOT caught: it must stay
 * distinguishable from "no such server", so the caller can refuse to call a
 * real tool unknown just because the lookup failed.
 */
export async function getNamespaceServerStates(
  namespaceUuid: string,
): Promise<NamespaceServerState[]> {
  return await db
    .select({
      uuid: mcpServersTable.uuid,
      name: mcpServersTable.name,
      mountStatus: namespaceServerMappingsTable.status,
      type: mcpServersTable.type,
    })
    .from(mcpServersTable)
    .innerJoin(
      namespaceServerMappingsTable,
      eq(mcpServersTable.uuid, namespaceServerMappingsTable.mcp_server_uuid),
    )
    .where(eq(namespaceServerMappingsTable.namespace_uuid, namespaceUuid));
}

/**
 * The servers one tools/list covers. `routable` is exactly the set
 * `getMcpServers` answers; `unsupported` holds the servers mounted the same way
 * (ACTIVE unless inactive mounts are included) whose stored type the gateway no
 * longer connects.
 */
export interface NamespaceListingServers {
  routable: Record<string, ServerParameters>;
  /**
   * Mounted, but stored as STDIO or SSE. The listing never connects to them; it
   * counts them as unreachable, so a namespace whose only server is one of them
   * answers an error rather than an empty list.
   */
  unsupported: Record<string, { uuid: string; name: string }>;
}

/**
 * The tools/list read of what a namespace mounts.
 *
 * WHY NOT `getMcpServers`. It leaves the unsupported servers out and answers
 * `{}` on a database error, and the listing read either as "this namespace
 * mounts nothing": a successful empty tools/list, which a client that re-lists
 * on list_changed takes as its new tool set, and every re-notify the session
 * was owed cancelled as if its server had left the namespace. Here the
 * unsupported servers are kept (apart from the routable ones) and a database
 * error propagates, so the listing can answer a retryable error instead.
 */
export async function getNamespaceListingServers(
  namespaceUuid: string,
  includeInactiveServers: boolean = false,
): Promise<NamespaceListingServers> {
  // Build the where conditions based on includeInactiveServers flag
  const whereConditions = [
    eq(namespaceServerMappingsTable.namespace_uuid, namespaceUuid),
  ];

  // Only filter by ACTIVE status if includeInactiveServers is false
  if (!includeInactiveServers) {
    whereConditions.push(
      eq(namespaceServerMappingsTable.status, McpServerStatusEnum.enum.ACTIVE),
    );
  }

  // Fetch MCP servers for the specific namespace using a join query
  const servers = await db
    .select({
      uuid: mcpServersTable.uuid,
      name: mcpServersTable.name,
      description: mcpServersTable.description,
      type: mcpServersTable.type,
      url: mcpServersTable.url,
      created_at: mcpServersTable.created_at,
      bearerToken: mcpServersTable.bearerToken,
      headers: mcpServersTable.headers,
      status: namespaceServerMappingsTable.status,
    })
    .from(mcpServersTable)
    .innerJoin(
      namespaceServerMappingsTable,
      eq(mcpServersTable.uuid, namespaceServerMappingsTable.mcp_server_uuid),
    )
    .where(and(...whereConditions));

  const listing: NamespaceListingServers = { routable: {}, unsupported: {} };
  for (const server of servers) {
    if (!isSupportedMcpServerType(server.type)) {
      listing.unsupported[server.uuid] = {
        uuid: server.uuid,
        name: server.name,
      };
      continue;
    }
    if (!server.url) {
      logger.warn(
        `MCP server ${server.name} (${server.uuid}) is missing url field, skipping`,
      );
      continue;
    }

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

    listing.routable[server.uuid] = {
      uuid: server.uuid,
      name: server.name,
      description: server.description || "",
      type: server.type,
      url: server.url,
      headers: server.headers || {},
      created_at: server.created_at?.toISOString() || new Date().toISOString(),
      status: server.status.toLowerCase(),
      oauth_tokens: oauthTokens,
      bearerToken: server.bearerToken,
    };
  }
  return listing;
}

/**
 * The routable servers of a namespace: mounted, ACTIVE unless
 * `includeInactiveServers`, and of the supported type. A database error is
 * logged and answered as `{}`; tools/list reads `getNamespaceListingServers`
 * instead, which does not hide either.
 */
export async function getMcpServers(
  namespaceUuid: string,
  includeInactiveServers: boolean = false,
): Promise<Record<string, ServerParameters>> {
  try {
    return (
      await getNamespaceListingServers(namespaceUuid, includeInactiveServers)
    ).routable;
  } catch (error) {
    logger.error(
      "Error fetching active MCP servers from database:",
      describeDbError(error),
    );
    return {};
  }
}
