import { ServerParameters } from "@repo/zod-types";

import {
  endpointsRepository,
  mcpServersRepository,
  namespacesRepository,
} from "../db/repositories";
import logger from "../utils/logger";
import { initializeEnvironmentConfiguration } from "./bootstrap.service";
import { describeDbError } from "./db-error-summary";
import { metaMcpServerPool } from "./metamcp";
import { serverErrorTracker } from "./metamcp/server-error-tracker";
import {
  isStdioServerType,
  stdioServersAllowed,
  warnStdioServerSkipped,
} from "./metamcp/stdio-policy";
import { convertDbServerToParams } from "./metamcp/utils";

/**
 * Startup initialization that must happen before the HTTP server begins listening.
 *
 * IMPORTANT: This function does not prevent the app from starting unless BOOTSTRAP_FAIL_HARD=true.
 */
export async function initializeOnStartup(): Promise<void> {
  const parseBool = (value: string | undefined, defaultValue: boolean) => {
    if (value === undefined) return defaultValue;
    const normalized = value.trim().toLowerCase();
    if (["1", "true", "yes", "y", "on"].includes(normalized)) return true;
    if (["0", "false", "no", "n", "off"].includes(normalized)) return false;
    return defaultValue;
  };

  const enableEnvBootstrap = parseBool(process.env.BOOTSTRAP_ENABLE, true);
  const failHard = parseBool(process.env.BOOTSTRAP_FAIL_HARD, false);

  if (enableEnvBootstrap) {
    try {
      await initializeEnvironmentConfiguration();
    } catch (err) {
      console.error(
        "❌ Error initializing environment-based configuration (ignored):",
        describeDbError(err),
      );
      if (failHard) {
        throw err;
      }
    }
  } else {
    console.log("Environment bootstrap disabled via BOOTSTRAP_ENABLE=false");
  }

  await warnStoredRateLimits();
}

/**
 * Says once per start that an endpoint row still asking for a rate limit is not
 * getting one. The columns stay in the database, so without this an operator
 * who had switched a limit on would not learn that it stopped applying. Never
 * stops the start.
 */
async function warnStoredRateLimits(): Promise<void> {
  try {
    const endpoints = await endpointsRepository.countWithStoredRateLimit();
    if (endpoints > 0) {
      logger.warn(
        `${endpoints} endpoint(s) have a rate limit stored. The gateway no longer enforces endpoint rate limits.`,
      );
    }
  } catch (err) {
    logger.error(
      "Could not check for stored endpoint rate limits (ignored):",
      describeDbError(err),
    );
  }
}

/**
 * Startup function to initialize idle servers for all namespaces and all MCP servers
 */
export async function initializeIdleServers() {
  try {
    console.log(
      "Initializing idle servers for all namespaces and all MCP servers...",
    );

    // Reset all ERROR statuses so servers get a fresh chance on restart
    const resetCount = await mcpServersRepository.resetAllErrorStatuses();
    if (resetCount > 0) {
      console.log(
        `Reset ${resetCount} server(s) from ERROR to NONE status on startup`,
      );
    }
    // Also clear in-memory crash attempt counters
    serverErrorTracker.resetAllAttempts();

    // Fetch all namespaces from the database
    const namespaces = await namespacesRepository.findAll();
    const namespaceUuids = namespaces.map((namespace) => namespace.uuid);

    if (namespaceUuids.length === 0) {
      console.log("No namespaces found in database");
    } else {
      console.log(
        `Found ${namespaceUuids.length} namespaces: ${namespaceUuids.join(", ")}`,
      );
    }

    // Fetch ALL MCP servers from the database (not just namespace-associated ones)
    console.log("Fetching all MCP servers from database...");
    const allDbServers = await mcpServersRepository.findAll();
    console.log(`Found ${allDbServers.length} total MCP servers in database`);

    // Convert all database servers to ServerParameters format. Stored stdio
    // rows are skipped first while stdio servers are disabled (see
    // ./metamcp/stdio-policy): not converted, not warmed, one warning each,
    // and the rows themselves are left as they are. This is the boot path
    // only; the pool's transport factory refuses them on every other path.
    const allServerParams: Record<string, ServerParameters> = {};
    for (const dbServer of allDbServers) {
      if (isStdioServerType(dbServer.type) && !stdioServersAllowed()) {
        warnStdioServerSkipped(dbServer);
        continue;
      }
      const serverParams = await convertDbServerToParams(dbServer);
      if (serverParams) {
        allServerParams[dbServer.uuid] = serverParams;
      }
    }

    console.log(
      `Successfully converted ${Object.keys(allServerParams).length} MCP servers to ServerParameters format`,
    );

    // Initialize idle sessions for the underlying MCP server pool with ALL servers
    if (Object.keys(allServerParams).length > 0) {
      const { mcpServerPool } = await import("./metamcp");
      await mcpServerPool.ensureIdleSessions(allServerParams);
      console.log(
        "✅ Successfully initialized idle MCP server pool sessions for ALL servers",
      );
    }

    // Ensure idle servers for all namespaces (MetaMCP server pool).
    // includeInactiveServers MUST be false: idle servers are keyed only
    // by namespaceUuid and the conversion in getServer/getOpenApiServer
    // never checks the flag, so a true-flavored idle server warmed here
    // would serve INACTIVE backends' tools to the first public session
    // per namespace after every boot — for the session's whole lifetime
    // under persistent sessions. Every consumer that converts idle
    // servers (streamable-http.ts, getOpenApiServer) asks for false;
    // nothing in the codebase consumes a true-flavored idle server.
    if (namespaceUuids.length > 0) {
      await metaMcpServerPool.ensureIdleServers(namespaceUuids, false);
      console.log(
        "✅ Successfully initialized idle servers for all namespaces",
      );
    }

    console.log(
      "✅ Successfully initialized idle servers for all namespaces and all MCP servers",
    );
  } catch (error) {
    console.log("❌ Error initializing idle servers:", describeDbError(error));
    // Don't exit the process, just log the error
    // The server should still start even if idle server initialization fails
  }
}
