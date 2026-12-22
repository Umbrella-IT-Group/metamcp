import { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import {
  CallToolResult,
  CompatibilityCallToolResultSchema,
  ErrorCode,
  ListToolsResultSchema,
  McpError,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { configService } from "../../../lib/config.service";
import { ConnectedClient } from "../../../lib/metamcp";
import {
  describeListingFailure,
  describeListingLabel,
  NO_SESSION_CAUSE,
  UNSUPPORTED_TYPE_CAUSE,
} from "../../../lib/metamcp/audit-listing-log";
import {
  backendErrorForLogging,
  backendErrorTextForLogging,
  classifyBackendAuthRejection,
} from "../../../lib/metamcp/backend-auth-rejection";
import { CallerContext } from "../../../lib/metamcp/caller-context";
import { noteToolCallSendFailure } from "../../../lib/metamcp/caller-facing-error";
import {
  getMcpServers,
  getNamespaceListingServers,
  type NamespaceListingServers,
} from "../../../lib/metamcp/fetch-metamcp";
import { mcpServerPool } from "../../../lib/metamcp/mcp-server-pool";
import { createAuditingMiddleware } from "../../../lib/metamcp/metamcp-middleware/auditing.functional";
import {
  createFilterCallToolMiddleware,
  createFilterListToolsMiddleware,
  type ToolFilterCallContext,
} from "../../../lib/metamcp/metamcp-middleware/filter-tools.functional";
import {
  CallToolHandler,
  compose,
  ListToolsHandler,
  MetaMCPHandlerContext,
} from "../../../lib/metamcp/metamcp-middleware/functional-middleware";
import { createRetiredToolMiddleware } from "../../../lib/metamcp/metamcp-middleware/retired-tool.functional";
import { createStripTitlesListToolsMiddleware } from "../../../lib/metamcp/metamcp-middleware/strip-titles.functional";
import { createTimeoutHintMiddleware } from "../../../lib/metamcp/metamcp-middleware/timeout-hint.functional";
import {
  collectToolsListPages,
  flattenToolPages,
  reportToolsListTruncation,
} from "../../../lib/metamcp/paginate-tools-list";
import {
  isRecoverableBackendError,
  isToolCallReplaySafeError,
} from "../../../lib/metamcp/session-error";
import {
  invalidateFailedClient,
  recoverFailedSession,
  SessionRecoveries,
} from "../../../lib/metamcp/session-recovery";
import {
  AuditSchemaRefresher,
  ToolArgSchemaRegistry,
  unambiguousAuditTools,
} from "../../../lib/metamcp/tool-arg-keys";
import {
  cancelAfterTotalTimeout,
  cancelPassthroughEnabled,
  NOOP_PROGRESS,
  progressPassthroughEnabled,
} from "../../../lib/metamcp/tool-call-extra";
import { routeUnmappedToolCall } from "../../../lib/metamcp/tool-call-routing";
import { serverPrefixDefect } from "../../../lib/metamcp/tool-name-parser";
import { sortToolsByName } from "../../../lib/metamcp/tool-order";
import { sanitizeName } from "../../../lib/metamcp/utils";
import { ListingUnavailableError, UNAVAILABLE_SERVERS_META } from "./types";

async function readOpenApiRequestOptions(
  operation: "Tools-list" | "Tool-call",
  { audit = false }: { audit?: boolean } = {},
): Promise<RequestOptions> {
  try {
    return {
      resetTimeoutOnProgress:
        await configService.getMcpResetTimeoutOnProgress(),
      timeout: await configService.getMcpTimeout(),
      maxTotalTimeout: await configService.getMcpMaxTotalTimeout(),
    };
  } catch (error) {
    // These reads can fail with query parameters in the error. Replace it at
    // the DB boundary, before listing, auditing or HTTP response code sees it;
    // backend failures outside this boundary keep their transport diagnostic.
    const message = `OpenAPI bridge: ${operation} timeout configuration could not be read:`;
    const detail = describeDbError(error);
    // Background audits keep their one aggregate WARN; a configuration
    // outage there must not add per-server ERROR lines to served-call panels.
    if (audit) logger.debug(message, detail);
    else logger.error(message, detail);
    throw new McpError(
      ErrorCode.InternalError,
      `${operation} configuration could not be read. Retry shortly.`,
      { retryable: true },
    );
  }
}

// Original List Tools Handler (adapted from metamcp-proxy.ts)
//
// `audit`: the listing runs for the bridge's own audit (tool-arg-keys.ts,
// AuditSchemaRefresher), not for an openapi.json reader. Same servers, same
// backend listing, same middleware. It never invalidates backend connections:
// a delayed audit failure must not interrupt calls or retire their recovered
// sessions. Failures produce one WARN instead of per-server ERROR lines and
// the DEGRADED line, because no reader was served this listing.
export const createOriginalListToolsHandler = (
  includeInactiveServers: boolean = false,
  { audit = false }: { audit?: boolean } = {},
): ListToolsHandler => {
  // Failure lines for a served listing only (see `audit` above).
  const reportFailure = (...line: unknown[]) => {
    if (!audit) logger.error(...line);
  };
  return async (request, context) => {
    // A database error fails the listing: an empty schema would tell a reader
    // the namespace has no tools. An audit listing throws the raw error: the
    // refresher reports it and keeps the count-only args_shape, which is better
    // than an empty snapshot replacing the real one.
    let listing: NamespaceListingServers;
    try {
      listing = await getNamespaceListingServers(
        context.namespaceUuid,
        includeInactiveServers,
      );
    } catch (error) {
      if (audit) throw error;
      logger.error(
        `OpenAPI bridge: could not read the servers of namespace ${context.namespaceUuid} for tools/list:`,
        describeDbError(error),
      );
      throw new ListingUnavailableError(
        "The servers of this namespace could not be read: no tools were listed, which is not the same as an empty tool list. Retry shortly.",
        [],
        "namespace_lookup_failed",
      );
    }
    const serverParams = listing.routable;
    // An audit listing's cause for each server it could not list, one INFO
    // line each (audit-listing-log.ts). The WARN below names the servers;
    // this says why. The cause is a function so a client-facing listing, which
    // discards it, never builds it.
    const noteAuditSkip = (server: string, cause: () => string) => {
      if (audit) {
        logger.info(
          `OpenAPI bridge: audit listing for namespace ${describeListingLabel(context.namespaceUuid)} did not list server ${describeListingLabel(server)}: ${cause()}`,
        );
      }
    };
    // Each server's tools, filed under its uuid when ITS listing finishes. The
    // flat list is built from this in mount order after the fan-out, never
    // appended in completion order: openapi.json is a different byte string on
    // every read otherwise, and a client that diffs it sees tools change
    // (issue #278).
    const toolsByServer = new Map<string, Tool[]>();
    // Mirrors metamcp-proxy.ts's PR #28 tripwire: every backend that
    // contributes zero tools because of a failure (not because it has
    // no tools capability) is recorded here so the namespace-level
    // DEGRADED line below fires. Without this, OpenAPI-path
    // degradation was invisible to the Grafana rule that greps
    // "DEGRADED for namespace".
    const failedServers: string[] = [];
    // The ones left out for their name. They are in the DEGRADED line, but no
    // retry makes one listable, so they never turn a listing into an error.
    const misnamedServers = new Set<string>();
    const skipUnroutableName = (uuid: string, name: string, why: string) => {
      reportFailure(
        `Cannot list tools for server ${uuid}: name ${JSON.stringify(name)} ${why}`,
      );
      noteAuditSkip(name || uuid, () => `the server name ${why}`);
      failedServers.push(name || uuid);
      misnamedServers.add(name || uuid);
    };
    const allServerEntries = Object.entries(serverParams);
    const auditServerPrefixes = new Map<string, string | undefined>();
    if (audit) {
      for (const [uuid, params] of allServerEntries) {
        auditServerPrefixes.set(
          uuid,
          params.name ? sanitizeName(params.name) : undefined,
        );
      }
    }
    // A server stored with a connection type the gateway no longer opens is
    // never connected to, so it is a failed one like any unreachable server.
    const unsupported = Object.values(listing.unsupported);
    for (const { uuid, name } of unsupported) {
      noteAuditSkip(name || uuid, () => UNSUPPORTED_TYPE_CAUSE);
      failedServers.push(name || uuid);
    }

    const listingOutcomes = await Promise.allSettled(
      allServerEntries.map(async ([mcpServerUuid, params]) => {
        // Judged before connecting, as on the MCP listing: a misnamed server
        // that is down is misnamed, not one a retry would bring back.
        const storedDefect = params.name
          ? serverPrefixDefect(sanitizeName(params.name))
          : undefined;
        if (params.name && storedDefect) {
          skipUnroutableName(mcpServerUuid, params.name, storedDefect);
          return;
        }
        const session = await mcpServerPool.getSession(
          context.sessionId,
          mcpServerUuid,
          params,
          context.namespaceUuid,
        );
        if (!session) {
          reportFailure(
            `OpenAPI bridge: No session for server ${params.name || mcpServerUuid} (${mcpServerUuid}) during tools/list — pool returned null (at cap, or connect failed); server excluded from namespace response`,
          );
          noteAuditSkip(params.name || mcpServerUuid, () => NO_SESSION_CAUSE);
          failedServers.push(params.name || mcpServerUuid);
          return;
        }

        const capabilities = session.client.getServerCapabilities();
        if (!capabilities?.tools) return;

        // Use name assigned by user, fallback to name from server
        const serverName =
          params.name || session.client.getServerVersion()?.name || "";
        if (audit) {
          auditServerPrefixes.set(mcpServerUuid, sanitizeName(serverName));
        }

        // This prefix must round-trip through the first-'__' call parser,
        // otherwise curation would judge a different server and backend name.
        const nameDefect = serverPrefixDefect(sanitizeName(serverName));
        if (nameDefect) {
          skipUnroutableName(mcpServerUuid, serverName, nameDefect);
          return;
        }

        // Get configurable timeout values to bypass MCP SDK default enforcement
        const mcpRequestOptions = await readOpenApiRequestOptions(
          "Tools-list",
          {
            audit,
          },
        );

        // Every page, through the one guarded loop (paginate-tools-list.ts).
        // This listing used to read page one only and silently dropped the
        // rest of a paginated backend's tools, unlike the MCP listing.
        const listOnce = (active: ConnectedClient) =>
          collectToolsListPages(
            (cursor): Promise<z.infer<typeof ListToolsResultSchema>> =>
              active.client.request(
                {
                  method: "tools/list",
                  params: { cursor, _meta: request.params?._meta },
                },
                ListToolsResultSchema,
                mcpRequestOptions,
              ),
          );

        try {
          let activeSession = session;
          let result: Awaited<ReturnType<typeof listOnce>>;
          try {
            result = await listOnce(activeSession);
          } catch (error) {
            // The HTTP refusal takes precedence over connection-loss markers
            // quoted in its body: it does not justify invalidation or replay.
            if (
              audit ||
              classifyBackendAuthRejection(error) ||
              !isRecoverableBackendError(error)
            ) {
              throw error;
            }
            // Regression mirror — the OpenAPI tools/list
            // path also needs PR #13/#15/#16's recovery cascade. Without
            // it, a single backend restart leaves the namespace's tool
            // catalog empty until metamcp itself bounces. Invalidate
            // the stale pool entry (unless another session already replaced
            // it), re-acquire a fresh session, retry once.
            logger.warn(
              `OpenAPI bridge: backend connection lost for server ${mcpServerUuid} on tools/list; invalidating pool and retrying once. (envelope: ${backendErrorTextForLogging(
                error,
              )})`,
            );
            await invalidateFailedClient(
              mcpServerPool,
              context.sessionId,
              mcpServerUuid,
              activeSession,
            );
            const fresh = await mcpServerPool.getSession(
              context.sessionId,
              mcpServerUuid,
              params,
              context.namespaceUuid,
            );
            if (!fresh) {
              throw new Error(
                `OpenAPI bridge: failed to re-initialize session for server ${mcpServerUuid} after backend session loss during tools/list`,
              );
            }
            activeSession = fresh;
            result = await listOnce(activeSession);
          }

          if (!audit && result.stopped) {
            // A cut-short listing is served as gathered and reported. This
            // listing never writes the catalog, so there is no sync to guard.
            reportToolsListTruncation({
              serverName,
              serverUuid: mcpServerUuid,
              stopped: result.stopped,
              pages: result.pages.length,
              scope: "OpenAPI tools/list",
            });
          }
          const toolsWithSource = flattenToolPages(result).map((tool) => {
            const toolName = `${sanitizeName(serverName)}__${tool.name}`;
            return {
              ...tool,
              name: toolName,
              description: tool.description,
            };
          });

          toolsByServer.set(mcpServerUuid, toolsWithSource);
        } catch (error) {
          reportFailure(
            `Error fetching tools from: ${serverName}`,
            backendErrorForLogging(error),
          );
          noteAuditSkip(serverName || mcpServerUuid, () =>
            describeListingFailure(backendErrorForLogging(error)),
          );
          failedServers.push(serverName || mcpServerUuid);
        }
      }),
    );

    // Acquiring a session and reading capabilities/configuration happen
    // before the backend-request catch. They can reject too, and allSettled
    // would turn that into a server that is just missing: a silently empty
    // audit snapshot, or a client's partial openapi.json with no DEGRADED
    // line for the alert to catch. Count each one and say why, in both modes
    // (metamcp-proxy.ts does the same for its listing).
    for (const [index, [uuid, params]] of allServerEntries.entries()) {
      const outcome = listingOutcomes[index];
      if (outcome?.status !== "rejected") continue;
      const name = params.name || uuid;
      // The raw rejection can contain credentials. The audit-only line below
      // provides its scrubbed cause; the served path needs the failure count
      // and marker, without inspecting or serializing an untrusted error.
      reportFailure(`Error preparing tools listing for: ${name}`);
      noteAuditSkip(name, () =>
        describeListingFailure(backendErrorForLogging(outcome.reason)),
      );
      failedServers.push(name);
    }

    // The one order every listing leaves in: byte-wise on the tool name
    // (tool-order.ts), the same as the MCP listing, so the two surfaces agree.
    // Stable sort over mount-order input, so equal names (this bridge has no
    // collision guard and lists both) also come out the same every time.
    const allTools = sortToolsByName(
      allServerEntries.flatMap(
        ([mcpServerUuid]) => toolsByServer.get(mcpServerUuid) ?? [],
      ),
    );

    if (audit) {
      // Worded without the words the log-based panels count as failures.
      if (failedServers.length > 0) {
        logger.warn(
          `OpenAPI bridge: audit listing for namespace ${describeListingLabel(context.namespaceUuid)} could not list ${failedServers.length} server(s) (${failedServers.map(describeListingLabel).join(", ")}); calls to their tools keep the count-only args_shape`,
        );
      }
      return {
        tools: unambiguousAuditTools(allTools, auditServerPrefixes.values()),
      };
    }

    if (failedServers.length > 0) {
      // Nothing listed while a server could not be used is an error, as on the
      // MCP listing: an empty schema would tell readers to discard every
      // operation during an outage. A partial listing is still served.
      const unreachable = failedServers.filter(
        (name) => !misnamedServers.has(name),
      );
      const refuseEmpty = allTools.length === 0 && unreachable.length > 0;
      const outcome = refuseEmpty
        ? "refusing to publish an empty schema"
        : `returning ${allTools.length} tools`;
      // Same log shape as metamcp-proxy.ts so the Grafana alert rule
      // (`|= "DEGRADED for namespace"`) catches both consumer paths;
      // the "OpenAPI bridge" suffix splits them when investigating.
      logger.error(
        `tools/list DEGRADED for namespace ${context.namespaceUuid} (OpenAPI bridge): ${failedServers.length}/${allServerEntries.length + unsupported.length} backend server(s) failed (${failedServers.join(", ")}); ${outcome}`,
      );
      if (refuseEmpty) {
        const unsupportedNames = new Set(
          unsupported.map(({ uuid, name }) => name || uuid),
        );
        const described = unreachable.map((name) =>
          unsupportedNames.has(name)
            ? `${JSON.stringify(name)} (its connection type is no longer supported)`
            : JSON.stringify(name),
        );
        throw new ListingUnavailableError(
          `Could not list ${described.join(", ")}: no tools were listed, which is not the same as an empty tool list. Retry shortly.`,
          unreachable,
        );
      }
    }

    // sanitizeName also keeps a server's own name, which it may choose freely,
    // to characters a header can carry.
    const missing = [...new Set(failedServers.map(sanitizeName))]
      .filter(Boolean)
      .sort();
    return {
      tools: allTools,
      ...(missing.length > 0 && {
        _meta: { [UNAVAILABLE_SERVERS_META]: missing },
      }),
    };
  };
};

// Session recoveries for the bridge, per OpenAPI session id. A handler is
// built per request, so the map that lets concurrent calls share one recovery
// has to outlive it. The bridge's session id is `openapi_<namespace uuid>`
// (tool-execution.ts), so this holds one small WeakMap per namespace.
const openApiRecoveries = new Map<string, SessionRecoveries>();
const recoveriesFor = (sessionId: string): SessionRecoveries => {
  let recoveries = openApiRecoveries.get(sessionId);
  if (!recoveries) {
    recoveries = new WeakMap();
    openApiRecoveries.set(sessionId, recoveries);
  }
  return recoveries;
};

// The bridge's audit schema snapshot, per bridge session id. The bridge is the
// routing instance here: one `openapi_<namespace uuid>` session shared by every
// consumer of the namespace, routing by prefix with no per-consumer state, and
// its listing (the openapi.json chain) depends on the namespace alone. So one
// snapshot per bridge session is the per-proxy snapshot tool-arg-keys.ts
// requires, never a name map shared across namespaces. It must outlive the
// per-request handlers, like `openApiRecoveries`. Before this the bridge
// passed no schema source and every bridge row (all of n8n's) stored counts
// only. Nothing on the bridge sends list_changed, so the snapshot's age is
// bounded by the refresher (AUDIT_SNAPSHOT_MAX_AGE_MS).
interface BridgeAuditSchemas {
  registry: ToolArgSchemaRegistry;
  refresher: AuditSchemaRefresher;
}
// One entry per namespace the bridge has served; capped so a long-lived
// process cannot grow it without bound (the oldest entry is dropped).
const MAX_BRIDGE_AUDIT_SESSIONS = 256;
const bridgeAuditSchemas = new Map<string, BridgeAuditSchemas>();

const bridgeAuditSchemasFor = (
  sessionId: string,
  namespaceUuid: string,
): BridgeAuditSchemas => {
  const existing = bridgeAuditSchemas.get(sessionId);
  if (existing) return existing;
  const registry = new ToolArgSchemaRegistry();
  // openapi.json's listing with the audit flag on the inner handler. No title
  // step: an audit reads only names and input schemas.
  const listTools = createFilterListToolsMiddleware({ cacheEnabled: true })(
    createOriginalListToolsHandler(false, { audit: true }),
  );
  const refresher = new AuditSchemaRefresher(registry, {
    list: async () =>
      (
        await listTools(
          { method: "tools/list", params: {} },
          { namespaceUuid, sessionId },
        )
      ).tools,
    // Nothing on the bridge invalidates a listing while it runs.
    generation: () => 0,
    onFailure: (failure) => {
      // The reason stays at debug: an SDK failure's text carries words the
      // log-based panels count, and the call path reports the backends.
      logger.warn(
        `OpenAPI bridge: audit listing for namespace ${namespaceUuid} did not complete; calls it would describe keep the count-only args_shape`,
      );
      logger.debug("OpenAPI bridge audit listing failure detail:", failure);
    },
  });
  const created = { registry, refresher };
  bridgeAuditSchemas.set(sessionId, created);
  while (bridgeAuditSchemas.size > MAX_BRIDGE_AUDIT_SESSIONS) {
    const oldest = bridgeAuditSchemas.keys().next().value;
    if (oldest === undefined) break;
    bridgeAuditSchemas.delete(oldest);
  }
  return created;
};

/** Test seam: forget every bridge audit snapshot and its listing interval. */
export const resetBridgeAuditSchemasForTesting = (): void => {
  bridgeAuditSchemas.clear();
};

// Original Call Tool Handler (adapted from metamcp-proxy.ts)
export const createOriginalCallToolHandler = (): CallToolHandler => {
  return async (request, context) => {
    // `name` is the caller-controlled tool name (a URL-decoded path segment on
    // the OpenAPI path). Every log line and thrown message below runs it
    // through JSON.stringify so an embedded CR/LF cannot forge log lines, the
    // same discipline as the mcp-proxy connection log.
    const { name, arguments: args } = request.params;

    // Extract the original tool name by removing the server prefix
    const firstDoubleUnderscoreIndex = name.indexOf("__");
    if (firstDoubleUnderscoreIndex === -1) {
      throw new Error(`Invalid tool name format: ${JSON.stringify(name)}`);
    }

    const serverPrefix = name.substring(0, firstDoubleUnderscoreIndex);
    const originalToolName = name.substring(firstDoubleUnderscoreIndex + 2);
    const { allowedToolServerUuids } = context as ToolFilterCallContext;
    const isAllowedServer = (uuid: string): boolean =>
      !allowedToolServerUuids || allowedToolServerUuids.includes(uuid);

    // Resolve the server from the tool's prefix, touching only the servers
    // whose name matches it. The bridge keeps no routing map across calls (a
    // handler is built per request) and routes by prefix without listing, as
    // it always has; what it shares with metamcp-proxy.ts is the candidate
    // choice, the fallbacks and the honest "backend unavailable" answer for a
    // mounted server it could not reach. See tool-call-routing.ts.
    const serverParams = await getMcpServers(context.namespaceUuid);
    const route = await routeUnmappedToolCall({
      namespaceUuid: context.namespaceUuid,
      sessionId: context.sessionId,
      toolName: name,
      serverPrefix,
      originalToolName,
      serverParams,
      isAllowedServer,
      toolPolicy: (context as ToolFilterCallContext).toolPolicy,
      includeInactiveServers: false,
      unknownToolMessage: `Unknown tool: ${JSON.stringify(name)}`,
      pool: mcpServerPool,
      logPrefix: "OpenAPI bridge: ",
      probe: async (session, candidate) => {
        if (!session.client.getServerCapabilities()?.tools) {
          return { kind: "absent" };
        }
        // The configured name already matched the prefix; this is the final
        // gate for a server stored with no name.
        const serverName =
          candidate.params.name ||
          session.client.getServerVersion()?.name ||
          "";
        return sanitizeName(serverName) === serverPrefix
          ? { kind: "found", session }
          : { kind: "absent" };
      },
    });

    const targetSession: ConnectedClient = route.session;
    const targetServerUuid = route.serverUuid;

    // Get configurable timeout values to bypass MCP SDK default enforcement
    const requestOptions = await readOpenApiRequestOptions("Tool-call");

    // Used only to send the backend a cancel when the total cap rejects the
    // call (the SDK sends none). The HTTP request is deliberately NOT linked
    // to it: a dropped HTTP connection is not an intentional cancel, the SDK
    // does not abort a handler on a disconnect, and stopping a write midway
    // on a network blip is worse than letting it finish.
    const abortController = new AbortController();
    const cancelOn = cancelPassthroughEnabled();

    const mcpRequestOptions: RequestOptions = {
      ...requestOptions,
      signal: abortController.signal,
    };
    // The bridge answers one JSON body, so there is nobody to relay progress
    // to. The one reset flag must still behave as it does on the MCP surface,
    // and the SDK arms it only through a registered handler.
    if (
      mcpRequestOptions.resetTimeoutOnProgress &&
      progressPassthroughEnabled()
    ) {
      mcpRequestOptions.onprogress = NOOP_PROGRESS;
    }

    const callOnce = async (session: ConnectedClient) => {
      try {
        return await session.client.request(
          {
            method: "tools/call",
            params: {
              name: originalToolName,
              arguments: args || {},
              _meta: {
                progressToken: request.params._meta?.progressToken,
              },
            },
          },
          CompatibilityCallToolResultSchema,
          mcpRequestOptions,
        );
      } catch (error) {
        if (cancelOn) cancelAfterTotalTimeout(error, abortController);
        noteToolCallSendFailure(error);
        throw error;
      }
    };

    try {
      return (await callOnce(targetSession)) as CallToolResult;
    } catch (error) {
      // Regression — the OpenAPI bridge had its own fork of
      // the tools/call handler that pre-dated PR #13/#15/#16's recovery
      // wiring in `metamcp-proxy.ts`. Any OpenAPI consumer
      // (registry-sync worker, external integration) hit this handler
      // and got bare `Error POSTing ... HTTP 404 ... Session not found`
      // pass-through with zero invalidation. Mirror the
      // Streamable-HTTP path's recovery cascade here: detect the
      // session-lost / transport-lost envelope, invalidate the pooled
      // ConnectedClient (PR #16 makes this cascade across every
      // session's slot for the same serverUuid), re-acquire a fresh
      // session via the pool, retry once. Logs are tagged "OpenAPI
      // bridge" so operators can split this recovery from the
      // Streamable-HTTP one when investigating.
      //
      // The retry is gated on isToolCallReplaySafeError, NOT the
      // isRecoverableBackendError the tools/list path above uses: a
      // tools/call is replayed only when the failure proves the backend
      // never ran it (HTTP 404 "Session not found", or a transport closed
      // before the send). A timeout, a mid-call drop or a 5xx surfaces
      // with no replay, because the backend may already have executed a
      // non-idempotent tool and a second send runs it twice. Found while
      // investigating the 2026-09-30 client-side duplicate; same rule as
      // metamcp-proxy.ts.
      if (!isToolCallReplaySafeError(error)) {
        logger.error(
          `Error calling tool ${JSON.stringify(name)} through ${
            targetSession.client.getServerVersion()?.name || "unknown"
          }:`,
          backendErrorForLogging(error),
        );
        throw error;
      }

      logger.warn(
        `OpenAPI bridge: backend connection lost for server ${targetServerUuid} on tool ${JSON.stringify(name)}; recovering the session and retrying once. (envelope: ${
          error instanceof Error ? error.message : String(error)
        })`,
      );

      // One recovery per failed client across every concurrent bridge call
      // on this session id, and no invalidation when the client was already
      // retired by another recovery (session-recovery.ts), as in
      // metamcp-proxy.ts.
      const failedClient = targetSession;
      const freshSession = await recoverFailedSession({
        pool: mcpServerPool,
        recoveries: recoveriesFor(context.sessionId),
        sessionId: context.sessionId,
        serverUuid: targetServerUuid,
        failedClient,
        reacquire: async () => {
          const serverParamsAfter = await getMcpServers(context.namespaceUuid);
          const paramsForServer = serverParamsAfter[targetServerUuid];
          if (!paramsForServer) {
            throw new Error(
              `Cannot re-initialize OpenAPI session: server ${targetServerUuid} no longer present in namespace ${context.namespaceUuid}`,
            );
          }
          return await mcpServerPool.getSession(
            context.sessionId,
            targetServerUuid,
            paramsForServer,
            context.namespaceUuid,
          );
        },
      });
      if (!freshSession) {
        throw new Error(
          `OpenAPI bridge: failed to re-initialize session for server ${targetServerUuid} after backend session loss`,
        );
      }
      try {
        return (await callOnce(freshSession)) as CallToolResult;
      } catch (retryError) {
        logger.error(
          `OpenAPI bridge: error calling tool ${JSON.stringify(name)} through ${
            freshSession.client.getServerVersion()?.name || "unknown"
          } after session re-initialize:`,
          backendErrorForLogging(retryError),
        );
        throw retryError;
      }
    }
  };
};

// Helper function to create middleware-enabled handlers
export const createMiddlewareEnabledHandlers = (
  sessionId: string,
  namespaceUuid: string,
  clientName?: string,
  caller?: CallerContext,
) => {
  // Create the handler context. OpenAPI is stateless (one deterministic
  // sessionId per namespace shared across consumers), so the calling
  // consumer's identity rides the per-call context here rather than the
  // session registry — no cross-consumer race.
  //
  // The authoritative carrier is the request-scoped store, which
  // `executeToolWithMiddleware` enters around the call (`tool-execution.ts`);
  // the auditing middleware and the pooled backend fetch read it there. The
  // binding is also copied onto this context as the fallback the auditing
  // middleware uses outside any scope. This object is built fresh for one
  // call and discarded, so `requestId` and `callerIp` here cannot be
  // overwritten by a concurrent request on the same shared
  // `openapi_<namespace>` session id either.
  const handlerContext: MetaMCPHandlerContext = {
    namespaceUuid,
    sessionId,
    ...caller,
    // Last, so the explicitly-passed label always wins over anything a future
    // `CallerContext` field of the same name could carry.
    clientName,
  };

  // Create original handlers
  const originalListToolsHandler = createOriginalListToolsHandler();
  const originalCallToolHandler = createOriginalCallToolHandler();
  const auditSchemas = bridgeAuditSchemasFor(sessionId, namespaceUuid);

  // Compose middleware with handlers
  const listToolsWithMiddleware = compose(
    createStripTitlesListToolsMiddleware(),
    createFilterListToolsMiddleware({ cacheEnabled: true }),
    // Add more middleware here as needed
    // createLoggingMiddleware(),
    // createRateLimitingMiddleware(),
  )(originalListToolsHandler);

  const callToolWithMiddleware = compose(
    // Outermost, matching the Streamable-HTTP chain in metamcp-proxy: records
    // every call — including the ones the filter middleware below denies — to
    // the Live Logs store and to tool_call_audit.
    //
    // This chain ran WITHOUT it until now, so every tool call made through the
    // OpenAPI bridge executed with no audit row at all. The gap was invisible
    // from the table: the rows the other path writes look the same, so the
    // absence read as "these consumers were quiet" rather than "these
    // consumers are not recorded". Both entry points reach the same backend
    // servers with the same credentials, so both have to be recorded the same
    // way for retention on this table to mean anything.
    //
    // A name the bridge holds no schema for is shaped after the call from the
    // bridge's own listing (bridgeAuditSchemasFor); the call is untouched.
    createAuditingMiddleware(
      (name) => auditSchemas.registry.get(name),
      (name) => auditSchemas.refresher.resolve(name),
    ),
    // Second, outside the filter, as in the Streamable-HTTP chain: a call that
    // already failed as an unknown tool gets the retired-tool map's answer.
    // The bridge routes by server prefix only, so a retired name on a live
    // server reaches the backend and comes back as an isError "Unknown tool";
    // this turns that into a redirect (surfaced as the bridge's usual 403 body).
    createRetiredToolMiddleware(),
    createFilterCallToolMiddleware({
      cacheEnabled: true,
      customErrorMessage: (toolName, reason) =>
        `Access denied to tool "${toolName}": ${reason}`,
    }),
    // Innermost: added text on the gateway's own -32001 timeout (the outcome is
    // unknown, read the target's state before retrying), same code and data. The bridge
    // maps a thrown error to a 500 whose message carries it.
    createTimeoutHintMiddleware(),
    // Add more middleware here as needed
    // createAuthorizationMiddleware(),
  )(originalCallToolHandler);

  return {
    handlerContext,
    listToolsWithMiddleware,
    callToolWithMiddleware,
  };
};
