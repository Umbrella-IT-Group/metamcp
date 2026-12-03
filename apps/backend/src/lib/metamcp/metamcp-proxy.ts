import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import {
  CallToolRequestSchema,
  CallToolResult,
  CompatibilityCallToolResultSchema,
  ErrorCode,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListToolsRequest,
  ListToolsRequestSchema,
  ListToolsResult,
  ListToolsResultSchema,
  McpError,
  ReadResourceRequestSchema,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { McpServerErrorStatusEnum, ServerParameters } from "@repo/zod-types";
import { z } from "zod";

import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { mcpServersRepository } from "../../db/repositories/mcp-servers.repo";
import { toolsImplementations } from "../../trpc/tools.impl";
import { configService } from "../config.service";
import { buildM365BrokerErrorResult } from "../m365/broker-error-result";
import { isM365BrokerError } from "../m365/errors";
import {
  CLOSED_BEFORE_ACQUIRE_CAUSE,
  describeListingFailure,
  describeListingLabel,
  ERROR_GATED_CAUSE,
  NO_SESSION_CAUSE,
  SEPARATOR_CAUSE,
} from "./audit-listing-log";
import {
  backendErrorForLogging,
  backendErrorTextForLogging,
  classifyBackendAuthRejection,
  describeBackendAuthRejection,
} from "./backend-auth-rejection";
import { getCallerContext } from "./caller-context-store";
import { toCallerFacingError } from "./caller-facing-error";
import { ConnectedClient } from "./client";
import { resolveColdConnectBrokerFallback } from "./cold-connect-broker-fallback";
import {
  buildServerMetadata,
  effectivePresentation,
  type SessionPresentation,
  withoutOutputSchema,
} from "./endpoint-presentation";
import {
  getMcpServers,
  getNamespaceListingServers,
  type NamespaceListingServers,
} from "./fetch-metamcp";
import { GATEWAY_CAPABILITIES } from "./gateway-capabilities";
import {
  LEAN_CATALOG_TTL_MS,
  LeanCatalog,
  leanMetaTools,
} from "./lean-listing";
import { createLeanPrelude } from "./lean-prelude";
import {
  RecoverySessionPool,
  requestWithSessionRecovery,
} from "./list-handler-recovery";
import { metamcpLogStore } from "./log-store";
import { mcpServerPool } from "./mcp-server-pool";
import { createAuditingMiddleware } from "./metamcp-middleware/auditing.functional";
import {
  type ClassifiedCallContext,
  classifiedTargetDecision,
  type ClassifiedTargetEnvironment,
  classifiedTargetRefusal,
  createClassifiedTargetMiddleware,
  type ReverifyBudget,
} from "./metamcp-middleware/classified-target.functional";
import {
  createFilterCallToolMiddleware,
  createFilterListToolsMiddleware,
  type ToolFilterCallContext,
} from "./metamcp-middleware/filter-tools.functional";
import {
  CallToolHandler,
  compose,
  ListToolsHandler,
  MetaMCPHandlerContext,
} from "./metamcp-middleware/functional-middleware";
import { createRetiredToolMiddleware } from "./metamcp-middleware/retired-tool.functional";
import { createTimeoutHintMiddleware } from "./metamcp-middleware/timeout-hint.functional";
import {
  createToolOverridesCallToolMiddleware,
  createToolOverridesListToolsMiddleware,
  type ListingOriginsContext,
  onOverrideCacheCleared,
} from "./metamcp-middleware/tool-overrides.functional";
import { onNamespaceMountChange } from "./namespace-mount-events";
import {
  collectToolsListPages,
  flattenToolPages,
  reportToolsListTruncation,
  type ToolsListStop,
} from "./paginate-tools-list";
import {
  isRecoverableBackendError,
  isToolCallReplaySafeError,
} from "./session-error";
import { recoverFailedSession, SessionRecoveries } from "./session-recovery";
import {
  AuditSchemaRefresher,
  ToolArgSchemaRegistry,
  unambiguousAuditTools,
} from "./tool-arg-keys";
import { ToolCallCancelledError } from "./tool-call-cancelled";
import {
  cancelAfterTotalTimeout,
  cancelPassthroughEnabled,
  getToolCallExtra,
  linkCallerSignal,
  NOOP_PROGRESS,
  progressPassthroughEnabled,
  runWithToolCallExtra,
} from "./tool-call-extra";
import {
  PrefixCandidate,
  ProbeOutcome,
  routeUnmappedToolCall,
} from "./tool-call-routing";
import {
  parseToolName,
  registerToolRoute,
  ToolRouteOwner,
} from "./tool-name-parser";
import { sortToolsByName } from "./tool-order";
import { createProgressRelay } from "./tool-progress-relay";
import {
  renotifyMaxRounds,
  toolsListRenotifyEnabled,
  toolsListRenotifyWatch,
} from "./tools-list-renotify";
import { toolsSyncCache } from "./tools-sync-cache";
import { sanitizeName } from "./utils";

/**
 * Marks a listing this proxy runs for its own audit (tool-arg-keys.ts,
 * AuditSchemaRefresher) rather than for its client. It rides the handler
 * context, which both list middleware pass through unchanged, so the audit
 * listing runs the very chain the client's tools/list runs and gets the same
 * names and schemas. A module-private symbol: nothing outside this file can set
 * it. Such a listing never changes what the client receives: no route is
 * written, no list_changed subscriber attached (a client that never listed
 * would otherwise start getting notifications), no owed re-notify settled, no
 * cold-start warmup or error-gate reset, and no backend session acquired once
 * the proxy is closed. A name two servers expose stays a duplicate, so the
 * registry treats it as unknown instead of guessing which one routes.
 */
const AUDIT_LISTING: unique symbol = Symbol("auditListing");
type ListingContext = MetaMCPHandlerContext & { [AUDIT_LISTING]?: true };

/**
 * The message prompts/get and resources/read are refused with (Method not
 * found). Constant, so the answer never echoes a prompt name or resource URI
 * from the request. See the prompts and resources handlers in createServer.
 */
export const GATEWAY_SERVES_TOOLS_ONLY =
  "This gateway serves tools only; prompts and resources are not available.";

export const createServer = async (
  namespaceUuid: string,
  sessionId: string,
  includeInactiveServers: boolean = false,
  // What this session presents beyond the defaults (title, instructions,
  // output-schema trim), resolved by the router at initialize from the
  // endpoint's settings, or restored from the session's pin on lazy recovery.
  // Omitted for every session that has none, which is then served exactly as
  // before this parameter existed.
  presentationInput?: SessionPresentation,
) => {
  // Applied again here although the router already applied it: every path into
  // this function, the admin Inspector and tests included, is then subject to
  // the MCP_ENDPOINT_PRESENTATION kill switch. Applying it twice is harmless.
  const presentation = effectivePresentation(presentationInput);
  // A lean session lists four meta tools instead of the catalog (lean-
  // listing.ts). The trim is moot there: lean listings carry no output schemas
  // and `describe_tool` returns one only on request.
  const lean = presentation?.toolListing === "lean";
  const omitOutputSchemas = presentation?.omitOutputSchemas === true && !lean;
  // Declared up front, before any handler or listener that reads them, so no
  // later-running closure can reach them before they exist.
  let leanCatalog: LeanCatalog | undefined;
  // Stops the lean snapshot hearing of override changes (set once the catalog
  // exists, cleared when the session closes).
  let stopOverrideChangeListener: (() => void) | undefined;
  // How many servers the last client-facing listing could not reach, for the
  // lean search's `unavailable_server_count`. A count and never names: a
  // server the policy hides from this caller can fail too.
  let lastListingUnavailableCount = 0;
  const toolToClient: Record<string, ConnectedClient> = {};
  const toolToServerUuid: Record<string, string> = {};
  // Which server first claimed each fully-qualified tool name, so a second
  // server that sanitizes to the same prefix and exposes the same tool name is
  // detected as a collision rather than silently overwriting the route. See
  // the collision guard at namespace assembly below.
  const toolNameOwner = new Map<string, ToolRouteOwner>();

  // Helper function to detect if a server is the same instance
  const isSameServerInstance = (
    params: { name?: string; url?: string | null },
    _serverUuid: string,
  ): boolean => {
    // Check if server name is exactly the same as our current server instance
    // This prevents exact recursive calls to the same server
    if (params.name === `metamcp-unified-${namespaceUuid}`) {
      return true;
    }

    return false;
  };

  // serverInfo and instructions go in through the constructor because it is
  // the only clean carrier: the SDK reads `instructions` once, there, and
  // keeps serverInfo as given. For a session with no presentation this is
  // argument for argument the call this function always made: `name` is the
  // same string (it never varies, the self-reference checks below compare it)
  // and neither a `title` key nor `instructions` is present.
  const metadata = buildServerMetadata(namespaceUuid, presentation);
  const server = new Server(metadata.serverInfo, {
    // Capabilities live in `gateway-capabilities.ts` as a single
    // source of truth — the same object is hashed into
    // `GATEWAY_CAPABILITY_HASH` (PR #23) and stamped onto every
    // persisted session row, so lazy-recovery can refuse only when
    // the advertised set actually changed across a restart. Mutate
    // the constant, not this declaration. Presentation never touches it:
    // neither a title nor instructions is a capability, so the hash, and
    // with it every persisted session's recoverability, is unchanged.
    capabilities: GATEWAY_CAPABILITIES,
    ...(metadata.instructions !== undefined
      ? { instructions: metadata.instructions }
      : {}),
  });

  // Subscribers we've registered on backend `ConnectedClient`s for this
  // upstream `Server`. We track them so the `server.onclose` hook below
  // can detach them — the `ConnectedClient` outlives this `Server` (it's
  // pooled), so leaving subscribers attached would leak fan-out targets
  // pointing at a closed proxy server.
  const registeredSubscriptions = new Set<{
    client: ConnectedClient;
    subscriber: () => Promise<void>;
  }>();

  /**
   * Attach a subscriber to the backend client that:
   *   1. Invalidates the tools-sync cache for this server so the next
   *      `tools/list` re-syncs to DB.
   *   2. Emits `notifications/tools/list_changed` upstream.
   *
   * Idempotent: the `ConnectedClient.listChangedSubscribers` field is a
   * `Set`, but each `createServer` call gets its own subscriber closure
   * (different `server` instance), so we de-dupe per upstream-server by
   * tracking subscribers we've already attached for this proxy server.
   */
  const registerListChangedSubscriber = (
    session: ConnectedClient,
    mcpServerUuid: string,
  ): void => {
    // De-dupe: don't attach a second subscriber to the same client from
    // this same upstream `Server` instance. (Different upstream Servers
    // legitimately each get their own subscriber.)
    for (const entry of registeredSubscriptions) {
      if (entry.client === session) {
        return;
      }
    }

    const subscriber = (): Promise<void> => emitToolListChanged(mcpServerUuid);

    session.listChangedSubscribers.add(subscriber);
    registeredSubscriptions.add({ client: session, subscriber });
  };

  /**
   * Tell this session's client that `mcpServerUuid`'s tools changed: drop the
   * server's tools-sync hash and the audit snapshot, then send
   * `notifications/tools/list_changed` upstream. Used by the backend
   * subscriber above and by the tools/list re-notify below. Never throws.
   */
  const emitToolListChanged = async (mcpServerUuid: string): Promise<void> => {
    toolsSyncCache.clear(mcpServerUuid);
    // A changed backend surface invalidates the audit snapshot immediately;
    // stale names must not remain verified until the consumer lists again.
    toolSchemaGeneration += 1;
    toolArgSchemas.replace([]);
    // The next search must see the change, not a snapshot taken before it.
    leanCatalog?.invalidate();
    // A lean session's advertised tool list cannot change: it is always the
    // same four meta tools, so a re-list would return the same four and the
    // notification would only cost the client a round trip. What changed is
    // visible to the next search, which re-lists because the snapshot was just
    // dropped. `tools.listChanged` stays advertised (gateway-capabilities.ts):
    // it is part of the capability hash that lazy recovery compares.
    if (lean) return;
    try {
      await server.notification({
        method: "notifications/tools/list_changed",
        params: {},
      });
    } catch (notifyError) {
      logger.warn(
        `Failed to forward tools/list_changed upstream for server ${mcpServerUuid}:`,
        notifyError,
      );
    }
  };

  // Servers this session's last tools/list left out because they could not
  // be reached, each with the cancel function of its re-notify watch. The
  // session is owed one list_changed per server once it answers again, so a
  // client that re-listed into a backend restart (and replaced its tool set
  // with the reduced listing) gets those tools back without reconnecting.
  // See tools-list-renotify.ts for the defect and the probe.
  const owedServers = new Map<string, () => void>();
  // How many times each server was re-notified and then failed this
  // session's re-list again. Starts that server's next watch further along
  // the backoff, so a flapping backend cannot drive a re-list every two
  // seconds, and, at `renotifyMaxRounds()`, stops the session arming another
  // (the backoff alone bounds the probe cadence, not the number of rounds).
  // Cleared by a listing that reaches the server, or when the server leaves
  // the namespace.
  const renotifyRounds = new Map<string, number>();
  // Servers whose cap was reached and already logged for this session, so
  // the WARN is once per (session, server) until the count is reset.
  const renotifyCapLogged = new Set<string>();
  let proxyClosed = false;

  // Does an owed server answer for a listing again? Not while its error gate
  // is set: the listing would leave it out again, so telling the session to
  // re-list would only earn it another error. The gate is checked first, so
  // a gated server is not sent a request at all (and the pool's connect path
  // refuses a gated server anyway). It is reset by the pool's half-open
  // probe or by an operator; the probe after that decides.
  const probeOwedServer = async (
    params: ServerParameters,
  ): Promise<boolean> => {
    // The pool's isServerInErrorState returns false on a failed read. That
    // cannot establish that the gate is clear: an existing pooled client
    // could answer and discharge this watch while the backend stays gated.
    // Let a read failure reach the watch's retry path, and require a current
    // row with NONE before any backend request (a deleted server is not up).
    const current = await mcpServersRepository.findByUuid(params.uuid);
    return (
      current?.error_status === McpServerErrorStatusEnum.enum.NONE &&
      (await mcpServerPool.probeServerTools(params, namespaceUuid))
    );
  };

  const onOwedServerAnswers = (mcpServerUuid: string, serverName: string) => {
    if (proxyClosed || !owedServers.delete(mcpServerUuid)) return;
    renotifyRounds.set(
      mcpServerUuid,
      (renotifyRounds.get(mcpServerUuid) ?? 0) + 1,
    );
    logger.info(
      `tools/list re-notify: server ${serverName} (${mcpServerUuid}) answers tools/list again; sending notifications/tools/list_changed to session ${sessionId}`,
    );
    void emitToolListChanged(mcpServerUuid);
  };

  /**
   * After a listing: settle what this session is owed. A server the listing
   * reached, or that left the namespace, is owed nothing; a server it could
   * not reach gets a watch (one per server, kept until it answers or the
   * session closes). `mountedServerUuids` includes the error-gated servers:
   * a gated server is still mounted, so its watch must not be cancelled as
   * if it had left.
   */
  const settleOwedServers = (
    mountedServerUuids: ReadonlySet<string>,
    settledServerUuids: ReadonlySet<string>,
    unreachableServers: ReadonlyMap<string, ServerParameters>,
  ): void => {
    for (const [mcpServerUuid, cancel] of owedServers) {
      if (
        settledServerUuids.has(mcpServerUuid) ||
        !mountedServerUuids.has(mcpServerUuid)
      ) {
        cancel();
        owedServers.delete(mcpServerUuid);
      }
    }
    for (const mcpServerUuid of settledServerUuids) {
      renotifyRounds.delete(mcpServerUuid);
      renotifyCapLogged.delete(mcpServerUuid);
    }
    // A server that left the namespace is a new server if it returns.
    for (const mcpServerUuid of Array.from(renotifyRounds.keys())) {
      if (!mountedServerUuids.has(mcpServerUuid)) {
        renotifyRounds.delete(mcpServerUuid);
        renotifyCapLogged.delete(mcpServerUuid);
      }
    }
    // Not for a lean session: it would never send the notification, so a watch
    // would only cost backend probes and make the cap warning claim
    // notifications that were never sent. Everything above still runs.
    if (proxyClosed || lean || !toolsListRenotifyEnabled()) return;
    for (const [mcpServerUuid, params] of unreachableServers) {
      if (owedServers.has(mcpServerUuid)) continue;
      const serverName = params.name || mcpServerUuid;
      const rounds = renotifyRounds.get(mcpServerUuid) ?? 0;
      const maxRounds = renotifyMaxRounds();
      if (rounds >= maxRounds) {
        // This session was told `rounds` times and each time re-listed into
        // a failure: more notifications would only repeat that. It keeps the
        // reduced listing it has. Said once per (session, server).
        if (!renotifyCapLogged.has(mcpServerUuid)) {
          renotifyCapLogged.add(mcpServerUuid);
          logger.warn(
            `tools/list re-notify: session ${sessionId} stopped re-notifying server ${serverName} (${mcpServerUuid}) after ${rounds} rounds that each re-listed into a failure; it keeps the reduced listing until it reconnects or a listing reaches the server`,
          );
        }
        continue;
      }
      const cancel = toolsListRenotifyWatch.watch(
        mcpServerUuid,
        () => probeOwedServer(params),
        () => onOwedServerAnswers(mcpServerUuid, serverName),
        rounds,
      );
      owedServers.set(mcpServerUuid, cancel);
      logger.info(
        `tools/list re-notify: session ${sessionId} is owed notifications/tools/list_changed for server ${serverName} (${mcpServerUuid}), which this listing left out`,
      );
    }
  };

  const stopOwedServerWatches = (): void => {
    proxyClosed = true;
    for (const cancel of owedServers.values()) cancel();
    owedServers.clear();
    renotifyRounds.clear();
    renotifyCapLogged.clear();
  };

  // Detach all subscribers when this upstream Server closes — otherwise
  // they outlive the proxy server (the backend ConnectedClient is pooled
  // and keeps the subscriber set alive). The `Server` exposes `onclose`
  // from the underlying `Protocol`; we install our hook here. The owed
  // re-notify watches stop with it: there is no client left to tell.
  server.onclose = () => {
    for (const { client, subscriber } of registeredSubscriptions) {
      client.listChangedSubscribers.delete(subscriber);
    }
    registeredSubscriptions.clear();
    stopOwedServerWatches();
    stopMountChangeListener();
    stopOverrideChangeListener?.();
  };

  /**
   * A server's mount status changed in this namespace (namespace-mount-events
   * .ts). Drop every route this session holds to that server and tell the
   * client to re-list. The per-call filter already refuses an INACTIVE mount
   * (namespace-server-lookup.ts), so this is not what enforces the change; it
   * keeps the session from holding a route to a disabled mount and its client
   * from offering tools that are now refused. The pooled backend client is
   * left alone: another namespace may still mount the server ACTIVE.
   * A proxy with no connected client (an idle or OpenAPI instance) has no one
   * to notify, so it only drops its routes.
   */
  const stopMountChangeListener = onNamespaceMountChange(
    namespaceUuid,
    (mcpServerUuid) => {
      for (const [toolName, routedUuid] of Object.entries(toolToServerUuid)) {
        if (routedUuid === mcpServerUuid) {
          delete toolToServerUuid[toolName];
          delete toolToClient[toolName];
        }
      }
      for (const [toolName, owner] of toolNameOwner) {
        if (owner.uuid === mcpServerUuid) toolNameOwner.delete(toolName);
      }
      if (!proxyClosed && server.transport !== undefined) {
        void emitToolListChanged(mcpServerUuid);
      }
    },
  );

  // Create the handler context
  const handlerContext: MetaMCPHandlerContext = {
    namespaceUuid,
    sessionId,
  };
  const toolArgSchemas = new ToolArgSchemaRegistry();
  let toolSchemaGeneration = 0;

  // The pool an audit listing uses: it acquires nothing for a closed proxy.
  // Checked synchronously right before each acquisition, and the pool
  // detaches a session synchronously when cleanup starts, so a listing still
  // running when the session ends cannot re-create pooled backend sessions
  // under the dead session id. Re-running cleanup afterwards instead would be
  // unsafe: lazy recovery can rebuild a session with the same id.
  const auditListingPool: Pick<RecoverySessionPool, "getSession"> = {
    getSession: async (sid, serverUuid, params, ns) =>
      proxyClosed
        ? undefined
        : mcpServerPool.getSession(sid, serverUuid, params, ns),
  };

  // Original List Tools Handler
  const originalListToolsHandler: ListToolsHandler = async (
    request,
    context,
  ) => {
    // See AUDIT_LISTING: same chain, none of the client-facing side effects.
    const audit = (context as ListingContext)[AUDIT_LISTING] === true;
    const pool = audit ? auditListingPool : mcpServerPool;
    // An audit listing's cause for each server it could not list, one INFO
    // line each (audit-listing-log.ts). The WARN below names the servers and
    // keeps the count-only args_shape; this says why. The cause is a function
    // so a client-facing listing, which discards it, never builds it.
    const noteAuditSkip = (server: string, cause: () => string) => {
      if (audit) {
        logger.info(
          `Audit listing for session ${describeListingLabel(sessionId)} in namespace ${describeListingLabel(namespaceUuid)} did not list server ${describeListingLabel(server)}: ${cause()}`,
        );
      }
    };
    // The session's state when the line is written, never the cause: a failure
    // can come first and the close after it, and a one-shot client closes its
    // session right after its call, so the #233 re-measure needs to see the
    // state apart from what the pool or the backend said.
    const closedNote = () =>
      proxyClosed ? " (the session was closed when this was logged)" : "";
    logger.debug(
      "[DEBUG-TOOLS] 🔍 tools/list called for namespace:",
      namespaceUuid,
    );
    const startTime = performance.now();
    // Not getMcpServers: it hides an error-gated server and answers {} when
    // the read fails, and this listing read either as "the namespace mounts
    // nothing", a successful empty answer that also cancelled the session's
    // owed re-notifies. A failed read is a retryable error here, thrown
    // before anything below prunes routes or settles what is owed.
    let listing: NamespaceListingServers;
    try {
      listing = await getNamespaceListingServers(
        context.namespaceUuid,
        includeInactiveServers,
      );
    } catch (error) {
      if (!audit) {
        logger.error(
          `tools/list could not read the servers of namespace ${namespaceUuid}; answering a retryable error, not an empty list:`,
          describeDbError(error),
        );
      }
      throw new McpError(
        ErrorCode.InternalError,
        "tools/list could not read this namespace's servers: no tools were listed, which is not the same as an empty tool list. Retry shortly.",
        {
          code: "backend_unavailable",
          reason: "namespace_lookup_failed",
          servers: [],
          retryable: true,
        },
      );
    }
    // The routable servers, the same set getMcpServers answers: the only ones
    // this listing connects to, warms or keeps routes for.
    const serverParams = listing.routable;
    const auditServerPrefixes = new Map<string, string | undefined>();
    if (audit) {
      for (const [uuid, params] of Object.entries({
        ...listing.errorGated,
        ...serverParams,
      })) {
        auditServerPrefixes.set(
          uuid,
          params.name ? sanitizeName(params.name) : undefined,
        );
      }
    }
    // A live proxy outlasts namespace edits. Drop removed owners before the
    // collision guard so a same-named replacement can list its own tools.
    // Routing state belongs to client listings; an audit listing leaves it.
    if (!audit) {
      for (const [toolName, owner] of toolNameOwner) {
        if (!serverParams[owner.uuid]) {
          toolNameOwner.delete(toolName);
          delete toolToClient[toolName];
          delete toolToServerUuid[toolName];
        }
      }
    }
    // Each server's tools, filed under its uuid when ITS listing finishes. The
    // flat list is built from this in mount order after the fan-out, never
    // appended in completion order (issue #278: that made the aggregated
    // listing a different byte string on every call).
    const toolsByServer = new Map<string, Tool[]>();

    // Servers that should have contributed but didn't — used for the
    // degraded-response tripwire after the fan-out completes. A failure
    // here must be LOUD: a swallowed failure returns a "successful"
    // 0-tool namespace and nobody notices until a human runs
    // `docker restart metamcp` (the zero-tool outage).
    const failedServers: string[] = [];
    // Per-server outcome by uuid, for the owed re-notify (settleOwedServers).
    // Settled: this listing reached the server (it listed, has no tools, is
    // a self-reference, or has a misconfigured name no reconnect would fix),
    // so nothing about it is owed. Unreachable: no session, or its listing
    // failed after recovery; owed a list_changed once it answers.
    const settledServerUuids = new Set<string>();
    const unreachableServers = new Map<string, ServerParameters>();
    // The unreachable servers that are error-gated, named as such in the error.
    const errorGatedUuids = new Set<string>();

    // Error-gated servers are mounted but never connected to (the pool's
    // connect path refuses them too). They are unreachable for this listing:
    // owed a re-notify, and part of the error when nothing else lists tools.
    // A misconfigured name stays excluded exactly as below, since resetting
    // the gate would not make it listable. An audit listing skips this
    // bookkeeping: it owes nothing and reports no degradation to a client.
    // It still explains the absence (below): a gated server is missing from
    // the listing like any other unlisted one, and its call rows keep the
    // count-only args_shape for the same reason.
    for (const [mcpServerUuid, params] of Object.entries(listing.errorGated)) {
      if (audit) {
        // Same exclusions as the served path below, same one cause line per
        // absent server: none for this proxy's own instance (it is not
        // missing, the routable path skips it silently too), the separator
        // for a name that cannot round-trip (resetting the gate would not
        // fix it), the gate otherwise. Counted in failedServers so the WARN's
        // "could not list N" matches the cause lines. Nothing is owed and
        // nothing is logged at ERROR: no client was served this listing.
        if (!isSameServerInstance(params, mcpServerUuid)) {
          const separator =
            params.name && sanitizeName(params.name).includes("__");
          noteAuditSkip(params.name || mcpServerUuid, () =>
            separator ? SEPARATOR_CAUSE : ERROR_GATED_CAUSE,
          );
          failedServers.push(params.name || mcpServerUuid);
        }
        continue;
      }
      if (isSameServerInstance(params, mcpServerUuid)) {
        settledServerUuids.add(mcpServerUuid);
        continue;
      }
      if (params.name && sanitizeName(params.name).includes("__")) {
        logger.error(
          `Cannot list tools for server ${mcpServerUuid}: name ${JSON.stringify(params.name)} contains the tool-name separator`,
        );
        failedServers.push(params.name);
        settledServerUuids.add(mcpServerUuid);
        continue;
      }
      logger.error(
        `tools/list: server ${params.name || mcpServerUuid} is error-gated; excluded from namespace response until its error state is reset`,
      );
      failedServers.push(params.name || mcpServerUuid);
      unreachableServers.set(mcpServerUuid, params);
      errorGatedUuids.add(mcpServerUuid);
    }

    // Track visited servers to detect circular references - reset on each call
    const visitedServers = new Set<string>();

    // We'll filter servers during processing after getting sessions to check actual MCP server names
    const allServerEntries = Object.entries(serverParams);

    logger.debug(
      `[DEBUG-TOOLS] 📋 Processing ${allServerEntries.length} servers`,
    );

    // Cold-start warmup: if pool has 0 idle + 0 active sessions but servers
    // exist in DB, trigger a blocking warmup before tools/list responds.
    // This prevents 0-tool responses after idle timeout expires all connections.
    // Not for an audit listing: the warmup resets every server's error gate.
    const poolStatus = audit ? undefined : mcpServerPool.getPoolStatus();
    if (
      poolStatus &&
      poolStatus.idle === 0 &&
      poolStatus.active === 0 &&
      allServerEntries.length > 0
    ) {
      logger.debug(
        `[DEBUG-TOOLS] ⚠️ Cold start: 0 idle, 0 active sessions but ${allServerEntries.length} servers registered. Warming up...`,
      );
      for (const [uuid] of allServerEntries) {
        await mcpServerPool.resetServerErrorState(uuid);
      }
      await mcpServerPool.ensureIdleSessions(serverParams, namespaceUuid);
      const afterStatus = mcpServerPool.getPoolStatus();
      logger.debug(
        `[DEBUG-TOOLS] ✅ Pool warmup complete: ${afterStatus.idle} idle, ${afterStatus.active} active`,
      );
    }

    const listingOutcomes = await Promise.allSettled(
      allServerEntries.map(async ([mcpServerUuid, params]) => {
        logger.debug(
          `[DEBUG-TOOLS] 🔧 Server: ${params.name || mcpServerUuid}`,
        );

        // Skip if we've already visited this server to prevent circular references
        if (visitedServers.has(mcpServerUuid)) {
          logger.debug(
            `[DEBUG-TOOLS] ⏭️  Skipping already visited: ${params.name}`,
          );
          return;
        }
        // A stored separator is a configuration exclusion even while the
        // backend is down. Check it before connecting so retryable recovery
        // is reserved for servers a reconnect can actually make listable.
        if (params.name && sanitizeName(params.name).includes("__")) {
          if (!audit) {
            logger.error(
              `Cannot list tools for server ${mcpServerUuid}: name ${JSON.stringify(params.name)} contains the tool-name separator`,
            );
          }
          noteAuditSkip(params.name, () => SEPARATOR_CAUSE);
          failedServers.push(params.name);
          settledServerUuids.add(mcpServerUuid);
          return;
        }
        // The audit pool checks `proxyClosed` synchronously as it is called
        // (auditListingPool), so this read, with no await before the call,
        // is exactly what it will see: true means it refuses to acquire.
        const closedBeforeAcquire = proxyClosed;
        const session = await pool.getSession(
          context.sessionId,
          mcpServerUuid,
          params,
          namespaceUuid,
        );
        if (!session) {
          // No pooled session and the pool couldn't create one — server is
          // ERROR-gated, connection-capped, or unreachable. Error level, not
          // debug: this server is silently missing from the namespace's
          // tool surface until the pool recovers.
          if (!audit) {
            logger.error(
              `tools/list: no session available for server ${params.name || mcpServerUuid} — excluded from namespace response (error state, connection cap, or backend unreachable)`,
            );
          }
          // "The session had closed" only where that is known: the guarded
          // audit pool refused because the proxy was already closed. Any
          // other empty answer is the pool's own (gated, at its cap,
          // unreachable), and the session state is reported beside it, not
          // as its cause.
          noteAuditSkip(params.name || mcpServerUuid, () =>
            closedBeforeAcquire
              ? CLOSED_BEFORE_ACQUIRE_CAUSE
              : `${NO_SESSION_CAUSE}${closedNote()}`,
          );
          failedServers.push(params.name || mcpServerUuid);
          unreachableServers.set(mcpServerUuid, params);
          return;
        }

        // Attach our `list_changed` fan-out subscriber on every
        // `getSession`. Idempotent via the per-upstream-Server dedupe
        // check inside the helper. Catches:
        //   - First contact with this backend (no subscriber yet).
        //   - Backend restart cycle: pool invalidation hands us a fresh
        //     ConnectedClient whose subscriber set is empty.
        // Not for an audit listing: a client that never listed would start
        // receiving list_changed for servers it never used.
        if (!audit) registerListChangedSubscriber(session, mcpServerUuid);
        settledServerUuids.add(mcpServerUuid);

        // Now check for self-referencing using the actual MCP server name
        const serverVersion = session.client.getServerVersion();
        const actualServerName = serverVersion?.name || params.name || "";
        const ourServerName = `metamcp-unified-${namespaceUuid}`;

        if (actualServerName === ourServerName) {
          logger.info(
            `Skipping self-referencing MetaMCP server: "${actualServerName}"`,
          );
          return;
        }

        // Check basic self-reference patterns
        if (isSameServerInstance(params, mcpServerUuid)) {
          return;
        }

        // Mark this server as visited
        visitedServers.add(mcpServerUuid);

        const capabilities = session.client.getServerCapabilities();
        if (!capabilities?.tools) return;

        // Use name assigned by user, fallback to name from server
        const serverName =
          params.name || session.client.getServerVersion()?.name || "";
        if (audit) {
          auditServerPrefixes.set(mcpServerUuid, sanitizeName(serverName));
        }

        // The first '__' separates the server from the backend tool. A stored
        // server name containing it cannot round-trip and could borrow an
        // ACTIVE row on the parent prefix while listing an unreviewed tool.
        if (sanitizeName(serverName).includes("__")) {
          if (!audit) {
            logger.error(
              `Cannot list tools for server ${mcpServerUuid}: name ${JSON.stringify(serverName)} contains the tool-name separator`,
            );
          }
          noteAuditSkip(serverName || mcpServerUuid, () => SEPARATOR_CAUSE);
          failedServers.push(serverName || mcpServerUuid);
          return;
        }

        try {
          const toolFetchStart = performance.now();

          // Paginated tool discovery: every page, through the one guarded
          // loop (paginate-tools-list.ts). A backend that repeats a cursor or
          // never ends its listing stops it early with `stopped` set.
          const fetchAllToolPages = async (
            active: ConnectedClient,
          ): Promise<{
            tools: Tool[];
            stopped?: ToolsListStop;
            pages: number;
          }> => {
            const collected = await collectToolsListPages(
              (cursor): Promise<z.infer<typeof ListToolsResultSchema>> =>
                active.client.request(
                  {
                    method: "tools/list",
                    params: {
                      cursor: cursor,
                      _meta: request.params?._meta,
                    },
                  },
                  ListToolsResultSchema,
                ),
            );
            return {
              tools: flattenToolPages(collected),
              stopped: collected.stopped,
              pages: collected.pages.length,
            };
          };

          // Invalidate-and-retry-once on session-lost / transport-lost —
          // the same cascade tools/call has had since PR #13/#16. Without
          // it a dead pooled session is never evicted from here and the
          // namespace serves 0 tools as "success" until a manual restart.
          let activeSession = session;
          const fetched = audit
            ? // A background audit must not retire pooled connections or
              // notify other clients. A late failure may belong to an old
              // session after a live call has already recovered its backend.
              // Leave recovery to client-facing paths and keep counts here.
              await fetchAllToolPages(session)
            : await requestWithSessionRecovery({
                pool: mcpServerPool,
                sessionId: context.sessionId,
                serverUuid: mcpServerUuid,
                params,
                namespaceUuid,
                operation: "tools/list",
                serverName,
                session,
                attempt: fetchAllToolPages,
                onFreshSession: (fresh) => {
                  registerListChangedSubscriber(fresh, mcpServerUuid);
                  activeSession = fresh;
                },
              });
          const allServerTools = fetched.tools;
          // A truncated listing is served (the tools gathered are real) but
          // never written to the catalog, below. The audit listing is this
          // proxy's own background pass and reports nothing to anyone.
          const listingTruncated = fetched.stopped !== undefined;
          if (!audit && fetched.stopped) {
            reportToolsListTruncation({
              serverName,
              serverUuid: mcpServerUuid,
              stopped: fetched.stopped,
              pages: fetched.pages,
              scope: "tools/list",
            });
          }

          logger.debug(
            `[DEBUG-TOOLS] ⏱️  Fetched ${allServerTools.length} tools from ${serverName} in ${(performance.now() - toolFetchStart).toFixed(2)}ms`,
          );

          // Save original tools to database (before middleware processing)
          // This ensures we only save the actual tool names, not override names
          // These are raw backend names. A namespace alias can match a real
          // backend tool, so reverse-mapping here would omit that native tool
          // from the catalog shared by every namespace. Presentation overrides
          // belong only in the response middleware, never in this write.
          try {
            // PERFORMANCE OPTIMIZATION: Check hash FIRST to avoid expensive operations
            // Hash the FULL definitions (name + description + inputSchema); a
            // schema/description-only change keeps every name identical, so a
            // name-only hash would skip the resync (see tools-sync-cache.ts).
            const hasChanged = toolsSyncCache.hasChanged(
              mcpServerUuid,
              allServerTools,
            );

            logger.debug(
              `[DEBUG-TOOLS] 🔍 Hash check for ${serverName}: ${hasChanged ? "CHANGED" : "UNCHANGED"}`,
            );

            // A truncated listing is a SUBSET of what the backend serves, and
            // the sync deletes every unmapped catalog row of this server that
            // is absent from the list it is given (tools.repo.ts, syncTools).
            // Writing it would delete tools the backend still serves. The
            // catalog keeps its previous rows and the sync cache stays as it
            // was, so the next complete listing is evaluated normally.
            if (hasChanged && allServerTools.length > 0 && !listingTruncated) {
              // Claim the full definitions we just observed, so concurrent
              // listings of the same set skip, then write. The write must
              // not re-check this cache: `tools.impl` sync used to, found
              // the hash claimed here and skipped, so this path never wrote
              // the catalog (see syncFromListing). The claim is released if
              // the write fails, so the next tools/list retries it instead
              // of skipping a write that never happened.
              toolsSyncCache.update(mcpServerUuid, allServerTools);
              try {
                await toolsImplementations.syncFromListing({
                  tools: allServerTools,
                  mcpServerUuid: mcpServerUuid,
                });
                // A different listing can claim a newer hash while this
                // write is in flight, then commit first. Record the set
                // THIS completed write persisted, so a later current
                // listing retries instead of treating a stale catalog as current.
                toolsSyncCache.update(mcpServerUuid, allServerTools);
              } catch (writeError) {
                toolsSyncCache.clear(mcpServerUuid);
                throw writeError;
              }
            }
          } catch (dbError) {
            logger.error(
              `Error syncing tools to database for server ${serverName}:`,
              describeDbError(dbError),
            );
          }

          // Use original tools for client response (middleware will be applied later)
          //
          // Cross-server tool-name collision guard: the routing maps are keyed on
          // `sanitizeName(serverName)__toolName`. sanitizeName strips every
          // character outside [a-zA-Z0-9_-], so two servers in one namespace
          // whose names sanitize to the same prefix (or share a name, or fall
          // back to an unvalidated backend-reported version name) and expose
          // the same tool name would produce the SAME key. Left unchecked,
          // last writer wins and a call silently routes to the wrong backend.
          // We keep the FIRST registration, drop the duplicate, and WARN naming
          // both servers so the operator can rename one. Disambiguating by a
          // uuid suffix instead was rejected: the assembly runs concurrently
          // (Promise.allSettled below), so which server won the base name would
          // be non-deterministic, and it would rename a tool the caller invokes
          // by name. This synchronous loop is atomic per server relative to the
          // others, so the check-then-set sees every already-registered server.
          const toolsWithSource: Tool[] = [];
          for (const tool of allServerTools) {
            const toolName = `${sanitizeName(serverName)}__${tool.name}`;
            if (audit) {
              // No route, and no collision guard: two servers exposing one
              // name leave it listed twice, the registry drops a duplicate,
              // and a call by it is recorded count-only rather than with a
              // schema from a server that may not be the one it routes to.
              toolsWithSource.push({ ...tool, name: toolName });
              continue;
            }
            const outcome = registerToolRoute(
              toolName,
              { uuid: mcpServerUuid, name: serverName },
              toolNameOwner,
            );
            if (!outcome.registered) {
              const other = outcome.collidedWith;
              logger.warn(
                `Tool name collision in namespace ${namespaceUuid}: "${toolName}" is exposed by both server "${other?.name}" (${other?.uuid}) and server "${serverName}" (${mcpServerUuid}); keeping the first and dropping the duplicate. Rename one server so their sanitized name prefixes differ.`,
              );
              continue;
            }
            toolToClient[toolName] = activeSession;
            toolToServerUuid[toolName] = mcpServerUuid;
            (context as ListingOriginsContext).listingServerUuids?.set(
              toolName,
              mcpServerUuid,
            );
            toolsWithSource.push({
              ...tool,
              name: toolName,
              description: tool.description,
            });
          }

          toolsByServer.set(mcpServerUuid, toolsWithSource);
        } catch (error) {
          // NO special case for a typed M365 broker error, on purpose. The
          // injected fetch mints no token for a listing (m365/injected-fetch.ts,
          // invariant 5), so a per-user broker error can no longer occur here.
          // One that does reach this catch means that gate regressed, and it
          // must stay exactly what it is today: an ERROR line, a failed server
          // and the DEGRADED line. Classing it as info or keeping it out of
          // `failedServers` would hide the one signal that catches that
          // regression.
          if (!audit) {
            logger.error(
              `Error fetching tools from: ${serverName}`,
              backendErrorForLogging(error),
            );
          }
          noteAuditSkip(
            serverName || mcpServerUuid,
            () =>
              `${describeListingFailure(backendErrorForLogging(error))}${closedNote()}`,
          );
          failedServers.push(serverName || mcpServerUuid);
          settledServerUuids.delete(mcpServerUuid);
          unreachableServers.set(mcpServerUuid, params);
        }
      }),
    );

    // Session acquisition and capability reads can reject before the
    // per-listing catch. Promise.allSettled isolates those failures, but
    // ignoring its rejected outcomes would still turn them into a successful
    // empty list and leave the session without a recovery notification.
    for (const [index, [mcpServerUuid, params]] of allServerEntries.entries()) {
      const outcome = listingOutcomes[index];
      if (outcome?.status !== "rejected") continue;
      if (!audit) {
        logger.error(
          `Error preparing tools listing for: ${params.name || mcpServerUuid}`,
          backendErrorForLogging(outcome.reason),
        );
      }
      noteAuditSkip(
        params.name || mcpServerUuid,
        () =>
          `${describeListingFailure(backendErrorForLogging(outcome.reason))}${closedNote()}`,
      );
      failedServers.push(params.name || mcpServerUuid);
      settledServerUuids.delete(mcpServerUuid);
      unreachableServers.set(mcpServerUuid, params);
    }

    // The one order every listing leaves in: byte-wise on the tool name
    // (tool-order.ts). The sort is stable and the input is in mount order, so
    // even equal names (an audit listing keeps both) come out the same way
    // every time. Routes are keyed by name, so nothing else depends on order.
    const allTools = sortToolsByName(
      allServerEntries.flatMap(
        ([mcpServerUuid]) => toolsByServer.get(mcpServerUuid) ?? [],
      ),
    );

    // Mounted means routable or error-gated: a gated server's watch stays.
    const mountedServerUuids = new Set([
      ...Object.keys(serverParams),
      ...Object.keys(listing.errorGated),
    ]);
    if (audit) {
      // One line, and no DEGRADED: no client was served this listing, and
      // the client-facing paths already report the same backends. Worded
      // without the words the log-based panels count as failures.
      if (failedServers.length > 0) {
        logger.warn(
          `Audit listing for session ${describeListingLabel(sessionId)} in namespace ${describeListingLabel(namespaceUuid)} could not list ${failedServers.length} server(s) (${failedServers.map(describeListingLabel).join(", ")}); calls to their tools keep the count-only args_shape`,
        );
      }
      return {
        tools: unambiguousAuditTools(allTools, auditServerPrefixes.values()),
      };
    }
    settleOwedServers(
      mountedServerUuids,
      settledServerUuids,
      unreachableServers,
    );

    const totalTime = performance.now() - startTime;
    logger.debug(
      `[DEBUG-TOOLS] ✅ tools/list completed in ${totalTime.toFixed(2)}ms, returning ${allTools.length} tools`,
    );

    // Degraded-response tripwire: a server that should have contributed
    // tools failed even after the recovery retry. The response is still
    // returned (partial truth beats a hard error for the surviving
    // servers) but the failure must be loud enough for log-based
    // monitoring to catch — this exact silent-degradation mode ran for
    // weeks before the zero-tool outage.
    if (failedServers.length > 0) {
      logger.error(
        `tools/list DEGRADED for namespace ${namespaceUuid}: ${failedServers.length}/${mountedServerUuids.size} backend server(s) failed (${failedServers.join(", ")}); returning ${allTools.length} tools`,
      );
    }

    // No tools at all while a server could not be reached: answer an error,
    // never an empty list. An empty result says "this namespace has no
    // tools", and a client that re-lists on list_changed replaces its whole
    // tool set with it. That is how a backend restart emptied a one-server
    // namespace for a long-lived session until it reconnected. With an error
    // the client keeps the tools it had (a call meanwhile gets the retryable
    // backend unavailable answer) and, through the owed re-notify above, is
    // told to list again once the server answers. A partial listing (some
    // server listed tools) is still returned: partial truth beats a hard
    // error for the servers that work, and the unreachable ones are owed a
    // re-notify. An error-gated server counts as unreachable: its gate is
    // reset by the pool's half-open probe or by an operator, so the error is
    // retryable and the session is owed the same re-notify. A server excluded
    // for a misconfigured name is not part of this: no retry fixes it, and
    // an error would only make every listing of the namespace fail until it
    // is renamed (it stays in the DEGRADED line).
    if (allTools.length === 0 && unreachableServers.size > 0) {
      const unreachableNames = Array.from(
        unreachableServers,
        ([mcpServerUuid, params]) => params.name || mcpServerUuid,
      );
      const described = Array.from(
        unreachableServers,
        ([mcpServerUuid, params]) =>
          `${JSON.stringify(params.name || mcpServerUuid)}${
            errorGatedUuids.has(mcpServerUuid) ? " (error-gated)" : ""
          }`,
      );
      const renotify =
        toolsListRenotifyEnabled() && !lean
          ? " This session gets notifications/tools/list_changed when the server answers again."
          : "";
      throw new McpError(
        ErrorCode.InternalError,
        `tools/list could not reach ${described.join(", ")}: no tools were listed, which is not the same as an empty tool list. Retry shortly.${renotify}`,
        {
          code: "backend_unavailable",
          servers: unreachableNames,
          retryable: true,
        },
      );
    }

    lastListingUnavailableCount = failedServers.length;
    return { tools: allTools };
  };

  // Session recoveries started by this proxy's tool calls, one per failed
  // client however many calls fail on it (session-recovery.ts). Per proxy,
  // because a proxy serves exactly one session id.
  const recoveries: SessionRecoveries = new WeakMap();

  const listToolPages = (session: ConnectedClient) =>
    collectToolsListPages(
      (cursor): Promise<z.infer<typeof ListToolsResultSchema>> =>
        session.client.request(
          {
            method: "tools/list",
            params: { cursor },
          },
          ListToolsResultSchema,
        ),
    );

  /**
   * Does this prefix-matched server serve the tool? Lists its tools (all
   * pages) and looks for the backend name. A stale pooled session answers
   * tools/list with the same session-lost envelope as tools/call, so a
   * recoverable failure gets one recovery (shared with any parallel call
   * failing on the same client) and one more listing; a timeout or any other
   * failure is reported as a failed lookup, never as "no such tool".
   */
  const probeServerForTool = async (
    session: ConnectedClient,
    candidate: PrefixCandidate,
    name: string,
    serverPrefix: string,
    originalToolName: string,
  ): Promise<ProbeOutcome> => {
    // Idempotent. Tools discovered only through this lookup never pass the
    // list handler's getSession, so without this they would never get a
    // list_changed subscriber.
    registerListChangedSubscriber(session, candidate.uuid);

    if (!session.client.getServerCapabilities()?.tools) {
      return { kind: "absent" };
    }
    // The configured name already matched the prefix; this is the final gate
    // for a server stored with no name, identified by its backend name.
    const serverName =
      candidate.params.name || session.client.getServerVersion()?.name || "";
    if (sanitizeName(serverName) !== serverPrefix) {
      return { kind: "absent" };
    }

    let activeSession = session;
    let collected: Awaited<ReturnType<typeof listToolPages>>;
    try {
      collected = await listToolPages(activeSession);
    } catch (error) {
      // A refusal is an answer, even if its body quotes a connection-loss
      // marker. Do not retire a shared session or retry that request for it.
      if (
        classifyBackendAuthRejection(error) ||
        !isRecoverableBackendError(error)
      ) {
        const safeError = backendErrorForLogging(error);
        logger.warn(
          `Tool lookup on server ${candidate.uuid} failed while routing tool ${JSON.stringify(name)}; the server is mounted, so this is reported as unavailable, not as an unknown tool. (${
            safeError instanceof Error ? safeError.message : String(safeError)
          })`,
        );
        return { kind: "lookup_failed" };
      }
      logger.warn(
        `Backend connection lost for server ${candidate.uuid} on dynamic tools/list while routing tool ${JSON.stringify(name)}; recovering the session and retrying once. (envelope: ${backendErrorTextForLogging(
          error,
        )})`,
      );
      let fresh: ConnectedClient | undefined;
      try {
        fresh = await recoverFailedSession({
          pool: mcpServerPool,
          recoveries,
          sessionId,
          serverUuid: candidate.uuid,
          failedClient: activeSession,
          reacquire: () =>
            mcpServerPool.getSession(
              sessionId,
              candidate.uuid,
              candidate.params,
              namespaceUuid,
            ),
        });
      } catch (recoveryError) {
        logger.error(
          `Failed to re-initialize session for server ${candidate.uuid} after backend session loss during dynamic tool routing:`,
          backendErrorForLogging(recoveryError),
        );
        return { kind: "no_session" };
      }
      if (!fresh) {
        logger.error(
          `Failed to re-initialize session for server ${candidate.uuid} after backend session loss during dynamic tool routing`,
        );
        return { kind: "no_session" };
      }
      registerListChangedSubscriber(fresh, candidate.uuid);
      activeSession = fresh;
      try {
        collected = await listToolPages(activeSession);
      } catch (retryError) {
        const safeError = backendErrorForLogging(retryError);
        logger.warn(
          `Tool lookup on server ${candidate.uuid} failed again after session recovery while routing tool ${JSON.stringify(name)}. (${
            safeError instanceof Error ? safeError.message : String(safeError)
          })`,
        );
        return { kind: "lookup_failed" };
      }
    }

    const listed = collected.pages.some((page) =>
      page.tools?.some((tool: Tool) => tool.name === originalToolName),
    );
    // Report truncation even when the requested tool was found: successful
    // lookups must not hide a backend whose listing never terminates.
    if (collected.stopped) {
      reportToolsListTruncation({
        serverName,
        serverUuid: candidate.uuid,
        stopped: collected.stopped,
        pages: collected.pages.length,
        scope: "tool lookup",
      });
    }
    if (listed) return { kind: "found", session: activeSession };
    if (collected.stopped) {
      // The listing was cut short, so a miss proves nothing: the tool may be
      // past the cut point. Answering "absent" would tell the consumer the
      // tool does not exist; a lookup that could not see the whole list
      // answers "backend unavailable" instead (tool-call-routing.ts).
      logger.warn(
        `Tool lookup on server ${candidate.uuid} could not see the whole tool list while routing tool ${JSON.stringify(name)}; the server is mounted, so this is reported as unavailable, not as an unknown tool.`,
      );
      return { kind: "lookup_failed" };
    }
    return { kind: "absent" };
  };

  /** Drop every route that still points at a client whose recovery failed. */
  const forgetRoutesTo = (failedClient: ConnectedClient): void => {
    for (const [routedName, routedClient] of Object.entries(toolToClient)) {
      if (routedClient === failedClient) {
        delete toolToClient[routedName];
      }
    }
  };

  // Original Call Tool Handler
  const originalCallToolHandler: CallToolHandler = async (request, context) => {
    const { name, arguments: args } = request.params;

    // Parse the tool name using shared utility
    const parsed = parseToolName(name);
    if (!parsed) {
      throw new Error(`Invalid tool name format: ${name}`);
    }

    const { serverName: serverPrefix, originalToolName } = parsed;
    const { allowedToolServerUuids } = context as ToolFilterCallContext;
    const isAllowedServer = (uuid: string): boolean =>
      !allowedToolServerUuids || allowedToolServerUuids.includes(uuid);

    // Try to find the tool in pre-populated mappings first
    let clientForTool: ConnectedClient | undefined = toolToClient[name];
    let serverUuid: string | undefined = toolToServerUuid[name];
    if (serverUuid && !isAllowedServer(serverUuid)) {
      // The filter checked today's mounts, but this live proxy may retain the
      // removed server's route. Resolve again instead of executing that client.
      delete toolToClient[name];
      delete toolToServerUuid[name];
      toolNameOwner.delete(name);
      clientForTool = undefined;
      serverUuid = undefined;
    }

    // Not in the routing map: resolve the server from the tool's prefix.
    // Only the namespace's servers whose name matches the prefix are touched;
    // a miss on a mounted server answers "backend unavailable" (the tool was
    // not run, retry) instead of "Unknown tool". See tool-call-routing.ts.
    if (!clientForTool || !serverUuid) {
      const serverParams = await getMcpServers(
        namespaceUuid,
        includeInactiveServers,
      );
      const route = await routeUnmappedToolCall({
        namespaceUuid,
        sessionId,
        toolName: name,
        serverPrefix,
        originalToolName,
        serverParams,
        isAllowedServer,
        toolPolicy: (context as ToolFilterCallContext).toolPolicy,
        includeInactiveServers,
        unknownToolMessage: `Unknown tool: ${name}`,
        pool: mcpServerPool,
        probe: (session, candidate) =>
          probeServerForTool(
            session,
            candidate,
            name,
            serverPrefix,
            originalToolName,
          ),
      });
      // Idempotent; a session reached only through the fallback warm-up has
      // not had its subscriber attached yet.
      registerListChangedSubscriber(route.session, route.serverUuid);
      clientForTool = route.session;
      serverUuid = route.serverUuid;
      toolToClient[name] = route.session;
      toolToServerUuid[name] = route.serverUuid;
    }

    const abortController = new AbortController();

    // This call's own data (the consumer's signal, a progress relay) is in
    // AsyncLocalStorage, never on the pooled handler context (see
    // tool-call-extra.ts). Absent for a call that did not come through the
    // CallTool handler.
    const callExtra = getToolCallExtra();
    const cancelOn = cancelPassthroughEnabled();
    // A consumer cancel aborts the backend request; a transport close does
    // not. Linked here, after routing: a cancel that arrived while the call
    // was being routed is already aborted at this point, and the SDK then
    // refuses the request before anything is sent (shared/protocol.js,
    // `signal.throwIfAborted()` ahead of the send). The SDK ignores a cancel
    // for request id 0, which a tools/call never has from the TypeScript and
    // Python SDKs (see linkCallerSignal for the known limitation).
    const unlink =
      cancelOn && callExtra
        ? linkCallerSignal(
            callExtra.signal,
            abortController,
            callExtra.transportClosed,
          )
        : undefined;

    // A cancel's answer never reaches the consumer (the SDK drops the response
    // of an aborted request), so this line is the only trace besides the
    // audit row. INFO, not ERROR: the consumer asked for it. The outcome is
    // unknown because the backend may have finished before the cancel landed.
    const noteCancelled = (): void => {
      logger.info(
        `Tool call ${JSON.stringify(name)} cancelled by the caller; outcome unknown`,
      );
    };
    // A classified backend 401/403 is logged by its fixed classification and
    // status only: the response body is the backend's text and stays out of
    // this log (the consumer still receives the error as before).
    const logCallFailure = (message: string, failure: unknown): void => {
      const rejection = classifyBackendAuthRejection(failure);
      if (rejection) {
        logger.error(
          `${message} ${describeBackendAuthRejection(rejection.status, "request")}`,
        );
      } else {
        logger.error(message, failure);
      }
    };

    try {
      // Get configurable timeout values
      let resetTimeoutOnProgress: boolean;
      let timeout: number;
      let maxTotalTimeout: number;
      try {
        resetTimeoutOnProgress =
          await configService.getMcpResetTimeoutOnProgress();
        timeout = await configService.getMcpTimeout();
        maxTotalTimeout = await configService.getMcpMaxTotalTimeout();
      } catch (error) {
        // The auditing middleware logs any rejection from this handler.
        // Separate DB preflight from the backend call so transport failures
        // keep their diagnosis without sending a query error to that logger.
        logger.error(
          "Tool-call timeout configuration could not be read:",
          describeDbError(error),
        );
        throw new McpError(
          ErrorCode.InternalError,
          "Tool-call configuration could not be read. Retry shortly.",
        );
      }

      const mcpRequestOptions: RequestOptions = {
        signal: abortController.signal,
        resetTimeoutOnProgress,
        timeout,
        maxTotalTimeout,
      };
      if (progressPassthroughEnabled()) {
        // The SDK arms the reset flag only through a registered handler, and
        // replaces the request's progress token with its own. The relay (when
        // the consumer sent a token) forwards under the consumer's token; a
        // call with nobody to relay to still registers a handler so the stored
        // reset flag works.
        const onprogress =
          callExtra?.progress?.onprogress ??
          (resetTimeoutOnProgress ? NOOP_PROGRESS : undefined);
        if (onprogress) mcpRequestOptions.onprogress = onprogress;
      }

      // The verdict this call is judged by. A revoked verdict that a fresh
      // listing gives again is replaced here by a NEW context that differs only
      // in its validity check. The context the chain handed in is per call, but
      // it is never edited either, and the session's own never holds a verdict.
      let verdictContext = context;
      // This check point's one re-verification. It lives out here, not inside
      // `callOnce`, so the first send and the replay share it: a verdict
      // revoked a second time during recovery is refused, not looked at again.
      const reverifyBudget: ReverifyBudget = { used: false };
      const verdictStands = (): boolean =>
        classifiedTargetRefusal(request, verdictContext, serverUuid) ===
        undefined;
      /**
       * Gives a verdict that does not stand its one look at a fresh listing
       * (see `classifiedTargetDecision`): a refusal to return, or `undefined`
       * to go on with a verdict that stands again. Called only when
       * `verdictStands()` is false, so a call with no verdict or a verdict that
       * stands awaits nothing.
       *
       * It runs OUTSIDE the recovery `try` below on purpose. That `catch`
       * decides, from an error's text, whether the backend provably never ran
       * a request and so may be sent again. A failure of this decision is not a
       * failure of a backend request: whatever its text says ("Not connected"
       * included), it must neither start a recovery nor send anything. A
       * cancel is reported as the call chain reports any other.
       */
      const reverifyBeforeSend = async (): Promise<
        CallToolResult | undefined
      > => {
        try {
          const decision = await classifiedTargetDecision(
            request,
            verdictContext,
            {
              ...classifiedTargetEnvironment,
              budget: reverifyBudget,
              resolvedServerUuid: serverUuid,
            },
          );
          if (decision.refusal) return decision.refusal;
          verdictContext = decision.context;
          return undefined;
        } catch (error) {
          if (error instanceof ToolCallCancelledError) noteCancelled();
          throw error;
        }
      };

      const callOnce = async (session: ConnectedClient) => {
        // The filter, dynamic routing, timeout config, recovery and a
        // re-verification all await. This is the last word: it checks a
        // `call_tool` verdict immediately before each send, with the actual
        // backend UUID (the prefix may have been reused, or same-target hints
        // invalidated), in the same synchronous run as the request below, so
        // nothing can be invalidated between the two. After a re-verification
        // it is also the router's own check in its own continuation: the
        // decision's check alone is not enough, because another call can
        // invalidate the catalog before this one resumes. Nothing else may be
        // awaited between this check and the send. A refusal sends nothing, so
        // there is nothing to cancel.
        const refusal = classifiedTargetRefusal(
          request,
          verdictContext,
          serverUuid,
        );
        if (refusal) {
          classifiedTargetEnvironment.onRefused?.("changed");
          return refusal;
        }
        try {
          return await session.client.request(
            {
              method: "tools/call",
              params: {
                name: originalToolName,
                arguments: args || {},
                _meta: request.params._meta,
              },
            },
            CompatibilityCallToolResultSchema,
            mcpRequestOptions,
          );
        } catch (error) {
          // The SDK sends the backend no cancel when the total cap rejects a
          // call; close that gap (tool-call-extra.ts).
          if (cancelOn) cancelAfterTotalTimeout(error, abortController);
          throw error;
        }
      };

      if (!verdictStands()) {
        const refused = await reverifyBeforeSend();
        if (refused) return refused;
      }
      try {
        return (await callOnce(clientForTool)) as CallToolResult;
      } catch (error) {
        // Replay a tools/call ONLY when the failure proves the backend never
        // ran it: an HTTP 404 "Session not found" answer to the POST, or a
        // transport already closed before the send. A tool call is not
        // idempotent (a delete, a reboot, a password reset), so a timeout, a
        // connection dropped mid-call or a 5xx surfaces to the client instead:
        // the backend may have executed it, and a second send runs it twice.
        // The 2026-09-30 client-side duplicate prompted finding this separate
        // gateway retry: a 60 s timeout's -32001 read as session-lost. Do not
        // swap this back to isRecoverableBackendError; see isToolCallReplaySafeError.
        // A typed M365 broker refusal (no grant, expired, revoked, MFA, broker
        // not configured, mint failed) is the answer to this user's call, not a
        // tool failure: the outer catch below turns it into the enrollment
        // result and logs the one `m365_broker_refusal` line. No ERROR line for
        // a per-user state.
        if (isM365BrokerError(error)) {
          throw error;
        }
        // A consumer cancel. The SDK rejects an aborted call with the typed
        // reason, but its pre-send "Not connected" wins over its abort check
        // (the exact shape the replay below accepts), so the abort reason is
        // read here rather than the error. A cancelled call is never recovered
        // and never replayed. The reason is the typed class, not just
        // `.aborted`, because a total-cap cancel aborts the controller too.
        if (abortController.signal.reason instanceof ToolCallCancelledError) {
          noteCancelled();
          throw abortController.signal.reason;
        }
        if (!isToolCallReplaySafeError(error)) {
          logCallFailure(
            `Error calling tool "${name}" through ${
              clientForTool.client.getServerVersion()?.name || "unknown"
            }:`,
            error,
          );
          throw error;
        }

        logger.warn(
          `Backend connection lost for server ${serverUuid} on tool "${name}" before the call was executed; recovering the session and retrying once. (envelope: ${
            error instanceof Error ? error.message : String(error)
          })`,
        );

        // One recovery per failed client, shared by every call that fails on
        // it, and no invalidation when that client was already retired by
        // another recovery (session-recovery.ts). Parallel calls on a stale
        // client used to each invalidate the server, retiring the replacement a
        // sibling had just built and cutting calls already running on it.
        const failedClient = clientForTool;
        const routedServerUuid = serverUuid;
        let freshSession: ConnectedClient | undefined;
        try {
          freshSession = await recoverFailedSession({
            pool: mcpServerPool,
            recoveries,
            sessionId,
            serverUuid: routedServerUuid,
            failedClient,
            reacquire: async () => {
              const serverParamsMap = await getMcpServers(
                namespaceUuid,
                includeInactiveServers,
              );
              const params = serverParamsMap[routedServerUuid];
              if (!params) {
                throw new Error(
                  `Cannot re-initialize session: server ${routedServerUuid} no longer present in namespace ${namespaceUuid}`,
                );
              }
              return await mcpServerPool.getSession(
                sessionId,
                routedServerUuid,
                params,
                namespaceUuid,
              );
            },
          });
        } catch (recoveryError) {
          forgetRoutesTo(failedClient);
          throw recoveryError;
        }
        if (!freshSession) {
          forgetRoutesTo(failedClient);
          throw new Error(
            `Failed to re-initialize session for server ${routedServerUuid} after backend session loss`,
          );
        }

        registerListChangedSubscriber(freshSession, routedServerUuid);
        // Replace, never delete-then-set: a call arriving while the recovery
        // ran found the old route, failed on the dead client and joined this
        // same recovery, instead of finding no route and taking the dynamic
        // lookup. Every route that pointed at the dead client moves over.
        for (const [routedName, routedClient] of Object.entries(toolToClient)) {
          if (routedClient === failedClient) {
            toolToClient[routedName] = freshSession;
          }
        }
        toolToClient[name] = freshSession;

        // Recovery is what revokes a verdict (the pool's invalidation fires the
        // list-changed subscribers, which drop the catalog snapshot), so this
        // is where a read-only call used to be refused for nothing. If this
        // call already used its attempt, the verdict is refused as it stands.
        if (!verdictStands()) {
          const refused = await reverifyBeforeSend();
          if (refused) return refused;
        }
        try {
          return (await callOnce(freshSession)) as CallToolResult;
        } catch (retryError) {
          // A cancel during the recovery: the second attempt's pre-send abort
          // check throws the typed reason. The recovery itself is shared with
          // sibling calls and is never aborted for one caller's cancel.
          if (abortController.signal.reason instanceof ToolCallCancelledError) {
            noteCancelled();
            throw abortController.signal.reason;
          }
          // Same as above: a broker refusal on the retry is the user's own
          // state, answered by the outer catch, not an ERROR here.
          if (!isM365BrokerError(retryError)) {
            logCallFailure(
              `Error calling tool "${name}" through ${
                freshSession.client.getServerVersion()?.name || "unknown"
              } after session re-initialize:`,
              retryError,
            );
          }
          throw retryError;
        }
      }
    } finally {
      unlink?.();
    }
  };

  // Compose middleware with handlers - this is the Express-like functional approach
  const listToolsWithMiddleware = compose(
    createToolOverridesListToolsMiddleware({
      cacheEnabled: true,
      persistentCacheOnListTools: true,
    }),
    // Same mount scope as the listing above: public sessions judge ACTIVE
    // mounts only, the admin Inspector's include-inactive mode judges all.
    createFilterListToolsMiddleware({
      cacheEnabled: true,
      includeInactiveMounts: includeInactiveServers,
    }),
    // Add more middleware here as needed
    // createLoggingMiddleware(),
    // createRateLimitingMiddleware(),
  )(originalListToolsHandler);

  // A client tools/list still running, settled only after it has recorded
  // its snapshot, so an audit lookup that joins it reads the result.
  let clientListing: Promise<unknown> | undefined;
  // Fills toolArgSchemas from this proxy's own listing when a call names a
  // tool it holds no schema for: a client that never lists here (lazy
  // recovery, a caller that calls without listing) or whose snapshot a
  // list_changed cleared. Bounded and never touches the call (tool-arg-keys.ts).
  const auditSchemas = new AuditSchemaRefresher(toolArgSchemas, {
    list: async () => {
      const auditContext: ListingContext = {
        namespaceUuid: handlerContext.namespaceUuid,
        sessionId: handlerContext.sessionId,
        [AUDIT_LISTING]: true,
      };
      const result = await listToolsWithMiddleware(
        { method: "tools/list", params: {} },
        auditContext,
      );
      return result.tools;
    },
    generation: () => toolSchemaGeneration,
    pendingClientListing: () => clientListing,
    isOpen: () => !proxyClosed,
    onFailure: (failure) => {
      // The reason stays at debug: an SDK failure's text carries words the
      // log-based panels count, and the backends' own paths report them.
      logger.warn(
        `Audit listing for session ${sessionId} in namespace ${namespaceUuid} did not complete; calls it would describe keep the count-only args_shape`,
      );
      logger.debug("Audit listing failure detail:", failure);
    },
  });

  // The lean listing's own log lines. System category (persisted and mirrored
  // to stdout), never tool_call: a meta call executes nothing, so the tool-call
  // views stay "who ran which real tool". Counts and durations only, and no
  // name of a tool or a server.
  const leanLog = (level: "info" | "warn", message: string): void => {
    metamcpLogStore.record({
      category: "system",
      serverName: "gateway",
      level,
      message,
      sessionId: handlerContext.sessionId,
      clientName: getCallerContext()?.clientName ?? handlerContext.clientName,
    });
  };

  // What the two check points of a `call_tool` verdict report, in the lean
  // listing's own words. Fixed text only: no argument value, no tool output,
  // no backend error body and no tool or server name ever goes in a line.
  const classifiedTargetEnvironment: ClassifiedTargetEnvironment = {
    onRefused: (cause) =>
      leanLog(
        "warn",
        cause === "unavailable"
          ? "lean listing: call_tool could not read the catalog to re-verify a revoked verdict"
          : "lean listing: call_tool refused a tool that changed",
      ),
    onReverified: () =>
      leanLog(
        "info",
        "lean listing: call_tool verdict re-verified after a catalog change",
      ),
    onTimeoutSettingUnusable: () =>
      leanLog(
        "warn",
        "lean listing: call_tool re-verification used the default wait limit; the configured limit was unusable",
      ),
    // MCP_MAX_TOTAL_TIMEOUT also bounds this wait (classified-target
    // .functional.ts, awaitReverification). Read when a wait starts.
    maxTotalTimeoutMs: () => configService.getMcpMaxTotalTimeout(),
  };

  const callToolWithMiddleware = compose(
    // Outermost: records every call (incl. denied) to the Live Logs store.
    // A name this proxy holds no schema for is shaped after the call from its
    // own listing (auditSchemas); the call itself is untouched.
    createAuditingMiddleware(
      (name) => toolArgSchemas.get(name),
      (name) => auditSchemas.resolve(name),
    ),
    // Second, OUTSIDE the filter so it also sees the filter's fail-closed
    // denial for a deleted server: answers a call that already failed as an
    // unknown tool with the replacement from the retired-tool map. Consulted
    // only AFTER a failure, so it cannot shadow a live tool.
    createRetiredToolMiddleware(),
    // Override names resolve BEFORE the filter, so the INACTIVE check judges
    // the tool that will actually run. With the filter outside this, a call
    // by an override name (`<server>__<alias>`) reached the filter as the
    // alias, found no mapping row for it, read that as "allowed", and was then
    // routed to the original tool, so a tool curated INACTIVE stayed callable
    // by its alias while its real name was refused. This mirrors the list
    // chain above, where the filter also runs on the real names, inside the
    // rename. A name that is not an override passes this middleware unchanged,
    // so the filter sees exactly the name it saw before; an alias call is
    // refused with the same text its real name gets (it names the real tool).
    createToolOverridesCallToolMiddleware({ cacheEnabled: true }),
    // Directly after the alias resolution above, before anything that judges or
    // runs the tool: a `call_tool` call (the lean listing's read-only door) is
    // refused when the name now leads to another tool than the one its
    // read-only verdict was given for. A call that carries no verdict passes
    // untouched. A verdict that a catalog invalidation revoked is given one
    // look at a fresh listing first. See classified-target.functional.ts; do
    // not move it.
    createClassifiedTargetMiddleware(classifiedTargetEnvironment),
    // The mount status is part of this verdict: a public session's call to a
    // server whose mount is INACTIVE is refused here even when the session
    // still holds a route to it from an earlier listing, and the handler then
    // drops that route (allowedToolServerUuids). Only the admin Inspector's
    // explicit include-inactive mode judges INACTIVE mounts; a public request
    // has no way to select it (createServer's caller decides).
    createFilterCallToolMiddleware({
      cacheEnabled: true,
      includeInactiveMounts: includeInactiveServers,
      customErrorMessage: (toolName, reason) =>
        `Access denied to tool "${toolName}": ${reason}`,
    }),
    // Innermost, directly around the routing handler: adds text to the
    // SDK-shaped -32001 timeout saying the outcome is unknown and a write's
    // target should be read before a retry. Same code, same data; text only.
    createTimeoutHintMiddleware(),
    // Add more middleware here as needed
    // createAuthorizationMiddleware(),
  )(originalCallToolHandler);

  // The real client-facing listing: the whole chain (overrides, policy filter),
  // the audit snapshot and the routes it registers. A lean session never
  // serves this to its client as `tools/list`; its search and describe read
  // it through the catalog below, so they see exactly what a non-lean client
  // of the same namespace would see.
  const listForClient = async (
    request: ListToolsRequest,
    context: MetaMCPHandlerContext = handlerContext,
  ): Promise<ListToolsResult> => {
    const generation = ++toolSchemaGeneration;
    toolArgSchemas.replace([]);
    const recorded = (async () => {
      const result = await listToolsWithMiddleware(request, context);
      // Use final names after filters and overrides, and discard removed names.
      // Another proxy's listing cannot teach this routing instance a schema.
      // A notification or overlapping listing makes an older response unsafe
      // to retain. Counts-only is honest until a fresh uncontested listing
      // arrives.
      toolArgSchemas.replace(
        generation === toolSchemaGeneration ? result.tools : [],
      );
      return result;
    })();
    clientListing = recorded;
    try {
      return await recorded;
    } finally {
      if (clientListing === recorded) clientListing = undefined;
    }
  };

  if (lean) {
    const catalog: LeanCatalog = new LeanCatalog({
      load: async () => {
        const isCurrent = catalog.captureValidity();
        // This listing's own sink, on its own clone of the context: the
        // overrides record into it which backend tool each listed name stands
        // for, so `call_tool` can tie its read-only verdict to that tool.
        const origins = new Map<string, string[]>();
        const serverUuids = new Map<string, string>();
        const listingContext: ListingOriginsContext = {
          ...handlerContext,
          listingOrigins: origins,
          listingServerUuids: serverUuids,
        };
        const listing = await listForClient(
          { method: "tools/list", params: {} },
          listingContext,
        );
        return {
          tools: listing.tools,
          unavailable: lastListingUnavailableCount,
          origins,
          serverUuids,
          isCurrent,
        };
      },
      now: () => Date.now(),
      ttlMs: LEAN_CATALOG_TTL_MS,
    });
    leanCatalog = catalog;
    // The snapshot holds each tool's name, hints and identity as the overrides
    // had them, so an override change drops it: a search or describe after the
    // setter shows the change. Invalidation also revokes verdicts already in
    // flight: a same-target annotation flip cannot be caught by identity alone.
    stopOverrideChangeListener = onOverrideCacheCleared(namespaceUuid, () =>
      catalog.invalidate(),
    );
  }

  // Set up the handlers with middleware
  server.setRequestHandler(ListToolsRequestSchema, async (request) => {
    // Static: no backend, no database, and no state touched. A lean
    // `tools/list` must not bump the schema generation or clear the audit
    // registry, because no real listing was exposed to the client.
    if (lean) return { tools: [...leanMetaTools()] };
    const result = await listForClient(request);
    // The trim applies to what the client receives only. The audit snapshot
    // was taken from the untrimmed result inside `listForClient`, and
    // `withoutOutputSchema` copies, so the shared result objects the
    // middleware caches keep are untouched. A session with no trim gets the
    // very same object as before.
    return omitOutputSchemas
      ? { ...result, tools: result.tools.map(withoutOutputSchema) }
      : result;
  });

  // Only a lean session has a prelude, so every other session answers
  // `search_tools`, `call_tool` and the rest exactly as it always did
  // (`Invalid tool name format`). The prelude answers a search or describe, or
  // hands back the request the chain should run: the rewritten real-name call
  // of a call meta tool, or the unchanged call of a direct real-name call.
  // `callToolWithMiddleware` below stays the only way a tool executes, so a
  // lean call is audited, redirected, overridden, filtered and timed on the
  // REAL tool name, like any other.
  const leanPrelude =
    lean && leanCatalog
      ? createLeanPrelude({ catalog: leanCatalog, log: leanLog })
      : undefined;

  server.setRequestHandler(CallToolRequestSchema, async (incoming, extra) => {
    const prelude = leanPrelude ? await leanPrelude(incoming) : undefined;
    if (prelude?.answer) return prelude.answer;
    const request = prelude?.request ?? incoming;
    // A `call_tool` call carries the tool its read-only verdict was given for,
    // on a clone of the instance context made for this call alone (the filter
    // does the same with its verdict). The instance context is shared by every
    // concurrent call of the session, so the field never goes on it. The
    // callback that re-verifies the verdict after a catalog invalidation rides
    // with it, and the fresh validity check a re-verification returns replaces
    // the one on a copy of this clone, never on the instance's context or on
    // another call's.
    const callContext: ClassifiedCallContext =
      prelude?.classifiedTarget === undefined
        ? handlerContext
        : {
            ...handlerContext,
            classifiedTarget: prelude.classifiedTarget,
            classifiedServerUuid: prelude.classifiedServerUuid,
            classifiedTargetIsCurrent: prelude.classifiedTargetIsCurrent,
            reverifyClassifiedTarget: prelude.reverifyClassifiedTarget,
          };
    // Progress goes back under the consumer's own token, and only when the
    // consumer sent one (MCP spec, basic/utilities/progress). A token that is
    // neither a string nor a number is not echoed.
    const consumerToken = request.params._meta?.progressToken;
    const relay =
      (typeof consumerToken === "string" ||
        typeof consumerToken === "number") &&
      progressPassthroughEnabled()
        ? createProgressRelay({
            progressToken: consumerToken,
            send: (notification) => extra.sendNotification(notification),
            consumerGone: () => extra.signal.aborted,
            warn: (message) =>
              logger.warn(
                `Tool ${JSON.stringify(request.params.name)}: ${message}`,
              ),
          })
        : undefined;
    try {
      return await runWithToolCallExtra(
        {
          signal: extra.signal,
          transportClosed: () => server.transport === undefined,
          progress: relay,
        },
        () => callToolWithMiddleware(request, callContext),
      );
    } catch (error) {
      // WARM path: a mint failure inside the injected fetch on the
      // tools/call request itself (no enrollment, expired grant, CA
      // challenge, ...) propagates here as a typed error. This is where it
      // surfaces for m365 now: the handshake and the listings mint nothing
      // (m365/injected-fetch.ts, invariant 5). Answer with a
      // structured isError tool result carrying the enrollment URL (+
      // best-effort SEP-1036 URL elicitation) instead of an opaque
      // -32603 so the consumer can actually resolve it. Design doc §4.3.
      if (isM365BrokerError(error)) {
        return buildM365BrokerErrorResult(error, server);
      }

      // COLD path (Track A5): see cold-connect-broker-fallback.ts for the
      // full rationale — drains any broker failure client.ts latched
      // during this request's cold connect and, if it belongs to the
      // server that owns the requested tool, answers with the same
      // enrollment result the WARM path above returns. A BACKSTOP for m365
      // (its handshake mints nothing, so its connect cannot latch one);
      // kept for any other injected server.
      const coldFallback = resolveColdConnectBrokerFallback(
        request.params.name,
        server,
      );
      if (coldFallback) {
        return coldFallback;
      }
      // A transport failure or an upstream 401, 403 or 5xx answer reaches the
      // caller as fixed text and its status class; the raw text stays in the
      // gateway log above (caller-facing-error.ts). A backend's own JSON-RPC
      // answer and every failure of the gateway's own pass through unchanged.
      throw toCallerFacingError(error);
    } finally {
      // After the chain settles and before the SDK sends the result, so
      // relayed notifications precede the result on the same stream for up to
      // five seconds; after that queued progress is dropped and at most one
      // send already in flight can arrive after the result (the exact
      // guarantee is in tool-progress-relay.ts). Never rejects; it also closes
      // the relay, so nothing queued or arriving later is written.
      await relay?.flush();
    }
  });

  // Prompts and resources: advertised, answered here, never relayed.
  //
  // The gateway relays tools only. These surfaces used to be forwarded to the
  // namespace's backends with none of the tool path's curation: prompts/get
  // and resources/read followed a session-cached route with no mount check,
  // no namespace tool policy applied, and tool-name curation defines no
  // policy for a prompt name or a resource URI. No backend behind the gateway
  // registers either surface. So the three listings answer an empty list, the
  // two reads answer Method not found with one constant message that echoes
  // nothing from the request, and none of the five reads the namespace's
  // servers or contacts a backend.
  //
  // `prompts` and `resources` stay in GATEWAY_CAPABILITIES on purpose (and
  // the SDK refuses to register these handlers without them). That object is
  // hashed into GATEWAY_CAPABILITY_HASH: changing it makes lazy recovery
  // refuse, and the boot-time auto-nuke delete, every session persisted by
  // the prior build, so every connected client would have to re-initialize
  // and a claude.ai connector may need a manual reconnect. Answering locally
  // keeps the advertised set, and so the hash, exactly as it was.
  //
  // Serving prompts or resources for real again needs a mount check on every
  // read and an explicit namespace policy for prompt names and resource URIs.
  // Pinned by metamcp-proxy.prompts-resources-local.test.ts.
  server.setRequestHandler(ListPromptsRequestSchema, async () => ({
    prompts: [],
  }));
  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [],
  }));
  server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => ({
    resourceTemplates: [],
  }));
  server.setRequestHandler(GetPromptRequestSchema, async () => {
    throw new McpError(ErrorCode.MethodNotFound, GATEWAY_SERVES_TOOLS_ONLY);
  });
  server.setRequestHandler(ReadResourceRequestSchema, async () => {
    throw new McpError(ErrorCode.MethodNotFound, GATEWAY_SERVES_TOOLS_ONLY);
  });

  const cleanup = async () => {
    stopOwedServerWatches();
    // Idle and OpenAPI instances have no transport to fire server.onclose.
    // Unregister before awaiting backend cleanup, which can also fail.
    stopMountChangeListener();
    stopOverrideChangeListener?.();
    // Cleanup is now handled by the pool
    await mcpServerPool.cleanupSession(sessionId);
  };

  // Expose handlerContext so the caller can stamp the consumer identity onto
  // it AFTER acquiring the (possibly idle-warmed) instance. The handler
  // closures read context.clientName by reference at call time, so a late set
  // is seen by the audit middleware — this is how the Streamable-HTTP path
  // attaches "who" without the pool knowing the consumer at warm time.
  return { server, cleanup, handlerContext };
};
