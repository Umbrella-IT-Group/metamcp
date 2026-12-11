import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  isJSONRPCErrorResponse,
  isJSONRPCNotification,
  isJSONRPCRequest,
  isJSONRPCResultResponse,
} from "@modelcontextprotocol/sdk/types.js";
import type { RelayedUpstreamHttpErrorData } from "@repo/zod-types";

import logger from "@/utils/logger";

import {
  CallerContext,
  getCallerContext,
} from "./metamcp/caller-context-store";
import {
  beginRelayedToolCallAudit,
  RELAY_CLOSED_CODE,
  type RelayedToolCallAudit,
} from "./metamcp/metamcp-middleware/auditing.functional";
import { isToolCallReplaySafeError } from "./metamcp/session-error";

/**
 * Turns on the tool-call audit for a relay (`routers/mcp-proxy/server.ts`).
 * The relay only pumps JSON-RPC between the admin's browser and one server, so
 * it records the outcome of each `tools/call` it sees (see
 * `beginRelayedToolCallAudit`).
 */
export interface RelayAuditOptions {
  /** The `server_name` of every row: the server the page is connected to. */
  serverName: string;
  /**
   * The signed-in admin, resolved when the session was opened. A request that
   * runs inside its own caller scope (`runWithCallerContext`) is attributed
   * from that scope instead, so the request id is the call's own; this is the
   * fallback for a message that arrives outside any.
   */
  fallbackCaller?: CallerContext;
}

/**
 * Most calls awaiting an answer that one relay session tracks. A call beyond
 * this is still audited, at once, with an unknown outcome, so the map cannot
 * grow without bound and no call goes unrecorded.
 */
export const MAX_PENDING_AUDITED_CALLS = 1024;

const pendingKey = (id: string | number): string => `${typeof id}:${id}`;

function onClientError(error: Error) {
  // Don't log "Not connected" errors as they're expected when connections close
  if (error?.message && error.message.includes("Not connected")) {
    logger.debug("Client transport disconnected (expected during cleanup)");
    return;
  }
  logger.error("Error from inspector client:", error);
}

function onServerError(error: Error) {
  // Don't log "Not connected" errors as they're expected when connections close
  if (error?.message && error.message.includes("Not connected")) {
    logger.debug("Server transport disconnected (expected during cleanup)");
    return;
  }

  if (
    (error?.message &&
      error.message.includes("Error POSTing to endpoint (HTTP 404)")) ||
    (error?.cause && JSON.stringify(error.cause).includes("ECONNREFUSED"))
  ) {
    logger.error("Connection refused. Is the MCP server running?");
  } else {
    logger.error("Error from MCP server:", error);
  }
}

/**
 * The HTTP status a backend answered a relayed request with, read only from
 * the SDK transport errors that carry one, and only when it is a real status
 * (100 to 599). `StreamableHTTPError` and `SseError` keep it in `.code`
 * alone: the message of an empty 401 body is just "Error POSTing to
 * endpoint: ", so the Inspector could not tell it had to start the OAuth
 * flow.
 */
export function upstreamHttpStatus(error: unknown): number | undefined {
  if (error instanceof StreamableHTTPError || error instanceof SseError) {
    // The SDK also throws StreamableHTTPError(-1, "Unexpected content type")
    // for a 200 whose body is neither JSON nor SSE; -1 is not a status, so it
    // is relayed the old way instead of as `httpStatus: -1`.
    return typeof error.code === "number" &&
      Number.isInteger(error.code) &&
      error.code >= 100 &&
      error.code <= 599
      ? error.code
      : undefined;
  }
  return undefined;
}

/**
 * The JSON-RPC error a failed send is answered with. A backend HTTP failure
 * carries its status in `data` (`RelayedUpstreamHttpErrorData`, read by the
 * Inspector's `isRelayedUpstream401`), and a 401 says so in the message too.
 */
function toJsonRpcError(error: Error) {
  const httpStatus = upstreamHttpStatus(error);
  if (httpStatus === undefined) {
    return { code: -32001, message: error.message, data: error };
  }
  return {
    code: -32001,
    message:
      httpStatus === 401
        ? `Upstream returned HTTP 401 Unauthorized: ${error.message}`
        : error.message,
    data: {
      code: httpStatus,
      httpStatus,
      message: error.message,
    } satisfies RelayedUpstreamHttpErrorData,
  };
}

export default function mcpProxy({
  transportToClient,
  transportToServer,
  onCleanup,
  audit,
}: {
  transportToClient: Transport;
  transportToServer: Transport;
  onCleanup?: () => Promise<void> | void;
  audit?: RelayAuditOptions;
}) {
  // Calls forwarded to the server and not yet answered, by JSON-RPC id. The
  // id is unique among a client's in-flight requests, so it pairs the server's
  // answer with its call; the same id on two different sessions never meets,
  // because each relay has its own map.
  const pendingAudits = new Map<string, RelayedToolCallAudit>();

  const auditToolCall = (
    message: Parameters<NonNullable<Transport["onmessage"]>>[0],
  ): void => {
    if (!audit || !isJSONRPCRequest(message) || message.method !== "tools/call")
      return;
    const params = message.params as
      | { name?: unknown; arguments?: unknown }
      | undefined;
    // A call with no usable tool name is a malformed request the server will
    // refuse; there is no tool to attribute it to.
    if (typeof params?.name !== "string") return;
    const key = pendingKey(message.id);
    // A client that reuses an id still waiting for its answer has abandoned
    // the first call: its outcome can no longer be told.
    pendingAudits.get(key)?.settle({ kind: "closed" });
    pendingAudits.delete(key);
    const record = beginRelayedToolCallAudit({
      serverName: audit.serverName,
      toolName: params.name,
      args: params.arguments,
      sessionId: transportToClient.sessionId,
      caller: getCallerContext() ?? audit.fallbackCaller,
    });
    if (pendingAudits.size >= MAX_PENDING_AUDITED_CALLS) {
      record.settle({ kind: "closed" });
      return;
    }
    pendingAudits.set(key, record);
  };

  const settleAuditFor = (
    id: string | number,
    outcome: Parameters<RelayedToolCallAudit["settle"]>[0],
  ): void => {
    const key = pendingKey(id);
    const record = pendingAudits.get(key);
    if (!record) return;
    pendingAudits.delete(key);
    record.settle(outcome);
  };

  // The session ended with calls unanswered: each gets its row with an
  // unknown outcome (the server may have run it). Idempotent.
  const settleAllAudits = (): void => {
    for (const record of pendingAudits.values()) {
      record.settle({ kind: "closed" });
    }
    pendingAudits.clear();
  };

  let transportToClientClosed = false;
  let transportToServerClosed = false;
  let cleanupCalled = false;

  let reportedServerSession = false;

  // Helper function to safely trigger cleanup once
  const triggerCleanup = async () => {
    if (cleanupCalled) {
      logger.debug("Cleanup already called, skipping");
      return;
    }
    if (!onCleanup) {
      logger.debug("No cleanup callback provided, skipping");
      return;
    }
    cleanupCalled = true;

    try {
      logger.debug(
        "Triggering MCP proxy cleanup (server session/subprocess cleanup)",
      );
      await onCleanup();
      logger.debug("MCP proxy cleanup completed successfully");
    } catch (error) {
      logger.error("Error during MCP proxy cleanup:", error);
    }
  };

  // Helper function to close both transports safely
  const closeAllTransports = async () => {
    const promises = [];

    if (!transportToClientClosed) {
      transportToClientClosed = true;
      promises.push(transportToClient.close().catch(onClientError));
    }

    if (!transportToServerClosed) {
      transportToServerClosed = true;
      promises.push(transportToServer.close().catch(onServerError));
    }

    await Promise.allSettled(promises);
    settleAllAudits();
    await triggerCleanup();
  };

  transportToClient.onmessage = (message) => {
    // A client that cancels a call it is waiting on has decided to stop; the
    // server may or may not have finished, so the row says the outcome is
    // unknown, as the namespace path does.
    if (
      audit &&
      isJSONRPCNotification(message) &&
      message.method === "notifications/cancelled"
    ) {
      const requestId = (message.params as { requestId?: unknown } | undefined)
        ?.requestId;
      if (typeof requestId === "string" || typeof requestId === "number") {
        settleAuditFor(requestId, { kind: "cancelled" });
      }
    }

    // Check if server transport is still connected before sending
    if (transportToServerClosed) {
      logger.debug("Ignoring message to closed server transport");
      // A call that arrives after the server side closed is never sent, so it
      // is recorded as a failure without the unknown-outcome marker.
      if (audit && isJSONRPCRequest(message)) {
        auditToolCall(message);
        settleAuditFor(message.id, { kind: "error", code: RELAY_CLOSED_CODE });
      }
      return;
    }

    auditToolCall(message);
    transportToServer.send(message).catch(async (error) => {
      // Handle connection closed errors gracefully
      if (error?.message && error.message.includes("Not connected")) {
        logger.debug(
          "Server transport disconnected while sending message, cleaning up",
        );
        await closeAllTransports();
        return;
      }

      // A failed send can follow execution, for example if an upstream proxy
      // returns 502 while delivering the answer. Only a replay-safe error
      // proves the backend did not run the tool.
      if (isJSONRPCRequest(message)) {
        settleAuditFor(message.id, {
          kind: "error",
          code: -32001,
          outcomeUnknown: !isToolCallReplaySafeError(error),
        });
      }

      // Send error response back to client if it was a request (has id) and connection is still open
      if (isJSONRPCRequest(message) && !transportToClientClosed) {
        const errorResponse = {
          jsonrpc: "2.0" as const,
          id: message.id,
          error: toJsonRpcError(error),
        };

        // Safely send error response
        if (!transportToClientClosed) {
          transportToClient.send(errorResponse).catch(onClientError);
        }
      }
    });
  };

  transportToServer.onmessage = (message) => {
    if (!reportedServerSession) {
      if (transportToServer.sessionId) {
        // Can only report for StreamableHttp
        logger.info(
          "Proxy  <-> Server sessionId: " + transportToServer.sessionId,
        );
      }
      reportedServerSession = true;
    }

    // The server's answer to an audited call is its outcome, recorded
    // whether or not the browser is still there to read it.
    if (audit) {
      if (isJSONRPCResultResponse(message)) {
        settleAuditFor(message.id, { kind: "result", result: message.result });
      } else if (isJSONRPCErrorResponse(message) && message.id !== undefined) {
        settleAuditFor(message.id, {
          kind: "error",
          code: message.error?.code,
        });
      }
    }

    // Check if client transport is still connected before sending
    if (transportToClientClosed) {
      logger.debug("Ignoring message to closed client transport");
      return;
    }

    transportToClient.send(message).catch(async (error) => {
      // Handle connection closed errors gracefully
      if (error?.message && error.message.includes("Not connected")) {
        logger.debug(
          "Client transport disconnected while sending message, cleaning up",
        );
        await closeAllTransports();
        return;
      }
      onClientError(error);
    });
  };

  transportToClient.onclose = async () => {
    logger.debug("Client transport closed");
    settleAllAudits();
    if (!transportToClientClosed) {
      transportToClientClosed = true;
      if (!transportToServerClosed) {
        logger.debug("Closing server transport due to client close");
        await transportToServer.close().catch(onServerError);
      }
    }
    await triggerCleanup();
  };

  transportToServer.onclose = async () => {
    logger.debug("Server transport closed");
    settleAllAudits();
    if (!transportToServerClosed) {
      transportToServerClosed = true;
      if (!transportToClientClosed) {
        logger.debug("Closing client transport due to server close");
        await transportToClient.close().catch(onClientError);
      }
    }
    await triggerCleanup();
  };

  transportToClient.onerror = async (error) => {
    // Mark as closed and trigger cleanup if we get a connection error
    if (error?.message && error.message.includes("Not connected")) {
      logger.debug("Client transport error: Not connected, cleaning up");
      await closeAllTransports();
      return;
    }
    onClientError(error);
  };

  transportToServer.onerror = async (error) => {
    // Mark as closed and trigger cleanup if we get a connection error
    if (error?.message && error.message.includes("Not connected")) {
      logger.debug("Server transport error: Not connected, cleaning up");
      await closeAllTransports();
      return;
    }
    onServerError(error);
  };
}
