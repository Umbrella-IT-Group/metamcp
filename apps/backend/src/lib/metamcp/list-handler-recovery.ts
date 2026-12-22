import { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import {
  backendErrorTextForLogging,
  classifyBackendAuthRejection,
} from "./backend-auth-rejection";
import { ConnectedClient } from "./client";
import { isRecoverableBackendError } from "./session-error";
import {
  invalidateFailedClient,
  SessionRecoveryPool,
} from "./session-recovery";

/**
 * Minimal slice of McpServerPool the recovery wrapper needs. Structural
 * so tests can drive the wrapper with a fake pool (same pattern as
 * mcp-server-pool.test.ts).
 */
export interface RecoverySessionPool extends SessionRecoveryPool {
  getSession(
    sessionId: string,
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<ConnectedClient | undefined>;
}

export interface RequestWithSessionRecoveryOptions<T> {
  pool: RecoverySessionPool;
  sessionId: string;
  serverUuid: string;
  params: ServerParameters;
  namespaceUuid?: string;
  /** Operation label for log lines, e.g. "tools/list". */
  operation: string;
  /** Human-readable server name for log lines. */
  serverName: string;
  /** The (possibly stale) pooled session the caller already holds. */
  session: ConnectedClient;
  /**
   * The actual backend request(s). Re-invoked exactly once on a fresh
   * session if the first invocation fails with a recoverable backend
   * error (session-lost / transport-lost envelope).
   */
  attempt: (session: ConnectedClient) => Promise<T>;
  /**
   * Called when recovery swapped in a fresh session — re-register
   * list_changed subscribers, repoint tool routes, etc.
   */
  onFreshSession?: (session: ConnectedClient) => void;
}

/**
 * Invalidate-and-retry-once recovery cascade for the per-server fetch
 * inside the aggregate tools/list handler. (The prompts and resources
 * listings used it too until the gateway stopped relaying them; it now
 * answers those itself, see metamcp-proxy.ts.)
 *
 * `tools/call` and the dynamic-find path in `metamcp-proxy.ts` have had
 * this cascade since PR #13/#16; the OpenAPI bridge since its own
 * regression fix. (`tools/call` has since been narrowed to replay only on
 * `isToolCallReplaySafeError`, because it is not idempotent; this helper
 * is for list requests, which are.) The aggregate list handlers were the
 * remaining gap:
 * their catch blocks logged-and-continued, so a dead pooled session
 * (e.g. after a Watchtower swap of the backend container) made the
 * namespace return a "successful" 0-tool response on every request,
 * forever — the swallowed error meant the zombie connection was never
 * invalidated (observed in production as a 24h zero-tool outage).
 *
 * Throws when the error is non-recoverable, when no fresh session could
 * be established, or when the retry on the fresh session fails — the
 * caller decides whether that excludes one server from an aggregate
 * response (and tracks it as degraded) or fails the request.
 */
export async function requestWithSessionRecovery<T>(
  opts: RequestWithSessionRecoveryOptions<T>,
): Promise<T> {
  try {
    return await opts.attempt(opts.session);
  } catch (error) {
    // An HTTP refusal answers this request. Its body can quote the legacy
    // session/transport-loss markers without proving the connection is dead.
    if (
      classifyBackendAuthRejection(error) ||
      !isRecoverableBackendError(error)
    ) {
      throw error;
    }

    logger.warn(
      `Backend connection lost for server ${opts.serverUuid} (${opts.serverName}) on ${opts.operation}; invalidating pool and retrying once. (envelope: ${backendErrorTextForLogging(
        error,
      )})`,
    );

    // Sessions can hold one connection between them, so this failure can
    // arrive after another session already replaced it.
    await invalidateFailedClient(
      opts.pool,
      opts.sessionId,
      opts.serverUuid,
      opts.session,
    );

    const fresh = await opts.pool.getSession(
      opts.sessionId,
      opts.serverUuid,
      opts.params,
      opts.namespaceUuid,
    );
    if (!fresh) {
      throw new Error(
        `Failed to re-initialize session for server ${opts.serverUuid} after backend session loss during ${opts.operation}`,
      );
    }

    opts.onFreshSession?.(fresh);
    return await opts.attempt(fresh);
  }
}
