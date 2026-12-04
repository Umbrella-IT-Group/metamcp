// Fetch wrapper that keeps a backend server's OAuth access token current for
// the lifetime of a pooled Streamable HTTP connection.
//
// A pooled transport is built once, with the access token the row held at
// that moment, and then reused for hours. Some upstreams do not even answer
// an expired token with 401: they accept `initialize` and `tools/list` and
// report the expiry inside a 200 tool result. So this wrapper sets the bearer
// on every request from a cached copy and:
//   - renews it shortly before it expires (proactive): `refreshSkewMs` before
//     `obtained_at + expires_in`, and no sooner than `minRefreshIntervalMs`
//     after the last renewal, so a short-lived token is not renewed on every
//     request;
//   - on a 401, picks up a token another connection already stored, or
//     renews once (reactive). The request is sent again only when it is safe
//     to repeat (`isReplaySafeRequest`: listings, reads, the handshake, the
//     SSE stream GET). A `tools/call`, a DELETE or anything else gets the 401
//     back, so a call the backend may have acted on never runs twice; the
//     next request already carries the new token.
//
// Fail-closed: when the stored session is gone (the server was
// re-authorized away, deleted or moved), no bearer is sent at all, and the
// backend's 401 takes the normal path. A database error keeps the current
// token, so an outage does not take every OAuth backend down with it.
//
// `obtained_at` is stamped when this gateway refreshes a token; a token
// stored by the Inspector has none, so it is dated from the session row's
// `updated_at`, which runs late when another write bumps the row. A token
// with no `expires_in` is renewed only on 401.

import { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";

import logger from "@/utils/logger";

import { oauthSessionsRepository } from "../../db/repositories/oauth-sessions.repo";
import {
  ServerRef,
  StoredUpstreamTokens,
  tryRefreshUpstreamTokens,
} from "./refresh-upstream-token";

// Renew this long before the estimated expiry, at most: a token is renewed
// when 10 % of its lifetime is left, capped at 5 minutes.
export const MAX_REFRESH_SKEW_MS = 5 * 60 * 1000;
export const REFRESH_SKEW_FRACTION = 0.1;
// A token is not renewed proactively again until half its lifetime has
// passed since the last renewal, and never sooner than 30 s.
export const MIN_REFRESH_INTERVAL_MS = 30 * 1000;
// After a failed renewal, a session read, or a renewal triggered by a 401,
// wait this long before the next attempt, so a dead refresh token, a revoked
// grant or a database outage does not cost a lookup and a token request on
// every call.
export const RETRY_COOLDOWN_MS = 60 * 1000;

interface CachedToken {
  // Undefined: the session is gone and no bearer is sent.
  accessToken?: string;
  expiresAt?: number;
  lifetimeMs?: number;
  // When the token was obtained (ms), when known.
  issuedAt?: number;
}

export const refreshSkewMs = (lifetimeMs: number | undefined): number =>
  lifetimeMs === undefined
    ? MAX_REFRESH_SKEW_MS
    : Math.min(MAX_REFRESH_SKEW_MS, lifetimeMs * REFRESH_SKEW_FRACTION);

export const minRefreshIntervalMs = (lifetimeMs: number | undefined): number =>
  Math.max(MIN_REFRESH_INTERVAL_MS, (lifetimeMs ?? 0) / 2);

// JSON-RPC methods a backend answers without acting on anything: sending one
// again after a 401 cannot repeat an effect.
const REPLAY_SAFE_METHODS = new Set([
  "initialize",
  "notifications/initialized",
  "ping",
  "resources/read",
]);

const isReplaySafeMethod = (method: unknown): boolean =>
  typeof method === "string" &&
  (REPLAY_SAFE_METHODS.has(method) || method.endsWith("/list"));

/**
 * Whether a request rejected with 401 may be sent again with a new token: the
 * SSE stream GET, or a POST whose JSON-RPC message (every message, for a
 * batch) is a replay-safe method. Anything else, `tools/call`, a DELETE, a
 * response to the backend, a body that is not a JSON string, is not.
 */
export function isReplaySafeRequest(init: RequestInit | undefined): boolean {
  const method = (init?.method ?? "GET").toUpperCase();
  if (method === "GET") return true;
  if (method !== "POST" || typeof init?.body !== "string") return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(init.body);
  } catch {
    return false;
  }
  const messages = Array.isArray(parsed) ? parsed : [parsed];
  return (
    messages.length > 0 &&
    messages.every(
      (m) =>
        m !== null &&
        typeof m === "object" &&
        isReplaySafeMethod((m as { method?: unknown }).method),
    )
  );
}

const positiveNumber = (value: unknown): number | undefined => {
  const n = typeof value === "string" ? Number(value) : value;
  return typeof n === "number" && Number.isFinite(n) && n > 0 ? n : undefined;
};

// Expiry in ms, or undefined when the token does not say how long it lives.
export const tokenExpiresAt = (
  tokens: { expires_in?: unknown; obtained_at?: unknown },
  fallbackIssuedAtMs: number,
): number | undefined => {
  const expiresIn = positiveNumber(tokens.expires_in);
  if (expiresIn === undefined) {
    return undefined;
  }
  const obtainedAt = positiveNumber(tokens.obtained_at);
  const issuedAtMs =
    obtainedAt !== undefined ? obtainedAt * 1000 : fallbackIssuedAtMs;
  return issuedAtMs + expiresIn * 1000;
};

const errorName = (error: unknown) =>
  error instanceof Error ? error.name : typeof error;

export function createLiveTokenFetch(
  serverParams: ServerRef,
  initialAccessToken: string,
  baseFetch: FetchLike,
  now: () => number = Date.now,
  refreshTokens: typeof tryRefreshUpstreamTokens = tryRefreshUpstreamTokens,
): FetchLike {
  const label = `${serverParams.name} (${serverParams.uuid})`;
  let cached: CachedToken = { accessToken: initialAccessToken };
  // The initial token has no timestamp; its expiry is read from the stored
  // session on the first request.
  let expiryKnown = false;
  let hasRefreshToken = false;
  let lastAttemptAt: number | undefined;
  let lastReactiveAt: number | undefined;
  let checking: Promise<void> | undefined;
  let reacting: Promise<void> | undefined;

  const isExpiring = () =>
    cached.expiresAt !== undefined &&
    now() >= cached.expiresAt - refreshSkewMs(cached.lifetimeMs);
  const inCooldown = () =>
    lastAttemptAt !== undefined && now() - lastAttemptAt < RETRY_COOLDOWN_MS;
  // The token in hand is younger than the minimum renewal interval: a
  // provider that hands out very short tokens is not asked again on every
  // request.
  const refreshedRecently = () =>
    cached.issuedAt !== undefined &&
    now() - cached.issuedAt < minRefreshIntervalMs(cached.lifetimeMs);
  const describe = (
    tokens: StoredUpstreamTokens,
    fallbackIssuedAtMs: number,
  ): CachedToken => {
    const expiresIn = positiveNumber(tokens.expires_in);
    const obtainedAt = positiveNumber(tokens.obtained_at);
    return {
      accessToken: tokens.access_token,
      expiresAt: tokenExpiresAt(tokens, fallbackIssuedAtMs),
      lifetimeMs: expiresIn === undefined ? undefined : expiresIn * 1000,
      issuedAt:
        obtainedAt !== undefined ? obtainedAt * 1000 : fallbackIssuedAtMs,
    };
  };

  // Another path (another pooled connection, the Inspector) may already have
  // replaced the stored token.
  const loadStored = async (): Promise<void> => {
    const session = await oauthSessionsRepository.findByMcpServerUuid(
      serverParams.uuid,
    );
    const tokens = session?.tokens as StoredUpstreamTokens | null | undefined;
    if (!session || typeof tokens?.access_token !== "string") {
      // Gone: stop sending the old bearer.
      cached = {};
      hasRefreshToken = false;
      return;
    }
    cached = describe(tokens, new Date(session.updated_at).getTime());
    hasRefreshToken = typeof tokens.refresh_token === "string";
  };

  const refresh = async (reason: string): Promise<void> => {
    const result = await refreshTokens(serverParams, cached.accessToken);
    if (result.status === "no_session") {
      cached = {};
      hasRefreshToken = false;
      lastAttemptAt = now();
      return;
    }
    if (result.status === "refreshed" && result.tokens) {
      if (positiveNumber(result.tokens.obtained_at) === undefined) {
        // A stored token another path wrote, without the stamp: date it from
        // the session row rather than from now.
        await loadStored();
      } else {
        cached = describe(result.tokens, now());
      }
      lastAttemptAt = undefined;
      return;
    }
    lastAttemptAt = now();
    logger.warn(
      `[oauth] upstream token not renewed (${reason}) for ${label}: ${result.status}`,
    );
  };

  const needsCheck = () =>
    !expiryKnown ||
    cached.accessToken === undefined ||
    (isExpiring() && !refreshedRecently());

  const ensureFresh = async (): Promise<void> => {
    if (!needsCheck() || inCooldown()) {
      return;
    }
    checking ??= (async () => {
      try {
        await loadStored();
        expiryKnown = true;
        if (cached.accessToken === undefined) {
          // No session: re-read at most once per cooldown in case someone
          // authorizes again from the Inspector.
          lastAttemptAt = now();
        } else if (hasRefreshToken && isExpiring() && !refreshedRecently()) {
          await refresh("expiring");
        } else if (isExpiring() && !hasRefreshToken) {
          // Nothing to renew with: re-read at most once per cooldown in case
          // someone authorizes again from the Inspector.
          lastAttemptAt = now();
        }
      } catch (error) {
        lastAttemptAt = now();
        logger.error(
          `[oauth] upstream token check failed for ${label}: ${errorName(error)}`,
        );
      } finally {
        checking = undefined;
      }
    })();
    await checking;
  };

  const recoverFrom401 = async (
    tokenUsed: string | undefined,
  ): Promise<void> => {
    await checking;
    if (reacting) {
      // Another request is already recovering from the same 401.
      await reacting;
      return;
    }
    if (
      tokenUsed === undefined ||
      cached.accessToken !== tokenUsed ||
      inCooldown() ||
      (lastReactiveAt !== undefined &&
        now() - lastReactiveAt < RETRY_COOLDOWN_MS)
    ) {
      return;
    }
    reacting ??= (async () => {
      try {
        await loadStored();
        if (cached.accessToken === tokenUsed) {
          lastReactiveAt = now();
          await refresh("401");
        }
      } catch (error) {
        lastAttemptAt = now();
        logger.error(
          `[oauth] upstream token recovery after 401 failed for ${label}: ${errorName(error)}`,
        );
      } finally {
        reacting = undefined;
      }
    })();
    await reacting;
  };

  const send = (url: string | URL, init: RequestInit | undefined) => {
    const headers = new Headers(init?.headers);
    if (cached.accessToken === undefined) {
      headers.delete("Authorization");
    } else {
      headers.set("Authorization", `Bearer ${cached.accessToken}`);
    }
    return baseFetch(url, { ...init, headers });
  };

  return async (url, init) => {
    await ensureFresh();
    const tokenUsed = cached.accessToken;
    const response = await send(url, init);
    if (response.status !== 401) {
      return response;
    }
    await recoverFrom401(tokenUsed);
    if (
      cached.accessToken === undefined ||
      cached.accessToken === tokenUsed ||
      !isReplaySafeRequest(init)
    ) {
      return response;
    }
    await response.body?.cancel();
    return send(url, init);
  };
}
