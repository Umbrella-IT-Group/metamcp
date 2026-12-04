// Fetch wrapper that keeps a backend server's OAuth access token current for
// the lifetime of a pooled Streamable HTTP connection.
//
// A pooled transport is built once, with the access token the row held at
// that moment, and then reused for hours. Some upstreams do not even answer
// an expired token with 401: they accept `initialize` and `tools/list` and
// report the expiry inside a 200 tool result. So this wrapper sets the bearer
// on every request from a cached copy and:
//   - renews it shortly before it expires (proactive);
//   - on a 401, picks up a token another connection already stored, or
//     renews once, and replays the request (reactive).
//
// Expiry is `obtained_at + expires_in`. `obtained_at` is stamped when this
// gateway refreshes a token; a token stored by the Inspector has none, so it
// is dated from the session row's `updated_at`, which runs late when another
// write bumps the row. A token with no `expires_in` is renewed only on 401.

import { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";

import logger from "@/utils/logger";

import { oauthSessionsRepository } from "../../db/repositories/oauth-sessions.repo";
import {
  ServerRef,
  StoredUpstreamTokens,
  tryRefreshUpstreamTokens,
} from "./refresh-upstream-token";

// Renew this long before the estimated expiry.
export const REFRESH_SKEW_MS = 5 * 60 * 1000;
// After a failed renewal or session read, keep the current token this long
// before trying again, so a dead refresh token or a database outage does not
// cost a lookup and a token request on every call.
export const RETRY_COOLDOWN_MS = 60 * 1000;

interface CachedToken {
  accessToken: string;
  expiresAt?: number;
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
  let checking: Promise<void> | undefined;
  let reacting: Promise<void> | undefined;

  const isExpiring = () =>
    cached.expiresAt !== undefined &&
    now() >= cached.expiresAt - REFRESH_SKEW_MS;
  const inCooldown = () =>
    lastAttemptAt !== undefined && now() - lastAttemptAt < RETRY_COOLDOWN_MS;

  // Another path (another pooled connection, the Inspector) may already have
  // replaced the stored token.
  const loadStored = async (): Promise<void> => {
    const session = await oauthSessionsRepository.findByMcpServerUuid(
      serverParams.uuid,
    );
    const tokens = session?.tokens as StoredUpstreamTokens | null | undefined;
    if (!session || typeof tokens?.access_token !== "string") {
      hasRefreshToken = false;
      return;
    }
    cached = {
      accessToken: tokens.access_token,
      expiresAt: tokenExpiresAt(tokens, new Date(session.updated_at).getTime()),
    };
    hasRefreshToken = typeof tokens.refresh_token === "string";
  };

  const refresh = async (reason: string): Promise<void> => {
    const result = await refreshTokens(serverParams, cached.accessToken);
    if (result.status === "refreshed" && result.tokens) {
      if (positiveNumber(result.tokens.obtained_at) === undefined) {
        // A stored token another path wrote, without the stamp: date it from
        // the session row rather than from now.
        await loadStored();
      } else {
        cached = {
          accessToken: result.tokens.access_token,
          expiresAt: tokenExpiresAt(result.tokens, now()),
        };
      }
      lastAttemptAt = undefined;
      return;
    }
    lastAttemptAt = now();
    logger.warn(
      `[oauth] upstream token not renewed (${reason}) for ${label}: ${result.status}`,
    );
  };

  const ensureFresh = async (): Promise<void> => {
    if ((expiryKnown && !isExpiring()) || inCooldown()) {
      return;
    }
    checking ??= (async () => {
      try {
        await loadStored();
        expiryKnown = true;
        if (hasRefreshToken && isExpiring()) {
          await refresh("expiring");
        } else if (isExpiring()) {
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

  const recoverFrom401 = async (tokenUsed: string): Promise<void> => {
    await checking;
    if (cached.accessToken !== tokenUsed || inCooldown()) {
      return;
    }
    reacting ??= (async () => {
      try {
        await loadStored();
        if (cached.accessToken === tokenUsed) {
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
    headers.set("Authorization", `Bearer ${cached.accessToken}`);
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
    if (cached.accessToken === tokenUsed) {
      return response;
    }
    await response.body?.cancel();
    return send(url, init);
  };
}
