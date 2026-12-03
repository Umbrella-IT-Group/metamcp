import express from "express";

import {
  auditRequestContext,
  credentialFingerprint,
  emit,
} from "@/lib/audit/audit-emitter";
import { firstExpiredTokenSighting } from "@/lib/audit/expired-token-gate";
import { authRateLimiter } from "@/lib/auth-rate-limiter";
import { resolveClientIp } from "@/lib/client-ip";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { oauthRepository, usersRepository } from "../../db/repositories";
import { oauthRouterOptions } from "./utils";

const userinfoRouter = express.Router(oauthRouterOptions);

/**
 * The failure-only rate-limit key for GET /oauth/userinfo, keyed on the edge
 * client IP.
 *
 * Keyed on resolveClientIp (Cloudflare's per-caller CF-Connecting-IP) with
 * req.ip as the fallback, the same keying rateLimitAuth and rateLimitToken use.
 * `trust proxy` is deliberately off (see audit-context.middleware), so req.ip
 * behind the tunnel is one container-local address shared by every caller.
 * Keying on it alone would make this a single global bucket, and because the
 * gate below runs before the token is even looked up, one source spraying
 * failed lookups would then 429 userinfo for every caller behind the tunnel,
 * including one holding a real token. This endpoint had no limiter at all
 * before, so that would be a brand-new whole-deployment outage caused by the
 * control meant to prevent one. Per-edge-IP keying bounds the failing source
 * instead; the req.ip fallback degrades to the old shared bucket only for
 * direct-to-origin and local development.
 *
 * The /oauth/introspect and /oauth/revoke siblings use the same keying through
 * getPublicOAuthRateLimitIdentifier in lib/auth-rate-limiter.
 *
 * Namespaced `oauth-public:userinfo:` so spam here cannot spend the endpoint
 * data plane's budget, and per route so it cannot spend introspect's or
 * revoke's either.
 */
function userinfoRateLimitIdentifier(req: express.Request): string {
  const ip =
    resolveClientIp(req.headers) ||
    req.ip ||
    req.socket?.remoteAddress ||
    "unknown";
  return `oauth-public:userinfo:${ip}`;
}

/**
 * Failure-only, matching the introspect and revoke handlers: a caller
 * presenting a token this server issued must never score, so only tokens that
 * resolve to nothing (missing, malformed, unknown, or expired) accumulate. A
 * disabled account's real token is deliberately NOT counted, for the same
 * reason: counting it would let one locked-out account's still-running client
 * spend the bucket and refuse everyone sharing its edge IP.
 *
 * `isCurrentlyLimited`, not `isRateLimited`, so the pre-work gate does not
 * itself count; failures are recorded explicitly on the branches below.
 */
function isUserinfoRateLimited(req: express.Request): boolean {
  return authRateLimiter.isCurrentlyLimited(userinfoRateLimitIdentifier(req));
}

function recordUserinfoFailure(req: express.Request): void {
  authRateLimiter.recordFailedAttempt(userinfoRateLimitIdentifier(req));
}

/**
 * Render a row timestamp for `detail`, tolerating a missing or null value.
 *
 * Local twin of the helper in ./token.ts, deliberately not shared: hoisting a
 * one-line formatter into `lib/audit` would put a router detail in the audit
 * library's API for no gain. `refresh_token_expires_at` is genuinely nullable,
 * and an emitter that called `.toISOString()` straight would turn one
 * unexpected null into a 500 on a request that was already being refused.
 */
function isoOrNull(value: Date | null | undefined): string | null {
  return value instanceof Date ? value.toISOString() : null;
}

/**
 * Record that an EXPIRED access token was presented, once per credential.
 *
 * The expired branch answers 401 and leaves the row alone: the refresh token in
 * the same row stays usable, and `cleanupExpired` reaps the row when the whole
 * chain is dead. Until this emitter existed the branch wrote nothing anywhere,
 * so a stale credential left no trace of when its chain had been minted. This
 * is the same record, and the same reasoning, as the expired-introspect branch
 * in ./token.ts, whose `emitTokenLifecycle` header carries the full
 * emit/no-emit doctrine.
 *
 * It requires a token this server issued and still holds, so an invented
 * string never reaches it. What bounds it is `firstExpiredTokenSighting`: the
 * delete that used to make a replay write nothing is gone, so the gate gives
 * one row per credential per process instead. The failure limiter on
 * this route bounds the request rate on top of that.
 *
 * `oauth.token.userinfo` rather than `oauth.userinfo`: the subject of the event
 * is the token, and this endpoint is the second half of the same token-metadata
 * plane as `oauth.token.introspect`. Keeping the prefix keeps one credential's
 * whole life queryable with `action LIKE 'oauth.token.%'`.
 *
 * The token is recorded ONLY as a sha256 + last-4 fingerprint, matching every
 * other emitter on this plane, so it stays joinable to the `oauth.token.issue`
 * row that minted it without the append-only table ever holding the credential.
 */
function emitExpiredAccessToken(
  req: express.Request,
  tokenData: {
    client_id: string;
    user_id: string;
    created_at?: Date | null;
    expires_at?: Date | null;
    refresh_token_expires_at?: Date | null;
  },
  token: string,
): void {
  const fingerprint = credentialFingerprint(token);
  if (!firstExpiredTokenSighting("oauth.token.userinfo", fingerprint.sha256)) {
    return;
  }
  const audit = auditRequestContext(req);
  emit({
    actor_type: "user",
    actor_id: tokenData.user_id,
    actor_label: null,
    actor_ip: audit.actor_ip,
    actor_user_agent: audit.actor_user_agent,
    action: "oauth.token.userinfo",
    target_type: "oauth_client",
    target_id: tokenData.client_id,
    outcome: "failure",
    request_id: audit.request_id,
    http_status: 401,
    detail: {
      token_sha256: fingerprint.sha256,
      token_last4: fingerprint.last4,
      reason: "access_token_expired",
      token_type: "access_token",
      created_at: isoOrNull(tokenData.created_at),
      expires_at: isoOrNull(tokenData.expires_at),
      // The refresh token lives in the same row and is NOT touched here; the
      // value says how long it stays usable after this access token aged out.
      refresh_token_expires_at: isoOrNull(tokenData.refresh_token_expires_at),
    },
  });
}

/**
 * OAuth 2.0 UserInfo Endpoint
 * Returns information about the authenticated user
 */
userinfoRouter.get("/oauth/userinfo", async (req, res) => {
  try {
    // Runs before the token lookup, so an over-budget caller is refused for
    // free. Only failures below record against the budget, so a caller with a
    // real token is never throttled.
    if (isUserinfoRateLimited(req)) {
      logger.info(
        "[RATE LIMIT] /oauth/userinfo rate limited after repeated unresolvable tokens",
      );
      return res.status(429).json({
        error: "too_many_requests",
        error_description:
          "Too many failed token lookups. Please try again later.",
      });
    }

    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      recordUserinfoFailure(req);
      return res.status(401).json({
        error: "invalid_token",
        error_description: "Missing or invalid authorization header",
      });
    }

    const token = authHeader.substring(7); // Remove "Bearer " prefix

    // Validate MCP token format
    if (!token.startsWith("mcp_token_")) {
      recordUserinfoFailure(req);
      return res.status(401).json({
        error: "invalid_token",
        error_description: "Invalid access token format",
      });
    }

    // Look up token data (in production, this should validate signature and lookup in database)
    const tokenData = await oauthRepository.getAccessToken(token);
    if (!tokenData) {
      recordUserinfoFailure(req);
      return res.status(401).json({
        error: "invalid_token",
        error_description: "Token not found or expired",
      });
    }

    // Check if token has expired
    if (Date.now() > tokenData.expires_at.getTime()) {
      // Counted: an expired token resolves to nothing, and a caller replaying
      // one indefinitely is the shape being bounded. A real client stops
      // presenting it once it refreshes.
      recordUserinfoFailure(req);
      // Never awaited: `emit` is fire-and-forget by contract. The row is left
      // in place, so the refresh token stored with it keeps working and
      // `cleanupExpired` reaps the row when the whole chain has expired.
      emitExpiredAccessToken(req, tokenData, token);
      return res.status(401).json({
        error: "invalid_token",
        error_description: "Access token has expired",
      });
    }

    // `users.disabled` enforcement (migration 0027), same reasoning as the
    // introspect endpoint next door in token.ts. Access tokens live 24h in
    // this fork and this handler reads the token row alone, so a locked-out
    // account's outstanding token would otherwise keep answering with its
    // identity claims — `sub`, email, username and granted scope — to anyone
    // holding it.
    //
    // Answered with this handler's existing invalid-token 401 rather than a
    // new "account disabled" error: the token genuinely is invalid for this
    // account now, OAuth clients already treat 401 here as "re-authorize"
    // (where the authorize handler refuses them again), and reusing the
    // unknown-token wording keeps a disabled account indistinguishable on the
    // wire from a token that never existed. The row is not deleted — disable
    // is reversible; Revoke is what deletes.
    if (await usersRepository.isDisabled(tokenData.user_id)) {
      logger.warn(
        `[oauth] userinfo rejected reason=disabled user=${tokenData.user_id}`,
      );
      return res.status(401).json({
        error: "invalid_token",
        error_description: "Token not found or expired",
      });
    }

    // For MCP tokens, return basic user info based on the user_id stored with the token
    // In a real implementation, you would fetch actual user data from the database
    res.json({
      sub: tokenData.user_id,
      email: `user-${tokenData.user_id}@metamcp.local`,
      name: `MetaMCP User ${tokenData.user_id}`,
      preferred_username: `user_${tokenData.user_id}`,
      scope: tokenData.scope,
    });
  } catch (error) {
    logger.error("Error in OAuth userinfo endpoint:", describeDbError(error));
    res.status(500).json({
      error: "server_error",
      error_description: "Internal server error",
    });
  }
});

export default userinfoRouter;
