// Server-side refresh of a backend server's OAuth access token.
//
// The Inspector obtains the token in the browser (SDK `auth()`, see
// apps/frontend/lib/oauth-callback.ts) and stores it in `oauth_sessions`. The
// pooled connections then send that access token for as long as they live,
// and nothing on the server ever renewed it: an upstream whose tokens last an
// hour went dark an hour after authorization until someone reopened the
// Inspector. This module renews it with the stored refresh token and writes
// the new token back to the same row.
//
// Issuer binding (GHSA-6qxp-vccf-f47h). The SDK stamps `issuer`, the
// authorization server URL it discovered, on the tokens and the client
// information it saves, and the browser refuses to present an unstamped
// refresh token to any authorization server. This module keeps the same rule
// and is stricter: it refreshes only against the stamped issuer, never one
// rediscovered from what the backend advertises now, and only when the client
// information carries the same stamp. An unstamped token is not refreshed;
// the Inspector asks for a new authorization once it expires.
//
// Token endpoint (RFC 8414 §3.3). The authorization server metadata is used
// only when its `issuer` is the stamped issuer, and its `token_endpoint` only
// when it is https on the issuer's own origin, or on an origin listed in
// UPSTREAM_OAUTH_TOKEN_ORIGINS. The metadata document and the token request
// go through the url-guard in its strict posture: an address in a private,
// loopback or metadata range is refused, and so is any cross-origin redirect.
// Anything else is not refreshed.
//
// Writes are compare-and-swap (`replaceTokensIfUnchanged`): the new token is
// stored only if the row still holds the session id, access token, refresh
// token and client registration this refresh read. A re-authorization from
// the Inspector (which writes a new client registration before its tokens), a
// session deleted and recreated, or another refresh that landed first wins,
// and this result is discarded in favour of what the row holds now.
//
// Concurrency: an in-process per-server mutex (`inFlightRefreshes`)
// collapses simultaneous refreshes for one server into one token request, so
// a provider that rotates refresh tokens does not reject the second attempt
// with `invalid_grant`. `expectedAccessToken` lets a caller that saw a token
// fail pick up the one another connection already stored instead of
// refreshing again. Across processes there is no lock: the gateway runs as
// one instance, and the compare-and-swap still keeps a second instance from
// overwriting newer credentials (the loser's refresh fails or is discarded).
// A Postgres advisory lock was not used because it would hold a transaction,
// and a pool connection, open across the provider's token request.

import {
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
  refreshAuthorization,
} from "@modelcontextprotocol/sdk/client/auth.js";
import { checkResourceAllowed } from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import { oauthSessionsRepository } from "../../db/repositories/oauth-sessions.repo";
import {
  createGuardedFetch,
  type McpUrlGuardOptions,
} from "../metamcp/url-guard";

export type ServerRef = Pick<ServerParameters, "uuid" | "name" | "url">;

export interface StoredUpstreamTokens {
  access_token: string;
  token_type: string;
  expires_in?: number;
  scope?: string;
  refresh_token?: string;
  issuer?: string;
  // Unix seconds, set here when a refreshed token is stored.
  obtained_at?: number;
  [key: string]: unknown;
}

export interface RefreshResult {
  status:
    | "refreshed"
    | "no_session"
    | "no_refresh_token"
    | "unbound"
    | "no_client_id"
    | "issuer_mismatch"
    | "untrusted_token_endpoint"
    | "failed";
  tokens?: StoredUpstreamTokens;
  error?: string;
}

export interface RefreshFetches {
  /**
   * Authorization-server requests (metadata document and token request):
   * the guard's strict posture, so a private, loopback or metadata address is
   * refused, and no cross-origin redirect is followed.
   */
  authorizationServer: FetchLike;
  /**
   * The backend's protected resource metadata (a GET that carries nothing):
   * the pooled data plane's posture, because the backend itself is usually an
   * internal service.
   */
  resourceServer: FetchLike;
}

export const TOKEN_ORIGINS_ENV = "UPSTREAM_OAUTH_TOKEN_ORIGINS";

/**
 * The production fetches. `seams` (resolver and transport) exist for tests,
 * which drive the real guard without a network.
 */
export const createRefreshFetches = (
  seams: Pick<McpUrlGuardOptions, "lookup" | "baseFetch"> = {},
): RefreshFetches => ({
  authorizationServer: createGuardedFetch({
    ...seams,
    allowedHosts: [],
    refuseCrossOriginRedirect: true,
  }),
  resourceServer: createGuardedFetch({
    ...seams,
    allowPrivateAddresses: true,
    refuseCrossOriginRedirect: true,
  }),
});

/**
 * Extra origins a token endpoint may live on, from UPSTREAM_OAUTH_TOKEN_ORIGINS
 * (comma-separated `https://host[:port]`). For a provider whose token endpoint
 * is on another host than its issuer. Entries that are not https origins are
 * ignored.
 */
export function allowedTokenOrigins(
  raw: string | undefined = process.env[TOKEN_ORIGINS_ENV],
): ReadonlySet<string> {
  const origins = new Set<string>();
  for (const entry of (raw ?? "").split(",")) {
    const value = entry.trim();
    if (!value) continue;
    try {
      const url = new URL(value);
      if (url.protocol === "https:") origins.add(url.origin);
    } catch {
      // Not a URL: ignored.
    }
  }
  return origins;
}

/**
 * The token endpoint to post to, or undefined when the metadata does not
 * speak for the stamped issuer or names an endpoint outside the issuer's
 * origin (and the allowlist).
 */
export function trustedTokenEndpoint(
  metadata: { issuer?: unknown; token_endpoint?: unknown } | undefined,
  issuer: string,
  extraOrigins: ReadonlySet<string> = allowedTokenOrigins(),
): string | undefined {
  if (
    !metadata ||
    typeof metadata.issuer !== "string" ||
    !issuersMatch(metadata.issuer, issuer) ||
    typeof metadata.token_endpoint !== "string"
  ) {
    return undefined;
  }
  let endpoint: URL;
  let issuerOrigin: string;
  try {
    endpoint = new URL(metadata.token_endpoint);
    issuerOrigin = new URL(issuer).origin;
  } catch {
    return undefined;
  }
  if (endpoint.protocol !== "https:") return undefined;
  if (endpoint.origin !== issuerOrigin && !extraOrigins.has(endpoint.origin)) {
    return undefined;
  }
  return endpoint.href;
}

// Exposed for tests; production code does not read it.
export const inFlightRefreshes = new Map<string, Promise<RefreshResult>>();

// Issuers compare as parsed URLs, tolerating one trailing slash, as the SDK
// compares them: the stamp is the URL the SDK discovered (`String(new URL())`
// adds the slash) and a metadata `issuer` is usually written without it.
export function issuersMatch(a: string, b: string): boolean {
  let [x, y] = [a, b];
  try {
    [x, y] = [new URL(a).href, new URL(b).href];
  } catch {
    // Not two URLs: compared as written.
  }
  return (
    x === y ||
    (x.endsWith("/") && x.slice(0, -1) === y) ||
    (y.endsWith("/") && y.slice(0, -1) === x)
  );
}

// Never log an error object or message: a database error carries the query
// parameters (the tokens) and a token-endpoint error carries the provider's
// text.
const errorName = (error: unknown) =>
  error instanceof Error ? error.name : typeof error;

const oauthErrorCode = (error: unknown): string | undefined => {
  const code = (error as { errorCode?: unknown } | null)?.errorCode;
  return typeof code === "string" ? code : undefined;
};

export async function tryRefreshUpstreamTokens(
  serverParams: ServerRef,
  expectedAccessToken?: string,
  fetches?: RefreshFetches,
  now: () => number = Date.now,
): Promise<RefreshResult> {
  const inFlight = inFlightRefreshes.get(serverParams.uuid);
  if (inFlight) {
    return inFlight;
  }
  const promise = (async () => {
    try {
      return await doRefresh(
        serverParams,
        expectedAccessToken,
        fetches ?? createRefreshFetches(),
        now,
      );
    } finally {
      inFlightRefreshes.delete(serverParams.uuid);
    }
  })();
  inFlightRefreshes.set(serverParams.uuid, promise);
  return promise;
}

// RFC 8707 resource indicator, chosen as the SDK's `auth()` chooses it: the
// protected resource metadata's `resource` when the backend publishes one
// that covers its URL, none when it publishes no metadata.
async function resolveResource(
  serverUrl: string,
  fetchFn: FetchLike,
): Promise<{ resource?: string; mismatch?: true }> {
  let resourceMetadata;
  try {
    resourceMetadata = await discoverOAuthProtectedResourceMetadata(
      serverUrl,
      {},
      fetchFn,
    );
  } catch {
    return {};
  }
  if (
    !checkResourceAllowed({
      requestedResource: new URL(serverUrl),
      configuredResource: resourceMetadata.resource,
    })
  ) {
    return { mismatch: true };
  }
  return { resource: resourceMetadata.resource };
}

async function doRefresh(
  serverParams: ServerRef,
  expectedAccessToken: string | undefined,
  fetches: RefreshFetches,
  now: () => number,
): Promise<RefreshResult> {
  const label = `server=${serverParams.uuid} (${serverParams.name})`;
  if (!serverParams.url) {
    return { status: "no_session" };
  }

  const session = await oauthSessionsRepository.findByMcpServerUuid(
    serverParams.uuid,
  );
  const current = session?.tokens as StoredUpstreamTokens | null | undefined;
  if (!session || typeof current?.access_token !== "string") {
    return { status: "no_session" };
  }
  if (
    expectedAccessToken !== undefined &&
    current.access_token !== expectedAccessToken
  ) {
    return { status: "refreshed", tokens: current };
  }
  if (typeof current.refresh_token !== "string") {
    return { status: "no_refresh_token" };
  }
  if (typeof current.issuer !== "string") {
    return { status: "unbound" };
  }
  const issuer = current.issuer;

  const clientInformation = session.client_information as {
    client_id?: unknown;
    client_secret?: unknown;
    issuer?: unknown;
  } | null;
  if (typeof clientInformation?.client_id !== "string") {
    return { status: "no_client_id" };
  }
  if (
    typeof clientInformation.issuer !== "string" ||
    !issuersMatch(clientInformation.issuer, issuer)
  ) {
    return { status: "issuer_mismatch" };
  }

  const refreshToken = current.refresh_token;
  let refreshed;
  try {
    const metadata = await discoverAuthorizationServerMetadata(issuer, {
      fetchFn: fetches.authorizationServer,
    });
    const tokenEndpoint = trustedTokenEndpoint(metadata, issuer);
    if (!metadata || !tokenEndpoint) {
      logger.warn(
        `[oauth] upstream token not refreshed — ${label}: the authorization server metadata does not match the stored issuer or names a token endpoint outside its origin`,
      );
      return { status: "untrusted_token_endpoint" };
    }
    const { resource, mismatch } = await resolveResource(
      serverParams.url,
      fetches.resourceServer,
    );
    if (mismatch) {
      return { status: "failed", error: "resource_mismatch" };
    }
    refreshed = await refreshAuthorization(issuer, {
      metadata: { ...metadata, token_endpoint: tokenEndpoint },
      clientInformation: {
        client_id: clientInformation.client_id,
        ...(typeof clientInformation.client_secret === "string" && {
          client_secret: clientInformation.client_secret,
        }),
      },
      refreshToken,
      resource,
      fetchFn: fetches.authorizationServer,
    });
  } catch (error) {
    const code = oauthErrorCode(error) ?? errorName(error);
    logger.warn(`[oauth] upstream token refresh failed — ${label}: ${code}`);
    return { status: "failed", error: code };
  }

  const tokens: StoredUpstreamTokens = {
    ...refreshed,
    issuer,
    obtained_at: Math.floor(now() / 1000),
  };
  try {
    const written = await oauthSessionsRepository.replaceTokensIfUnchanged({
      sessionUuid: session.uuid,
      mcpServerUuid: serverParams.uuid,
      expectedAccessToken: current.access_token,
      expectedRefreshToken: refreshToken,
      expectedClientInformation: session.client_information,
      tokens,
    });
    if (!written) {
      // The row changed while the token request was out: a re-authorization,
      // another refresh, or the session was removed (and maybe recreated).
      // What the row holds now wins; this result is discarded.
      const latest = await oauthSessionsRepository.findByMcpServerUuid(
        serverParams.uuid,
      );
      const latestTokens = latest?.tokens as
        | StoredUpstreamTokens
        | null
        | undefined;
      logger.info(
        `[oauth] upstream token refresh discarded — ${label}: the session changed meanwhile`,
      );
      if (!latest || typeof latestTokens?.access_token !== "string") {
        return { status: "no_session" };
      }
      return { status: "refreshed", tokens: latestTokens };
    }
  } catch (error) {
    logger.error(
      `[oauth] upstream token refresh could not be stored — ${label}: ${errorName(error)}`,
    );
    return { status: "failed", error: "persist_failed" };
  }

  logger.info(`[oauth] upstream token refreshed — ${label}`);
  return { status: "refreshed", tokens };
}
