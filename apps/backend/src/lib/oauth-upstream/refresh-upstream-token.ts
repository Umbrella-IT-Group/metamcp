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
// Concurrency: an in-process per-server mutex (`inFlightRefreshes`)
// collapses simultaneous refreshes for one server into one token request, so
// a provider that rotates refresh tokens does not reject the second attempt
// with `invalid_grant`. `expectedAccessToken` lets a caller that saw a token
// fail pick up the one another connection already stored instead of
// refreshing again. The mutex is per process; the gateway runs one.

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
import { createGuardedFetch } from "../metamcp/url-guard";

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
    | "failed";
  tokens?: StoredUpstreamTokens;
  error?: string;
}

// Authorization-server requests go through the same guard as the pooled data
// plane: pinned sockets, no cloud-metadata address, no cross-origin redirect.
// Private ranges stay allowed because a self-hosted backend can be its own
// authorization server.
const createTokenFetch = (): FetchLike =>
  createGuardedFetch({
    allowPrivateAddresses: true,
    refuseCrossOriginRedirect: true,
  });

// Exposed for tests; production code does not read it.
export const inFlightRefreshes = new Map<string, Promise<RefreshResult>>();

// The SDK compares issuers as parsed URLs and tolerates one trailing slash.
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
  fetchFn?: FetchLike,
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
        fetchFn ?? createTokenFetch(),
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
  fetchFn: FetchLike,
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

  let refreshed;
  try {
    const metadata = await discoverAuthorizationServerMetadata(issuer, {
      fetchFn,
    });
    const { resource, mismatch } = await resolveResource(
      serverParams.url,
      fetchFn,
    );
    if (mismatch) {
      return { status: "failed", error: "resource_mismatch" };
    }
    refreshed = await refreshAuthorization(issuer, {
      metadata,
      clientInformation: {
        client_id: clientInformation.client_id,
        ...(typeof clientInformation.client_secret === "string" && {
          client_secret: clientInformation.client_secret,
        }),
      },
      refreshToken: current.refresh_token,
      resource,
      fetchFn,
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
    const updated = await oauthSessionsRepository.update({
      mcp_server_uuid: serverParams.uuid,
      tokens,
    });
    if (!updated) {
      // The session was removed meanwhile (server deleted or moved): do not
      // recreate it.
      return { status: "no_session" };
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
