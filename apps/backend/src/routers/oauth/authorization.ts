import { isIP } from "node:net";

import { isOAuthClientApproved, type OAuthClient } from "@repo/zod-types";
import { randomBytes } from "crypto";
import express from "express";

import { decideAnonymousDenialRow } from "@/lib/audit/anonymous-denial-budget";
import {
  auditRequestContext,
  clampAuditText,
  emit,
} from "@/lib/audit/audit-emitter";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { auth } from "../../auth";
import { oauthRepository, usersRepository } from "../../db/repositories";
import { resolveCimdClient } from "./cimd";
import {
  CIMD_CLIENT_REFUSED_ERROR,
  cimdClientIdHost,
  isCimdEnabled,
  isCimdRowBlocked,
  looksLikeCimdClientId,
} from "./cimd-config";
import {
  CLIENT_NOT_APPROVED_ERROR,
  CLIENT_NOT_APPROVED_HTTP_STATUS,
  sendClientNotApprovedPage,
} from "./client-not-approved-page";
import { sendLoopbackConsentSuccess } from "./consent-success-page";
import {
  CONSENT_MARKER_MARGIN_MS,
  CONSENT_REQUEST_TTL_MS,
  consentCsrfCookieName,
  readCookieValues,
  safeEquals,
  signConsentRequest,
  verifyConsentRequest,
} from "./consent-token";
import { getOAuthDcrMode } from "./dcr-mode";
import {
  generateSecureAuthCode,
  getBaseUrl,
  getIssuerIdentifier,
  GRANTED_OAUTH_SCOPE,
  isAllowedRedirectUri,
  isConsentDecisionRateLimited,
  isLoopbackRedirectUri,
  isWebClientWithoutSecret,
  type OAuthParams,
  oauthRouterOptions,
  rateLimitAuth,
  validateRedirectUri,
} from "./utils";

const authorizationRouter = express.Router(oauthRouterOptions);

/**
 * Frontend path of the consent screen.
 *
 * Deliberately NOT `/oauth/consent`: everything under `/oauth` belongs to the
 * backend, and the web app's page list (packages/zod-types/src/web-routes.ts)
 * names no page there. A path outside that prefix gets the normal locale
 * redirect and session check.
 */
const CONSENT_PAGE_PATH = "/consent";

/** Authorization code lifetime for a non-loopback redirect_uri. */
export const AUTH_CODE_TTL_MS = 10 * 60 * 1000;

/**
 * Authorization code lifetime for a loopback redirect_uri (RFC 8252 section
 * 7.3). On a loopback flow the gateway shows the code on its own page so a
 * person can copy it into a client on another machine (the headless
 * `claude mcp login --no-browser` path), which also makes the code something a
 * person can be talked into sending to someone else. A shorter life narrows
 * how long such a code stays redeemable; five minutes still leaves time to
 * copy and paste. A non-loopback redirect delivers the code by browser
 * redirect and keeps the standard ten minutes.
 */
export const LOOPBACK_AUTH_CODE_TTL_MS = 5 * 60 * 1000;

/**
 * The lifetime of a code minted for `redirectUri`, counted from approval.
 * Separate from CONSENT_REQUEST_TTL_MS (./consent-token), which bounds how
 * long the consent request itself may wait for a decision.
 */
export function authorizationCodeTtlMs(redirectUri: string): number {
  return isLoopbackRedirectUri(redirectUri)
    ? LOOPBACK_AUTH_CODE_TTL_MS
    : AUTH_CODE_TTL_MS;
}

/**
 * Longest client_name echoed to the consent screen. `client_name` is
 * attacker-controlled — `/oauth/register` is anonymous dynamic registration —
 * so it is clamped for the same reason token.ts clamps it in log lines: a
 * caller does not get to decide how much of someone else's screen it occupies.
 */
const MAX_DISPLAYED_CLIENT_NAME = 100;

/**
 * Resolve the better-auth session user for a request, or null.
 *
 * Every consent-flow endpoint re-resolves the session itself rather than
 * trusting anything carried in the request: the whole point of the fix is that
 * a code is bound to the human who is signed in at the moment of approval.
 */
async function resolveSessionUserId(
  req: express.Request,
): Promise<string | null> {
  return (await resolveSession(req))?.userId ?? null;
}

/**
 * The better-auth session behind a request: its user id and session id, or
 * null. The consent decision needs the session id as well, to re-check that
 * this exact session still exists once it holds the user's OAuth credential
 * lock (see the decision handler).
 */
async function resolveSession(
  req: express.Request,
): Promise<{ userId: string; sessionId: string | null } | null> {
  if (!req.headers.cookie) return null;

  try {
    const sessionUrl = new URL("/api/auth/get-session", getBaseUrl(req));
    const headers = new Headers();
    headers.set("cookie", req.headers.cookie);

    const sessionResponse = await auth.handler(
      new Request(sessionUrl.toString(), { method: "GET", headers }),
    );

    if (!sessionResponse.ok) return null;

    const sessionData = (await sessionResponse.json()) as {
      user?: { id: string };
      session?: { id?: unknown };
    };

    const userId = sessionData?.user?.id;
    if (!userId) return null;
    const sessionId = sessionData?.session?.id;
    return {
      userId,
      sessionId: typeof sessionId === "string" ? sessionId : null,
    };
  } catch (error) {
    logger.info("OAuth session verification failed:", describeDbError(error));
    return null;
  }
}

/**
 * `Secure` is derived from the resolved base URL rather than hardcoded: APP_URL
 * is mandatory (auth.ts hard-fails without it) and server-controlled, so this
 * is `true` on the real deployment and `false` only for a plain-http local
 * stack — where a hardcoded `Secure` would make the browser drop the cookie and
 * every consent silently fail the CSRF check.
 */
function consentCookieOptions(req: express.Request) {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    secure: getBaseUrl(req).startsWith("https://"),
    // `__Host-` requires exactly this path and no Domain attribute.
    path: "/",
  };
}

/** The cookie name for one consent request — see consentCsrfCookieName. */
function consentCookieName(req: express.Request, cid: string): string {
  return consentCsrfCookieName(getBaseUrl(req).startsWith("https://"), cid);
}

function clearConsentCookie(
  req: express.Request,
  res: express.Response,
  cid: string,
) {
  res.clearCookie(consentCookieName(req, cid), consentCookieOptions(req));
}

/**
 * Record a consent decision.
 *
 * POST /oauth/authorize/decision is the ONLY place this server mints an
 * authorization code, so it is the only place a human grants a client access
 * to their account here — which makes it the single highest-value row in the
 * OAuth half of the taxonomy. Credential-theft abuse turns on exactly this
 * chain (code -> 24h access token -> 365d refresh token) at a time when there
 * was no consent screen at all and nothing anywhere recorded that a grant had
 * happened.
 *
 * Fire-and-forget through `emit`; never awaited, never able to fail the
 * redirect it describes.
 */
function emitConsentDecision(
  req: express.Request,
  params: {
    granted: boolean;
    userId: string | null;
    clientId: string;
    redirectUri: string;
    httpStatus: number;
    /** Which branch refused, for the denied rows. Omitted on a grant. */
    reason?: string;
  },
): void {
  const audit = auditRequestContext(req);
  emit({
    actor_type: "user",
    actor_id: params.userId,
    actor_label: null,
    actor_ip: audit.actor_ip,
    actor_user_agent: audit.actor_user_agent,
    action: params.granted ? "oauth.authorize.grant" : "oauth.authorize.denied",
    target_type: "oauth_client",
    target_id: params.clientId,
    outcome: params.granted ? "success" : "denied",
    request_id: audit.request_id,
    http_status: params.httpStatus,
    // The redirect_uri is WHERE the code was sent, which is the field that
    // separates a legitimate grant from one aimed at an attacker's host, and
    // it is registration metadata rather than a secret. The authorization
    // code itself is never recorded.
    detail: {
      redirect_uri: params.redirectUri,
      ...(params.reason ? { reason: params.reason } : {}),
    },
  });
}

/**
 * Record an authorization attempt refused because the client is not approved.
 *
 * Bounded fields only: the client id is the target, the registered callback
 * and the status are clamped, and nothing from the signed request, the
 * consent cookie, a code or a verifier is recorded (none exists on this path).
 * The actor is the signed-in user when there is one, so an administrator can
 * see who was trying to connect with a pending client; otherwise anonymous.
 */
function emitClientNotApproved(
  req: express.Request,
  params: {
    userId: string | null;
    clientId: string;
    status: unknown;
    redirectUri: string;
  },
): void {
  const audit = auditRequestContext(req);

  // A refusal with no signed-in user is anonymous, so it is bounded: collapsed
  // per (address, route, reason) and capped per hour, with the counts carried
  // on the next row written. One tied to a signed-in user is always written.
  // Only the row is skipped; the page the caller receives is unchanged. See
  // lib/audit/anonymous-denial-budget.
  let budgetCounts: { suppressed: number; droppedByCeiling: number } | null =
    null;
  if (!params.userId) {
    const budget = decideAnonymousDenialRow({
      surface: "oauth_authorize",
      clientAddress: audit.actor_ip,
      target: "/oauth/authorize",
      reason: "client_not_approved",
    });
    if (!budget.report) return;
    budgetCounts = {
      suppressed: budget.suppressed,
      droppedByCeiling: budget.droppedByCeiling,
    };
  }

  emit({
    actor_type: params.userId ? "user" : "anonymous",
    actor_id: params.userId,
    actor_label: null,
    actor_ip: audit.actor_ip,
    actor_user_agent: audit.actor_user_agent,
    action: "oauth.authorize.client_not_approved",
    target_type: "oauth_client",
    target_id: clampAuditText(params.clientId, 128),
    outcome: "denied",
    request_id: audit.request_id,
    http_status: CLIENT_NOT_APPROVED_HTTP_STATUS,
    detail: {
      approval_status: clampAuditText(params.status, 32),
      redirect_uri: clampAuditText(params.redirectUri, 512),
      ...(budgetCounts
        ? {
            suppressed_since_last: budgetCounts.suppressed,
            dropped_by_ceiling: budgetCounts.droppedByCeiling,
          }
        : {}),
    },
  });
}

/**
 * OAuth 2.0 Authorization Endpoint
 * Handles authorization requests from MCP clients
 */
authorizationRouter.get("/oauth/authorize", rateLimitAuth, async (req, res) => {
  try {
    const {
      response_type,
      client_id,
      redirect_uri,
      state,
      code_challenge,
      code_challenge_method,
    } = req.query;

    // No scope or state: `state` is the client's own secret-like value.
    logger.info("OAuth authorize request:", {
      response_type,
      client_id,
      redirect_uri,
      code_challenge_method,
    });

    // Validate required parameters
    if (response_type !== "code") {
      return res.status(400).json({
        error: "unsupported_response_type",
        error_description: "Only 'code' response type is supported",
      });
    }

    if (!client_id || !redirect_uri) {
      return res.status(400).json({
        error: "invalid_request",
        error_description:
          "Missing required parameters: client_id or redirect_uri",
      });
    }

    // OAuth 2.1 Security: Enforce PKCE for all clients
    if (!code_challenge || !code_challenge_method) {
      return res.status(400).json({
        error: "invalid_request",
        error_description:
          "PKCE parameters (code_challenge and code_challenge_method) are required per OAuth 2.1",
      });
    }

    // Validate PKCE method. S256 only: the AS metadata advertises S256 as the
    // sole supported method, and "plain" gives no protection against code
    // interception (the challenge equals the verifier and rides in this query
    // string), so accepting it here would contradict the metadata and let an
    // anonymously registered client drive an unprotected flow. Rejected through
    // the standard invalid_request error path.
    if (code_challenge_method !== "S256") {
      return res.status(400).json({
        error: "invalid_request",
        error_description: "Unsupported code_challenge_method. Supported: S256",
      });
    }

    // OAuth 2.1 Security: Validate redirect URI format
    if (!validateRedirectUri(redirect_uri as string)) {
      return res.status(400).json({
        error: "invalid_request",
        error_description: "Invalid redirect_uri format or insecure scheme",
      });
    }

    // The registration-time host allowlist, applied AGAIN at authorize.
    //
    // Registration is where this rule was first enforced, and enforcing it only
    // there leaves a gap with a specific shape: the check binds the rows written
    // AFTER it shipped, and says nothing about a row that was already in
    // `oauth_clients`. `/oauth/register` is anonymous, so anything registered
    // before the allowlist existed — or through any future path that writes a
    // client row — reaches this endpoint with whatever redirect_uri it stored,
    // and the only remaining check below is that the URI is one of the client's
    // OWN registered values. For an attacker-registered client that is trivially
    // true. Re-checking here means a code cannot be sent to an off-allowlist
    // host no matter how the client row got there.
    //
    // Defense in depth, not a fix for a live hole: the store was verified clean
    // (zero off-allowlist rows) when this landed. It is kept IN ADDITION to
    // validateRedirectUri above rather than replacing it, so nothing this
    // endpoint used to refuse becomes acceptable — notably the production
    // loopback rule, which only that checker has.
    //
    // `error` and the leading sentence are byte-identical to the refusal above;
    // the parenthesised reason is appended for the same reason it is at
    // registration, so an operator can tell WHICH rule refused the URI.
    const allowlistCheck = isAllowedRedirectUri(redirect_uri);
    if (!allowlistCheck.ok) {
      return res.status(400).json({
        error: "invalid_request",
        error_description: `Invalid redirect_uri format or insecure scheme (${allowlistCheck.reason})`,
      });
    }

    // Validate client_id against registered clients
    let clientData = await oauthRepository.getClient(client_id as string);
    const finalClientId = client_id as string; // Track which client_id to use

    // Client ID Metadata Documents (migration 0046). Dormant unless an
    // operator set OAUTH_CIMD_ALLOWED_CLIENTS: with the list empty and no
    // `cimd` row stored, neither branch below runs and everything after this
    // block is byte-identical to before.
    //
    // The row is read first and handed to the resolver, so the resolver never
    // reads the table and a row that is NOT a `cimd` row (an admin client, a
    // dynamic registration, a psql-seeded row that happens to have a URL-shaped
    // id) never enters it and is never touched.
    //
    // Every refusal below answers with ONE fixed body whatever the reason: a
    // distinct text per reason would tell an anonymous caller which URLs are
    // allowlisted and which addresses this host can reach. The reason goes to
    // the audit row and the log.
    if (
      isCimdEnabled() &&
      looksLikeCimdClientId(client_id) &&
      (!clientData || clientData.registration_source === "cimd")
    ) {
      const resolved = await resolveCimdClient(client_id, {
        existing: clientData,
        redirectUri: redirect_uri as string,
        req,
      });
      if (!resolved.ok) {
        return res.status(400).json(CIMD_CLIENT_REFUSED_ERROR);
      }
      clientData = resolved.client;
    } else if (isCimdRowBlocked(clientData)) {
      // A `cimd` row left behind after its allowlist entry was removed, or the
      // list cleared: refused here, at consent info, at the decision and at the
      // token endpoint, so clearing the list stops new authorizations and
      // refreshes without deleting anything.
      logger.warn(
        `[oauth] authorize refused reason=cimd_not_admitted client=${JSON.stringify(finalClientId.slice(0, 200))}`,
      );
      return res.status(400).json(CIMD_CLIENT_REFUSED_ERROR);
    }

    if (!clientData) {
      // Client not found. Point at self-registration only while it is
      // accepted (OAUTH_DCR_MODE pending or open), and say what it accepts:
      // local callbacks, approved by an administrator before first use.
      if (getOAuthDcrMode() === "off") {
        return res.status(400).json({
          error: "invalid_client",
          error_description:
            "Client not registered. Ask an administrator for a client.",
        });
      }
      const baseUrl = getBaseUrl(req);
      return res.status(400).json({
        error: "invalid_client",
        error_description:
          "Client not registered. Please register your client first.",
        registration_endpoint: `${baseUrl}/oauth/register`,
        documentation:
          "Applications on the local machine can register with a loopback callback (http://localhost, http://127.0.0.1 or http://[::1]) at the registration endpoint; an administrator must approve the new client before it can be authorized. Hosted applications use a client an administrator creates.",
      });
    } else {
      // Validate redirect_uri against registered redirect_uris for existing clients
      if (!clientData.redirect_uris.includes(redirect_uri as string)) {
        return res.status(400).json({
          error: "invalid_request",
          error_description: "redirect_uri is not registered for this client",
        });
      }
    }

    // Client approval (migration 0042). Only after the client and the exact
    // registered callback are validated above, and before ANY consent state
    // exists: no signed areq, no consent cookie, no redirect to consent or to
    // the client's callback. A self-registered client waits here until an
    // administrator approves it; reloading this same request afterwards
    // reaches consent with the state, callback and PKCE challenge unchanged.
    //
    // Checked before the sign-in redirect, so the person sees why the
    // connection cannot proceed without first signing in for nothing. The
    // session is still resolved (when there is a cookie) only to attribute
    // the audit row.
    if (!isOAuthClientApproved(clientData)) {
      const attemptingUserId = await resolveSessionUserId(req);
      logger.warn(
        `[oauth] authorize refused reason=client_not_approved status=${String(clientData.approval_status).slice(0, 32)} client=${finalClientId}`,
      );
      emitClientNotApproved(req, {
        userId: attemptingUserId,
        clientId: finalClientId,
        status: clientData.approval_status,
        redirectUri: redirect_uri as string,
      });
      return sendClientNotApprovedPage(res, {
        status: String(clientData.approval_status),
        clientName: (clientData.client_name || finalClientId).slice(
          0,
          MAX_DISPLAYED_CLIENT_NAME,
        ),
        clientId: finalClientId,
        redirectUri: redirect_uri as string,
      });
    }

    // An application on the web needs a client secret (isWebClientWithoutSecret).
    // Checked before anybody is asked to sign in or to approve. Every client
    // metadata document client is one of these, and gets the one answer they
    // all get.
    if (isWebClientWithoutSecret(clientData, redirect_uri as string)) {
      logger.warn(
        `[oauth] authorize refused reason=web_client_without_secret client=${JSON.stringify(finalClientId.slice(0, 200))}`,
      );
      if (clientData.registration_source === "cimd") {
        return res.status(400).json(CIMD_CLIENT_REFUSED_ERROR);
      }
      return res.status(400).json({
        error: "invalid_request",
        error_description:
          "This web application is registered without a client secret, so somebody else could finish your sign-in. Ask an administrator to create it again with a client secret.",
      });
    }

    // Store OAuth parameters for later use (using the correct client_id)
    const oauthParams: OAuthParams = {
      client_id: finalClientId,
      redirect_uri: redirect_uri as string,
      // Granted scope is server-decided, never taken from req.query. See
      // GRANTED_OAUTH_SCOPE in ./utils.
      scope: GRANTED_OAUTH_SCOPE,
      state: state ? (state as string) : undefined,
      code_challenge: code_challenge ? (code_challenge as string) : undefined,
      code_challenge_method: code_challenge_method
        ? (code_challenge_method as string)
        : undefined,
    };

    // The three values are caller text (registration stores a redirect_uri
    // verbatim), so each is JSON-quoted and bounded: a control character or a
    // newline in one cannot start a second log line.
    logger.info(
      `Using client_id: ${JSON.stringify(String(finalClientId).slice(0, 200))} (original: ${JSON.stringify(String(client_id).slice(0, 200))}) for redirect_uri: ${JSON.stringify(String(redirect_uri).slice(0, 500))}`,
    );

    const baseUrl = getBaseUrl(req);
    const userId = await resolveSessionUserId(req);

    if (!userId) {
      // Not signed in: log in, then RE-ENTER this same authorize request.
      //
      // This used to hand the browser a base64 blob of the OAuth parameters
      // and send it to /oauth/callback, which minted a code from that blob —
      // unsigned data that had round-tripped through the client. Returning to
      // /oauth/authorize keeps every parameter under the validation above and
      // leaves exactly one place in this server that mints codes.
      const loginUrl = new URL("/login", baseUrl);
      loginUrl.searchParams.set("callbackUrl", req.originalUrl);
      return res.redirect(loginUrl.toString());
    }

    // `users.disabled` enforcement (migration 0027). This handler resolves the
    // session itself through auth.handler, so neither the tRPC context guard
    // nor the auth.ts sign-in hook is on this path: without this check a
    // locked-out account still gets a signed areq and a consent screen, one
    // click away from an authorization code and the 30-day access token behind
    // it. Being disabled has to close the OAuth door too, or it only closes the
    // one nobody was using.
    //
    // Answered exactly like "not signed in" above — same /login redirect, no
    // areq signed, no CSRF cookie set — rather than with an error of its own.
    // The account learns nothing here about why, and the login it lands on is
    // where the auth.ts hook refuses it.
    if (await usersRepository.isDisabled(userId)) {
      logger.warn(
        `[oauth] authorize rejected reason=disabled client=${oauthParams.client_id} user=${userId}`,
      );
      const loginUrl = new URL("/login", baseUrl);
      loginUrl.searchParams.set("callbackUrl", req.originalUrl);
      return res.redirect(loginUrl.toString());
    }

    // Signed in — and this is the fix. Being signed in is NOT consent.
    //
    // Previously this branch minted an authorization code on the spot for any
    // registered client. Registration is anonymous, so one top-level
    // navigation to a crafted /oauth/authorize URL was enough to mint a code
    // bound to whoever happened to be signed in, delivered straight to the
    // attacker's redirect_uri. The session cookie is SameSite=Lax, so the
    // browser sends it on exactly that navigation.
    //
    // No code is minted here any more. The request is signed, tied to this
    // user with a fresh CSRF nonce, and handed to a page a human has to act
    // on; POST /oauth/authorize/decision is the only place a code appears.
    const csrf = randomBytes(32).toString("base64url");
    // Names this request's cookie. Not a secret — it only has to be unique
    // enough that two authorizations from the same browser never share a
    // cookie name. The secret is `csrf`, which lives in the cookie's value.
    const cid = randomBytes(9).toString("base64url");
    const areq = signConsentRequest({
      client_id: oauthParams.client_id,
      redirect_uri: oauthParams.redirect_uri,
      scope: GRANTED_OAUTH_SCOPE,
      state: oauthParams.state,
      code_challenge: oauthParams.code_challenge,
      code_challenge_method: oauthParams.code_challenge_method,
      user_id: userId,
      cid,
      csrf,
      exp: Date.now() + CONSENT_REQUEST_TTL_MS,
    });

    // Per-cid name: a second authorize from the same browser adds a cookie
    // rather than replacing this one, so whichever consent page the user
    // actually approves still finds its own nonce. Abandoned flows leave a
    // ~90-byte cookie behind until the TTL expires them.
    res.cookie(consentCookieName(req, cid), csrf, {
      ...consentCookieOptions(req),
      maxAge: CONSENT_REQUEST_TTL_MS,
    });

    logger.info(
      `[oauth] consent requested client=${oauthParams.client_id} user=${userId}`,
    );

    const consentUrl = new URL(CONSENT_PAGE_PATH, baseUrl);
    consentUrl.searchParams.set("areq", areq);
    res.redirect(consentUrl.toString());
  } catch (error) {
    logger.error("Error in OAuth authorize endpoint:", describeDbError(error));
    res.status(500).json({
      error: "server_error",
      error_description: "Internal server error",
    });
  }
});

/**
 * When, from where and on whose approval a self-registered client exists: what
 * lets the person at the consent screen refuse a sign-in they did not start.
 * Display only, so a failed address lookup shows as unknown, never a refusal.
 */
async function selfRegistrationFacts(client: OAuthClient) {
  // Recorded from a request header, so text that is not an address stays off
  // the consent screen.
  const registeredFromIp = await oauthRepository
    .getRegistrationIp(client.client_id)
    .then((ip) => (ip && isIP(ip) ? ip : null))
    .catch((error) => {
      logger.warn(
        "[oauth] consent info: registration address unavailable:",
        describeDbError(error),
      );
      return null;
    });
  return {
    // An age, not a timestamp: a wrong browser clock cannot make a new
    // registration look old.
    registered_seconds_ago: Math.max(
      0,
      Math.floor((Date.now() - client.created_at.getTime()) / 1000),
    ),
    registered_from_ip: registeredFromIp,
    // An approval time with no approver is written only by the registration
    // endpoint itself (policy, or development-only `open` mode). Neither is
    // set on rows approved by migration 0042.
    approval: client.approved_by
      ? "administrator"
      : client.approved_at
        ? "automatic"
        : null,
  };
}

/**
 * Consent screen data source.
 *
 * Returns the few fields the consent page shows, and only to the signed-in user
 * the request belongs to. It deliberately does NOT echo the token's internals —
 * above all the csrf nonce, whose whole value is that nothing readable by
 * script ever carries it.
 */
authorizationRouter.get("/oauth/consent/info", async (req, res) => {
  try {
    const consentRequest = verifyConsentRequest(req.query.areq);

    if (!consentRequest) {
      return res.status(400).json({
        error: "invalid_request",
        error_description:
          "Authorization request is missing, invalid, or expired",
      });
    }

    const userId = await resolveSessionUserId(req);

    if (!userId || !safeEquals(userId, consentRequest.user_id)) {
      return res.status(403).json({
        error: "access_denied",
        error_description:
          "This authorization request belongs to a different session",
      });
    }

    // `users.disabled` enforcement (migration 0027), completing the set on this
    // flow. Adversarial audit 2026-08-14 (caveat 1): the two guards that shipped
    // with Disable sit on the code-minting paths — the authorize GET and the
    // decision POST — and this endpoint had neither, so it kept describing a
    // pending authorization to an account that had just been locked out.
    //
    // The exposure is small and bounded, which is why it is a caveat and not a
    // finding: nothing is minted here, and a disabled account cannot obtain a
    // fresh areq (the authorize GET refuses it), so the only reachable window is
    // the ≤10-minute TTL tail of an areq signed before the lock. What it served
    // in that window was still real — the client_id, the display name and the
    // FULL redirect_uri of a pending grant. Closed anyway, because "disabled"
    // has to mean the same thing at every door on this flow rather than at the
    // ones someone remembered.
    //
    // Deliberately the byte-identical body of the session-mismatch branch above,
    // not a denial of its own: a distinguishable response would turn this
    // endpoint into an oracle that confirms an account is disabled to anyone
    // holding its session, and the account learns why at the login it is sent to.
    if (await usersRepository.isDisabled(userId)) {
      logger.warn(
        `[oauth] consent info withheld reason=disabled client=${consentRequest.client_id} user=${userId}`,
      );
      return res.status(403).json({
        error: "access_denied",
        error_description:
          "This authorization request belongs to a different session",
      });
    }

    const clientData = await oauthRepository.getClient(
      consentRequest.client_id,
    );

    if (!clientData) {
      return res.status(400).json({
        error: "invalid_client",
        error_description: "Client is no longer registered",
      });
    }

    // Re-checked here as well as at decision time so the page can never show a
    // destination the client is no longer registered for.
    if (!clientData.redirect_uris.includes(consentRequest.redirect_uri)) {
      return res.status(400).json({
        error: "invalid_request",
        error_description: "redirect_uri is not registered for this client",
      });
    }

    // Client approval (migration 0042), from the LIVE client row. The
    // authorize GET never signs a request for a client that is not approved,
    // but a request signed before a status change is still within its TTL;
    // it must not display a usable consent screen.
    if (!isOAuthClientApproved(clientData)) {
      logger.warn(
        `[oauth] consent info withheld reason=client_not_approved client=${consentRequest.client_id} user=${userId}`,
      );
      return res.status(403).json(CLIENT_NOT_APPROVED_ERROR);
    }

    // A client metadata document row whose allowlist entry is gone behaves as
    // a client that is no longer approved: the signed request predates the
    // change, and the screen must not offer a usable consent.
    if (isCimdRowBlocked(clientData)) {
      logger.warn(
        `[oauth] consent info withheld reason=cimd_not_admitted client=${JSON.stringify(consentRequest.client_id.slice(0, 200))} user=${userId}`,
      );
      return res.status(403).json(CLIENT_NOT_APPROVED_ERROR);
    }

    res.json({
      client_id: consentRequest.client_id,
      client_name: (clientData.client_name || consentRequest.client_id).slice(
        0,
        MAX_DISPLAYED_CLIENT_NAME,
      ),
      // The FULL redirect target, not just its host. client_name is whatever
      // an anonymous registration asked to be called, so a "Claude" claiming
      // host "claude-ai.example.com" is trivial to arrange; the destination is
      // the field that actually decides where the code goes, and a human can
      // only judge it if they see all of it.
      redirect_uri: consentRequest.redirect_uri,
      scope: consentRequest.scope,
      // Only for a client metadata document row: the host the details were
      // published from. It is the one thing the screen can say about such a
      // client that it cannot say about a self-registered one, and it is
      // all it says: the existing "approve only if you started this
      // connection" warning, the unverified-name note and the full callback
      // all stay.
      ...(clientData.registration_source === "cimd"
        ? { client_id_host: cimdClientIdHost(clientData.client_id) }
        : {}),
      // Only for a self-registered client. Other clients return exactly the
      // keys above.
      ...(clientData.registration_source === "dcr"
        ? await selfRegistrationFacts(clientData)
        : {}),
    });
  } catch (error) {
    logger.error(
      "Error in OAuth consent info endpoint:",
      describeDbError(error),
    );
    res.status(500).json({
      error: "server_error",
      error_description: "Internal server error",
    });
  }
});

/**
 * OAuth 2.0 Consent Decision Endpoint — the ONLY place this server mints an
 * authorization code.
 *
 * Four things must all hold before a code exists, and each closes a distinct
 * door:
 *   1. the areq token verifies and has not expired — the parameters are the
 *      ones /oauth/authorize validated, not ones edited in flight;
 *   2. the current session is the same user the token was issued to — one
 *      user cannot finish another's authorization;
 *   3. the oauth_consent_csrf cookie equals the nonce inside the token — the
 *      approval came from the browser this request was issued to, on a
 *      same-site POST, which is what a cross-site attacker cannot produce;
 *   4. the redirect_uri is still registered for the client — the client
 *      record may have changed since the token was signed.
 */
authorizationRouter.post("/oauth/authorize/decision", async (req, res) => {
  try {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const consentRequest = verifyConsentRequest(body.areq);

    if (!consentRequest) {
      return res.status(400).json({
        error: "invalid_request",
        error_description:
          "Authorization request is missing, invalid, or expired. Please start the connection again from your application.",
      });
    }

    const session = await resolveSession(req);
    const userId = session?.userId ?? null;

    // Counted for whoever is answering, so only once that is known: the signed
    // request says whose page it is, and somebody else who holds it must not
    // spend that person's answers. See isConsentDecisionRateLimited. An
    // unsigned body is refused above and never reaches the database.
    if (isConsentDecisionRateLimited(req, userId)) {
      logger.info(
        `[RATE LIMIT] Consent decision rate limited for user: ${userId ?? "signed out"}`,
      );
      return res.status(429).json({
        error: "too_many_requests",
        error_description:
          "Too many consent decisions. Please try again shortly.",
      });
    }

    if (!userId || !safeEquals(userId, consentRequest.user_id)) {
      return res.status(403).json({
        error: "access_denied",
        error_description:
          "This authorization request belongs to a different session",
      });
    }

    // Double submit. The cookie is httpOnly and SameSite=Lax, so a
    // cross-site page can neither read the nonce nor get the browser to
    // attach the cookie to its own POST.
    //
    // Every value sent under the name is considered, not just the first: a
    // browser will send a more specific cookie ahead of ours, so taking one
    // value would let a planted duplicate deny consent to the real user
    // forever. Accepting a match on any is not weaker — the nonce still has
    // to be produced — and `__Host-` blocks the planting route outright.
    //
    // Nothing is cleared on this branch on purpose: clearing the cookie for
    // a request that failed verification would let anyone cancel a victim's
    // pending consent by replaying a bad decision.
    // The name comes from the VERIFIED token, so the browser's other pending
    // consent cookies are simply different names and cannot interfere.
    const presentedCsrf = readCookieValues(
      req.headers.cookie,
      consentCookieName(req, consentRequest.cid),
    );

    if (!presentedCsrf.some((v) => safeEquals(v, consentRequest.csrf))) {
      logger.warn(
        `[oauth] consent rejected reason=csrf client=${consentRequest.client_id} user=${userId}`,
      );
      emitConsentDecision(req, {
        granted: false,
        userId,
        clientId: consentRequest.client_id,
        redirectUri: consentRequest.redirect_uri,
        httpStatus: 403,
        reason: "csrf",
      });
      return res.status(403).json({
        error: "access_denied",
        error_description:
          "Consent could not be verified. Please start the connection again from your application.",
      });
    }

    const clientData = await oauthRepository.getClient(
      consentRequest.client_id,
    );

    if (
      !clientData ||
      !clientData.redirect_uris.includes(consentRequest.redirect_uri)
    ) {
      clearConsentCookie(req, res, consentRequest.cid);
      return res.status(400).json({
        error: "invalid_request",
        error_description: "redirect_uri is not registered for this client",
      });
    }

    // Client approval (migration 0042), from the LIVE client row, before
    // anything is minted and before either redirect below: a refusal here
    // never sends the browser to the client's callback. A signed request
    // from before a status change is otherwise still valid for its TTL.
    // Approval only ever moves pending to approved or rejected, so a row
    // read as approved here cannot become unapproved before the code insert
    // below; a client deleted meanwhile takes its codes with it (cascade).
    if (!isOAuthClientApproved(clientData)) {
      logger.warn(
        `[oauth] consent rejected reason=client_not_approved client=${consentRequest.client_id} user=${userId}`,
      );
      emitConsentDecision(req, {
        granted: false,
        userId,
        clientId: consentRequest.client_id,
        redirectUri: consentRequest.redirect_uri,
        httpStatus: 403,
        reason: "client_not_approved",
      });
      clearConsentCookie(req, res, consentRequest.cid);
      return res.status(403).json(CLIENT_NOT_APPROVED_ERROR);
    }

    // The allowlist gate for a client metadata document row, the analogue of
    // the approval gate above: a request signed before the entry was removed
    // mints no code for a client that is no longer listed.
    if (isCimdRowBlocked(clientData)) {
      logger.warn(
        `[oauth] consent rejected reason=cimd_not_admitted client=${JSON.stringify(consentRequest.client_id.slice(0, 200))} user=${userId}`,
      );
      emitConsentDecision(req, {
        granted: false,
        userId,
        clientId: consentRequest.client_id,
        redirectUri: consentRequest.redirect_uri,
        httpStatus: 403,
        reason: "cimd_not_admitted",
      });
      clearConsentCookie(req, res, consentRequest.cid);
      return res.status(403).json(CLIENT_NOT_APPROVED_ERROR);
    }

    // `users.disabled` enforcement (migration 0027), and the one that actually
    // has to hold: this is the only place a code is minted. The four checks
    // above all pass for someone disabled after the consent screen was issued —
    // the session, the areq and the nonce stay valid for the full ten-minute
    // TTL — so guarding only the authorize GET would leave a ten-minute window
    // in which an already-revoked account can still complete a grant. Whoever
    // pressed disable expects the door shut then, not when the areq expires.
    //
    // Same 403 access_denied shape as the checks above, and like every other
    // failed check here the consent cookie is deliberately left alone: clearing
    // it for a request that did not pass would hand anyone a way to cancel a
    // victim's pending consent.
    if (await usersRepository.isDisabled(userId)) {
      logger.warn(
        `[oauth] consent rejected reason=disabled client=${consentRequest.client_id} user=${userId}`,
      );
      emitConsentDecision(req, {
        granted: false,
        userId,
        clientId: consentRequest.client_id,
        redirectUri: consentRequest.redirect_uri,
        httpStatus: 403,
        reason: "disabled",
      });
      return res.status(403).json({
        error: "access_denied",
        error_description:
          "Consent could not be verified. Please start the connection again from your application.",
      });
    }

    const redirectUrl = new URL(consentRequest.redirect_uri);
    // RFC 9207: every authorization response (the code below and the
    // access_denied redirect) carries `iss`, the issuer identifier, so a client
    // cannot be tricked into accepting a code minted by a different
    // authorization server (mix-up defense). Set once here because it applies
    // to both the grant and the denial that share this redirectUrl. It goes
    // through getIssuerIdentifier, the SAME helper the AS metadata `issuer`
    // uses, because RFC 9207 2.4 has the client compare the two by simple string
    // comparison: getBaseUrl alone omits the trailing slash the metadata issuer
    // carries, so a strict client would abort every response.
    redirectUrl.searchParams.set("iss", getIssuerIdentifier(req));
    if (consentRequest.state) {
      redirectUrl.searchParams.set("state", consentRequest.state);
    }

    // Default deny: only the exact string "approve" grants. Anything else —
    // a missing field, a truncated body, a decision this server does not
    // recognise — is refused.
    if (body.decision !== "approve") {
      clearConsentCookie(req, res, consentRequest.cid);
      redirectUrl.searchParams.set("error", "access_denied");
      logger.info(
        `[oauth] consent denied client=${consentRequest.client_id} user=${userId}`,
      );
      emitConsentDecision(req, {
        granted: false,
        userId,
        clientId: consentRequest.client_id,
        redirectUri: consentRequest.redirect_uri,
        httpStatus: 302,
        reason: "user_denied",
      });
      return res.redirect(redirectUrl.toString());
    }

    const code = generateSecureAuthCode();

    // The session and the account were checked above, before the user's OAuth
    // credential lock. users.revokeAccess deletes sessions and codes under
    // that lock, so an approval that raced it could insert a code after the
    // revoke committed and the code would mint tokens later. Under the lock,
    // this exact session must still exist and the account must still be
    // enabled before the code is inserted; whichever of the two commits first
    // wins cleanly. Fresh sign-in after a revoke creates a new session and
    // approves normally.
    const sessionId = session?.sessionId ?? null;
    const refusal = await oauthRepository.withUserLock(userId, async (tx) => {
      // The signed request can expire while queued just as the session can.
      // Approval must still be within its lifetime when a code is minted.
      if (Date.now() >= consentRequest.exp) {
        return "request_expired";
      }
      if (
        !sessionId ||
        !(await usersRepository.hasLiveSession(sessionId, userId, tx)) ||
        (await usersRepository.isDisabled(userId, tx))
      ) {
        return "session_revoked";
      }
      // One signed request, one code. Consumed under the same lock and in the
      // same transaction as the code insert below, so a failed insert rolls the
      // marker back and a concurrent or later submission of this request finds
      // it taken, even after the first code has been redeemed.
      if (
        !(await oauthRepository.consumeConsentRequest(
          consentRequest.cid,
          userId,
          consentRequest.exp + CONSENT_MARKER_MARGIN_MS,
          tx,
        ))
      ) {
        return "request_already_used";
      }
      await oauthRepository.setAuthCode(
        code,
        {
          client_id: consentRequest.client_id,
          redirect_uri: consentRequest.redirect_uri,
          scope: GRANTED_OAUTH_SCOPE,
          user_id: userId,
          code_challenge: consentRequest.code_challenge || null,
          code_challenge_method: consentRequest.code_challenge_method || null,
          expires_at:
            Date.now() + authorizationCodeTtlMs(consentRequest.redirect_uri),
        },
        tx,
      );
      return null;
    });

    // If an approval rolls back, the browser needs this cookie to retry the
    // same signed request. Clear it only after the transaction returns.
    clearConsentCookie(req, res, consentRequest.cid);

    if (refusal) {
      logger.warn(
        `[oauth] consent rejected reason=${refusal} client=${consentRequest.client_id} user=${userId}`,
      );
      emitConsentDecision(req, {
        granted: false,
        userId,
        clientId: consentRequest.client_id,
        redirectUri: consentRequest.redirect_uri,
        httpStatus: 403,
        reason: refusal,
      });
      return res.status(403).json({
        error: "access_denied",
        error_description:
          "Consent could not be verified. Please start the connection again from your application.",
      });
    }

    redirectUrl.searchParams.set("code", code);

    logger.info(
      `[oauth] consent granted client=${consentRequest.client_id} user=${userId}`,
    );

    // AFTER setAuthCode: the code exists in the database by this line, so the
    // row cannot claim a grant that then failed to persist.
    //
    // A loopback redirect_uri (RFC 8252 §7.3) means an installed client is
    // waiting for the code on loopback. On a headless gateway the browser that
    // approved consent is a different machine from the one running that
    // listener, so the bare 302 below lands on a dead localhost port. For that
    // case render a success page that both attempts the completion and shows
    // the code to copy; non-loopback redirects (claude.ai, Claude Desktop) are
    // untouched and keep the 302. httpStatus on the audit row reflects the real
    // response so the two branches stay distinguishable after the fact.
    const loopback = isLoopbackRedirectUri(consentRequest.redirect_uri);

    emitConsentDecision(req, {
      granted: true,
      userId,
      clientId: consentRequest.client_id,
      redirectUri: consentRequest.redirect_uri,
      httpStatus: loopback ? 200 : 302,
    });

    if (loopback) {
      return sendLoopbackConsentSuccess(res, redirectUrl, {
        clientName: (clientData.client_name || consentRequest.client_id).slice(
          0,
          MAX_DISPLAYED_CLIENT_NAME,
        ),
        codeTtlMs: authorizationCodeTtlMs(consentRequest.redirect_uri),
      });
    }

    res.redirect(redirectUrl.toString());
  } catch (error) {
    logger.error(
      "Error in OAuth consent decision endpoint:",
      describeDbError(error),
    );
    res.status(500).json({
      error: "server_error",
      error_description: "Internal server error",
    });
  }
});

/**
 * OAuth 2.0 Callback Handler
 *
 * Looks up an authorization code that already exists and forwards it. It does
 * NOT mint. The branch that used to live here decoded an unsigned base64
 * `params` blob — which had round-tripped through the client's browser — and
 * minted a code from whatever it contained; that was the second way to get a
 * code without consent. Minting now happens only in
 * POST /oauth/authorize/decision, and the post-login return path goes back to
 * /oauth/authorize instead of here.
 */
authorizationRouter.get("/oauth/callback", async (req, res) => {
  try {
    if (req.query.params) {
      // A client still holding a pre-consent-screen URL. Retrying from the
      // client re-enters /oauth/authorize and completes normally.
      return res.status(400).json({
        error: "invalid_request",
        error_description:
          "This authorization flow is no longer supported. Please start the connection again from your application.",
      });
    }

    // Handle direct callback with individual query parameters
    // This is likely from an external OAuth flow or direct URL access
    const { code, state } = req.query;

    if (!code) {
      return res.status(400).send("Missing authorization code");
    }

    // If we receive a code directly, look up the code data to get the original parameters
    const codeData = await oauthRepository.getAuthCode(code as string);
    if (codeData) {
      // Check if code has expired
      if (Date.now() > codeData.expires_at.getTime()) {
        await oauthRepository.deleteAuthCode(code as string);
        return res.status(400).send("Authorization code has expired");
      }

      // A client that registered THIS server's callback as its own
      // redirect_uri would be redirected to itself forever, so that case still
      // has to terminate here — but it no longer renders anything.
      //
      // What used to be here was a development convenience page that
      // interpolated `code`, `state` and `codeData.redirect_uri` into HTML
      // unescaped. `state` made it reflected; `redirect_uri` made it stored,
      // since that value arrives verbatim from anonymous dynamic client
      // registration. The CSP on these routes blocks script execution today,
      // but it sets no form-action, so an injected full-page overlay could
      // still post to an attacker's host from this origin — and a CSP
      // regression would turn the sink into a way around the consent screen
      // this endpoint now depends on. A JSON error breaks the loop and leaves
      // no HTML sink at all.
      const ourCallbackUrl = `${getBaseUrl(req)}/oauth/callback`;

      if (
        codeData.redirect_uri === ourCallbackUrl ||
        codeData.redirect_uri.includes("/oauth/callback")
      ) {
        return res.status(400).json({
          error: "invalid_request",
          error_description:
            "This client's redirect_uri points back at the authorization server. Register a redirect_uri that belongs to the client.",
        });
      }

      // Code exists and is valid, redirect back to the original redirect_uri
      const redirectUrl = new URL(codeData.redirect_uri);
      // RFC 9207: the metadata advertises
      // authorization_response_iss_parameter_supported, so EVERY
      // code-bearing authorization response must carry the issuer, this
      // legacy forwarder included, or a client that validates iss rejects
      // the code it just received. Through getIssuerIdentifier, the same
      // helper the AS metadata `issuer` and the consent-decision redirect
      // use, so the three can never disagree.
      redirectUrl.searchParams.set("iss", getIssuerIdentifier(req));
      redirectUrl.searchParams.set("code", code as string);
      if (state) {
        redirectUrl.searchParams.set("state", state as string);
      }
      return res.redirect(redirectUrl.toString());
    } else {
      return res.status(400).json({
        error: "invalid_request",
        error_description: "Invalid authorization parameters",
      });
    }
  } catch (error) {
    logger.error("Error in OAuth callback:", describeDbError(error));
    res.status(500).send("OAuth callback error");
  }
});

export default authorizationRouter;
