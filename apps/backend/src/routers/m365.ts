/**
 * M365 delegated-token broker — enrollment routes.
 *
 *   GET  /m365/enroll     start the Entra auth-code+PKCE round-trip
 *   GET  /m365/callback   Entra redirect target (code exchange + store)
 *   GET  /m365/status     connection status for the signed-in user
 *   POST /m365/disconnect delete the stored grant (user-side revocation)
 *
 * (The TEMP GET /m365/me mint-and-echo route used for the pilot's live
 * e2e checks was removed 2026-07-10 once the soak board's P1 gate
 * cleared — verification now goes through the real MCP tool surface.)
 *
 * All routes are better-auth SESSION-gated: the browser must hold a
 * signed-in gateway session (Entra SSO or email/password). `/enroll`
 * redirects to the login page when it doesn't — the SSO round-trip
 * lands right back here via `callbackUrl`.
 *
 * The PKCE verifier + state are held in an in-process map (10-minute
 * TTL, single-use, one pending entry per user, capped in total). state ⇄
 * session binding: the entry records the user AND the exact gateway session
 * that began the flow, and the callback requires that same session, so a
 * leaked/forged state can't graft one user's Microsoft account onto another's
 * gateway identity, and a state begun before an administrator's revoke is
 * dead even if the user signs in again afterwards (a new sign-in is a new
 * session). The callback checks the session before the code exchange and again
 * after it, under the locks a revoke, a disable and a delete take
 * (`M365TokensRepository.enrollUnderLocks`), because the exchange is a network
 * round trip during which any of those can land.
 *
 * The Microsoft account has to be the person's own: the callback compares the
 * name in the id_token with the address of the signed-in gateway user and
 * stores nothing for any other account (`isOwnAccount`).
 *
 * The refresh token from the code exchange is AES-256-GCM enveloped
 * (`lib/m365/crypto.ts`) before touching Postgres. The id_token is
 * parsed WITHOUT signature validation — acceptable here because it
 * arrives directly from `login.microsoftonline.com` over TLS in a
 * confidential-client exchange, not from the user agent.
 *
 * Design doc: internal M365 delegated-MCP design, §4.3 + §5.1.
 */
import { createHash, randomBytes } from "node:crypto";

import express from "express";

import { auth } from "@/auth";
import {
  m365TokensRepository,
  type M365UserTokenRow,
} from "@/db/repositories/m365-tokens.repo";
import { usersRepository } from "@/db/repositories/users.repo";
import {
  auditRequestContext,
  clampAuditText,
  emit,
} from "@/lib/audit/audit-emitter";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import {
  entraAuthorizeUrl,
  entraTokenUrl,
  getM365BrokerConfig,
  isM365BrokerConfigured,
} from "../lib/m365/config";
import {
  peekEnvelopeVersion,
  resolveEnvelopePolicy,
  sealUserRefreshToken,
} from "../lib/m365/envelope";
import { m365MintService } from "../lib/m365/mint-service";
import { securityHeaders } from "./oauth/utils";

// Exact case, like the route prefixes in ../index: the app setting does not
// reach a router of its own.
const m365Router = express.Router({ caseSensitive: true });

// Same header hardening the sibling oauthRouter applies (X-Frame-Options,
// nosniff, referrer policy) — these routes render HTML on a
// session-cookie-bearing origin.
m365Router.use(securityHeaders);

// ---------------------------------------------------------------------------
// PKCE + state store (in-process; single-container deployment)
// ---------------------------------------------------------------------------

interface PendingEnrollment {
  userId: string;
  /** The gateway session (better-auth session row id) that began the flow. */
  sessionId: string;
  verifier: string;
  createdAt: number;
}

const STATE_TTL_MS = 10 * 60 * 1000;

/**
 * Total pending enrollments the process will hold. One entry per user, so the
 * cap is only reached by that many DISTINCT signed-in users starting a flow
 * inside one TTL; the gateway has a handful of accounts. A new start past the
 * cap is refused rather than evicting an older entry, so a burst cannot push
 * another user's in-progress enrollment out.
 */
export const MAX_PENDING_ENROLLMENTS = 500;

/**
 * Keyed by the state value, so the callback is one Map lookup. The state is 256
 * random bits that this process generated and handed out, so a hash lookup of
 * what the caller sent leaks nothing a timing probe could use; the old scan
 * over every entry with a constant-time compare was O(pending) per request for
 * no gain.
 */
const pendingByState = new Map<string, PendingEnrollment>();
/** user id to that user's one pending state, so a restart replaces the entry. */
const stateByUser = new Map<string, string>();

function dropPending(state: string, pending: PendingEnrollment): void {
  pendingByState.delete(state);
  if (stateByUser.get(pending.userId) === state) {
    stateByUser.delete(pending.userId);
  }
}

/**
 * Entries are only ever appended and `createdAt` never goes backwards, so the
 * Map's insertion order is age order: stop at the first live entry.
 */
function sweepExpiredStates(): void {
  const cutoff = Date.now() - STATE_TTL_MS;
  for (const [state, pending] of pendingByState) {
    if (pending.createdAt >= cutoff) break;
    dropPending(state, pending);
  }
}

/**
 * Register a new flow for `userId` and return its state and verifier, or
 * `undefined` when the store is full. The user's previous pending flow, if any,
 * is replaced: only the newest link a user opened can complete.
 */
function beginPendingEnrollment(
  userId: string,
  sessionId: string,
): { state: string; verifier: string } | undefined {
  sweepExpiredStates();
  const previous = stateByUser.get(userId);
  if (previous !== undefined) {
    const old = pendingByState.get(previous);
    if (old) dropPending(previous, old);
    else stateByUser.delete(userId);
  }
  if (pendingByState.size >= MAX_PENDING_ENROLLMENTS) return undefined;

  const state = b64u(randomBytes(32));
  const verifier = b64u(randomBytes(48));
  pendingByState.set(state, {
    userId,
    sessionId,
    verifier,
    createdAt: Date.now(),
  });
  stateByUser.set(userId, state);
  return { state, verifier };
}

/** Single-use: the entry is removed whether or not the caller goes on. */
function takePendingEnrollment(state: string): PendingEnrollment | undefined {
  sweepExpiredStates();
  const pending = pendingByState.get(state);
  if (!pending) return undefined;
  dropPending(state, pending);
  return pending;
}

/** Test seam: forget every pending flow. */
export function __resetPendingEnrollmentsForTesting(): void {
  pendingByState.clear();
  stateByUser.clear();
}

/**
 * The provider error codes the callback will name in its log line: RFC 6749
 * 4.1.2.1, OpenID Connect Core 3.1.2.6 and the Entra codes that surface on an
 * authorize redirect. Anything else is logged as `other`. The query string is
 * reachable before sign-in, so neither the code nor the free-form description
 * is written to the log as received.
 */
const PROVIDER_ERROR_CODES = new Set([
  "invalid_request",
  "unauthorized_client",
  "access_denied",
  "unsupported_response_type",
  "invalid_scope",
  "server_error",
  "temporarily_unavailable",
  "interaction_required",
  "login_required",
  "account_selection_required",
  "consent_required",
  "invalid_request_uri",
  "invalid_request_object",
  "request_not_supported",
  "request_uri_not_supported",
  "registration_not_supported",
  "invalid_resource",
]);

const b64u = (buf: Buffer) => buf.toString("base64url");

// ---------------------------------------------------------------------------
// Session gating
// ---------------------------------------------------------------------------

function webHeadersFromExpress(req: express.Request): Headers {
  const headers = new Headers();
  Object.entries(req.headers).forEach(([key, value]) => {
    if (value) headers.set(key, Array.isArray(value) ? value[0] : value);
  });
  return headers;
}

async function getSessionUser(
  req: express.Request,
): Promise<{ id: string; email: string; sessionId: string } | undefined> {
  try {
    const session = await auth.api.getSession({
      headers: webHeadersFromExpress(req),
    });
    // The session row's id is part of the answer: enrollment binds to the
    // exact session, not only to the user. A session without one cannot be
    // bound, so it is treated as no session.
    if (session?.user?.id && session.session?.id) {
      // `users.disabled` enforcement (migration 0027). Sessions in this fork
      // live 30 days and this router resolves them directly through
      // better-auth, so neither the sign-in hook nor the tRPC context guard is
      // on this path: without this check a locked-out account keeps a working
      // Microsoft enrollment surface — it could re-enroll a fresh delegated
      // grant, or read the connection status of the identity an admin just
      // took away.
      //
      // Answered as "no session" rather than with an error of its own, which
      // is what puts the check HERE instead of in each route: all four routes
      // (/enroll, /callback, /status, /disconnect) already branch on the
      // undefined return, so one gate closes the whole router and no route
      // added later can forget it. /enroll and /callback land on the login
      // page, where auth.ts refuses the sign-in and says why; /status and
      // /disconnect answer 401. Sitting inside the existing try also makes a
      // database failure here fail CLOSED — the catch below returns undefined,
      // i.e. locked out, not let through.
      if (await usersRepository.isDisabled(session.user.id)) {
        logger.warn(
          `M365 broker: request rejected reason=disabled user=${session.user.id}`,
        );
        return undefined;
      }
      return {
        id: session.user.id,
        email: session.user.email,
        sessionId: session.session.id,
      };
    }
  } catch (error) {
    logger.warn(
      "M365 broker: better-auth session lookup failed:",
      describeDbError(error),
    );
  }
  return undefined;
}

/**
 * Is `origin` the gateway's own origin (the one `APP_URL` names)? Compared as
 * parsed origins, so a trailing slash or path on `APP_URL` does not matter and
 * a lookalike host or another port does not match. Absent, `null` and
 * unparseable values are all "no".
 */
function isGatewayOrigin(origin: string | undefined): boolean {
  if (!origin) return false;
  try {
    const expected = new URL(process.env.APP_URL ?? "").origin;
    return expected !== "null" && new URL(origin).origin === expected;
  } catch {
    return false;
  }
}

/** Login redirect preserving the requested return path. */
function redirectToLogin(res: express.Response, returnTo: string): void {
  res.redirect(`/login?callbackUrl=${encodeURIComponent(returnTo)}`);
}

function notConfiguredResponse(res: express.Response): void {
  res.status(503).json({
    error: "not_configured",
    message:
      "The M365 broker is not configured on this gateway yet (metamcp-m365 env file missing).",
  });
}

/**
 * HTML-escape a value before interpolation into a page. Every dynamic
 * value rendered by these routes (Entra error strings, UPNs, emails)
 * MUST pass through this — `/m365/callback?error=...` is reachable
 * pre-auth, so unescaped interpolation is reflected XSS on a
 * session-cookie-bearing origin.
 */
export function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Tiny self-contained HTML page (no external assets). Callers must
 * escape dynamic values via `escapeHtml` — titles here are static. */
function sendHtml(
  res: express.Response,
  status: number,
  title: string,
  body: string,
): void {
  // Belt-and-braces beyond escaping: no scripts, no external loads.
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'",
  );
  res.status(status).send(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>${title}</title>
<style>body{font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem;color:#1a1a2e}h1{font-size:1.4rem}code{background:#f0f0f5;padding:.1rem .3rem;border-radius:4px}</style>
</head><body><h1>${title}</h1>${body}</body></html>`);
}

// ---------------------------------------------------------------------------
// Whose account it is
// ---------------------------------------------------------------------------

/** What the id_token says of the account that signed in at Microsoft. */
interface MicrosoftAccount {
  oid: string;
  tid: string;
  /** `preferred_username`, the name the person signs in with. */
  name: string;
  /** Only when `scopes` asks for it: see `readAccount`. */
  email: string;
}

/** A claim that is missing, or is not text, reads as "". */
function readAccount(
  idToken: string | undefined,
  scopes: string,
): MicrosoftAccount {
  let claims: Record<string, unknown> | null = null;
  try {
    claims = JSON.parse(
      Buffer.from((idToken ?? "").split(".")[1] ?? "", "base64url").toString(
        "utf8",
      ),
    );
  } catch {
    // Not an id_token. It names no account, and the callback refuses that.
  }
  const claim = (name: string) => {
    const value = claims?.[name];
    return typeof value === "string" ? value : "";
  };
  return {
    oid: claim("oid"),
    tid: claim("tid"),
    name: claim("preferred_username"),
    // Microsoft can add `email` for guests or by a setting of the application.
    // A mail address stands in for the sign-in name only where the gateway
    // asked for it.
    email: scopes.split(/\s+/).includes("email") ? claim("email") : "",
  };
}

/**
 * Lowers ASCII letters alone. By Unicode's rules a letter of another alphabet
 * can become one of them (the Kelvin sign is a k), and then two different
 * addresses would compare as one.
 */
function lowerAscii(text: string): string {
  return text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

/**
 * Whether the account belongs to the person with this address. Microsoft warns
 * that names change and must not decide about access; here they only narrow
 * which account a person may link, and the ids are what is stored.
 */
function isOwnAccount(account: MicrosoftAccount, address: string): boolean {
  const own = lowerAscii(address);
  return (
    own !== "" &&
    (lowerAscii(account.name) === own || lowerAscii(account.email) === own)
  );
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

m365Router.get("/m365/enroll", async (req, res) => {
  if (!isM365BrokerConfigured()) return notConfiguredResponse(res);

  const user = await getSessionUser(req);
  if (!user) return redirectToLogin(res, "/m365/enroll");

  const config = getM365BrokerConfig();

  const begun = beginPendingEnrollment(user.id, user.sessionId);
  if (!begun) {
    logger.warn("M365 broker: enrollment refused, pending store is full");
    res.setHeader("Retry-After", String(Math.ceil(STATE_TTL_MS / 1000)));
    sendHtml(
      res,
      503,
      "Microsoft 365 connection unavailable",
      "<p>Too many connections are in progress. Try again in a few minutes from <code>/m365/enroll</code>.</p>",
    );
    return;
  }
  const { state, verifier } = begun;

  const challenge = b64u(createHash("sha256").update(verifier).digest());
  const authorizeParams = new URLSearchParams({
    client_id: config.clientId,
    response_type: "code",
    redirect_uri: `${config.appUrl}/m365/callback`,
    response_mode: "query",
    scope: config.scopes,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "select_account",
    login_hint: user.email,
  });

  logger.info(
    `M365 broker: enrollment started for user ${user.id} (${user.email})`,
  );
  res.redirect(
    `${entraAuthorizeUrl(config.tenantId)}?${authorizeParams.toString()}`,
  );
});

m365Router.get("/m365/callback", async (req, res) => {
  if (!isM365BrokerConfigured()) return notConfiguredResponse(res);

  const { code, state, error } = req.query as Record<string, unknown>;

  if (error) {
    // A fixed event and an allowlisted provider code, nothing else. This branch
    // is reachable with no session at all, so `error` and `error_description`
    // are whatever the requester wrote; logging them would let anyone put text
    // of their choosing into the log stream.
    logger.warn(
      JSON.stringify({
        event: "m365_callback_provider_error",
        error:
          typeof error === "string" && PROVIDER_ERROR_CODES.has(error)
            ? error
            : "other",
      }),
    );
    sendHtml(
      res,
      400,
      "Microsoft 365 connection failed",
      `<p>Microsoft reported: <code>${escapeHtml(error)}</code>.</p><p>Close this tab and start again from <code>/m365/enroll</code>.</p>`,
    );
    return;
  }

  if (
    typeof code !== "string" ||
    typeof state !== "string" ||
    !code ||
    !state
  ) {
    sendHtml(
      res,
      400,
      "Microsoft 365 connection failed",
      "<p>Missing authorization code or state. Start again from <code>/m365/enroll</code>.</p>",
    );
    return;
  }

  // Single-use state lookup: removed here whatever happens next, so a state
  // cannot be tried twice.
  const pending = takePendingEnrollment(state);
  if (!pending) {
    sendHtml(
      res,
      400,
      "Microsoft 365 connection failed",
      "<p>This enrollment link expired or was already used. Start again from <code>/m365/enroll</code>.</p>",
    );
    return;
  }

  // The callback must arrive on the SAME gateway SESSION that started the flow,
  // not merely the same user. This defends against grafting a Microsoft account
  // onto someone else's gateway identity, and it makes a flow begun before an
  // administrator's revoke unusable after the user signs back in: the fresh
  // sign-in is a different session. Checked again, under locks, after the
  // exchange (`enrollUnderLocks` below).
  const user = await getSessionUser(req);
  if (
    !user ||
    user.id !== pending.userId ||
    user.sessionId !== pending.sessionId
  ) {
    logger.warn(
      `M365 broker: callback session mismatch (flow user ${pending.userId}, session user ${user?.id ?? "none"}, same session ${user?.sessionId === pending.sessionId})`,
    );
    sendHtml(
      res,
      403,
      "Microsoft 365 connection failed",
      "<p>Your gateway session changed during enrollment. Sign in and start again from <code>/m365/enroll</code>.</p>",
    );
    return;
  }

  const config = getM365BrokerConfig();
  let tokenBody: {
    access_token?: string;
    refresh_token?: string;
    id_token?: string;
    scope?: string;
    error?: string;
    error_description?: string;
  };
  try {
    const tokenResponse = await fetch(entraTokenUrl(config.tenantId), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        grant_type: "authorization_code",
        code,
        redirect_uri: `${config.appUrl}/m365/callback`,
        code_verifier: pending.verifier,
        scope: config.scopes,
      }).toString(),
    });
    tokenBody = (await tokenResponse.json()) as typeof tokenBody;
  } catch (fetchError) {
    logger.error("M365 broker: code exchange fetch failed:", fetchError);
    sendHtml(
      res,
      502,
      "Microsoft 365 connection failed",
      "<p>Could not reach the Microsoft identity platform. Try again shortly.</p>",
    );
    return;
  }

  if (!tokenBody.access_token || !tokenBody.refresh_token) {
    logger.error(
      `M365 broker: code exchange rejected for user ${user.id}: ${tokenBody.error} — ${tokenBody.error_description?.split("\n")[0]}`,
    );
    sendHtml(
      res,
      400,
      "Microsoft 365 connection failed",
      `<p>The code exchange was rejected${tokenBody.error ? ` (<code>${escapeHtml(tokenBody.error)}</code>)` : ""}. ${
        tokenBody.refresh_token
          ? ""
          : "No refresh token was issued — check that <code>offline_access</code> is consented."
      }</p>`,
    );
    return;
  }

  // Entra account identity from the id_token payload (see file-top note
  // on why signature validation is skipped here).
  const account = readAccount(tokenBody.id_token, config.scopes);
  const { oid: entraOid, tid: entraTid } = account;
  const entraUpn = account.name || account.email;

  // Only the person's own account. The browser may be signed in to several at
  // Microsoft, and every agent of this person gets the rights of the one that
  // is stored here. Nothing is written for another one; the grant Microsoft
  // just issued is simply not kept, and a link that exists stays as it is.
  if (!isOwnAccount(account, user.email)) {
    const reason = entraUpn ? "other_account" : "account_not_named";
    const status = entraUpn ? 403 : 400;
    logger.warn(
      JSON.stringify({
        event: "m365_enroll_refused",
        user_id: user.id,
        reason,
      }),
    );
    emit({
      actor_type: "user",
      actor_id: user.id,
      ...auditRequestContext(req),
      action: "m365.enroll.refused",
      target_type: "m365_account",
      target_id: clampAuditText(entraOid, 128) || null,
      outcome: "denied",
      http_status: status,
      detail: { reason, account: clampAuditText(entraUpn, 320) || null },
    });
    if (entraUpn) {
      sendHtml(
        res,
        status,
        "This is not your account",
        `<p>You chose <code>${escapeHtml(entraUpn)}</code>, and you are signed in here as <code>${escapeHtml(user.email)}</code>. Only your own account can be connected. Start again from <code>/m365/enroll</code> and choose that one. If your account has another name at Microsoft, ask an administrator.</p>`,
      );
    } else {
      sendHtml(
        res,
        status,
        "Microsoft 365 connection failed",
        "<p>Microsoft's answer does not say which account this is, so nothing was connected. Start again from <code>/m365/enroll</code>.</p>",
      );
    }
    return;
  }
  if (!entraOid || !entraTid) {
    logger.warn(
      `M365 broker: id_token missing oid/tid for user ${user.id} — storing grant with empty identity fields`,
    );
  }

  // The write, under the locks and with the session re-checked there: the code
  // exchange above took as long as Microsoft took, and a revoke, a disable or a
  // delete may have landed during it. The exchange itself stays outside this
  // transaction, so no lock is held across the network.
  //
  // `build` runs inside the transaction with the stored row as read there. The
  // envelope version of the row being replaced is taken from it, so a
  // re-enrollment never lowers a bound (v2) row when the write version is unset.
  // A missing row is different from a failed read: in keep mode a failed read
  // cannot safely choose v1, because there may already be a bound row.
  // Set from inside the transaction callback; a holder object because a plain
  // `let` assigned in a closure is narrowed to `undefined` after the call.
  const replaced: { row?: M365UserTokenRow } = {};
  const refreshToken = tokenBody.refresh_token;
  let outcome: Awaited<
    ReturnType<typeof m365TokensRepository.enrollUnderLocks>
  >;
  try {
    outcome = await m365TokensRepository.enrollUnderLocks(
      user.id,
      pending.sessionId,
      (stored) => {
        let previousVersion: ReturnType<typeof peekEnvelopeVersion> = null;
        if (stored.failed) {
          const mustKeepVersion = resolveEnvelopePolicy().mode === "keep";
          logger.warn(
            `M365 broker: pre-enrollment row lookup failed for user ${user.id} (${mustKeepVersion ? "enrollment stopped to preserve the stored envelope version" : "continuing under an explicit envelope policy"}):`,
            describeDbError(stored.error),
          );
          if (mustKeepVersion) return null;
        } else {
          replaced.row = stored.row;
          previousVersion = peekEnvelopeVersion(stored.row?.rt_ciphertext);
        }
        return {
          user_id: user.id,
          entra_oid: entraOid,
          tenant_id: entraTid,
          entra_upn: entraUpn,
          rt_ciphertext: sealUserRefreshToken(
            refreshToken,
            config.kek,
            config.kekId,
            user.id,
            previousVersion,
          ),
          kek_id: config.kekId,
          scopes_granted: tokenBody.scope ?? config.scopes,
        };
      },
    );
  } catch (dbError) {
    logger.error(
      `M365 broker: failed to persist enrollment for user ${user.id}:`,
      describeDbError(dbError),
    );
    sendHtml(
      res,
      500,
      "Microsoft 365 connection failed",
      "<p>The gateway could not store your credential. The operator has been signaled in logs.</p>",
    );
    return;
  }

  if (outcome.status === "refused") {
    // Nothing was written. The grant Microsoft just issued is simply not kept.
    logger.warn(
      JSON.stringify({
        event: "m365_enroll_refused",
        user_id: user.id,
        reason: "session_ended_or_account_disabled",
      }),
    );
    sendHtml(
      res,
      403,
      "Microsoft 365 connection failed",
      "<p>Your gateway session ended during enrollment. Sign in and start again from <code>/m365/enroll</code>.</p>",
    );
    return;
  }
  if (outcome.status === "stopped") {
    sendHtml(
      res,
      500,
      "Microsoft 365 connection failed",
      "<p>The gateway could not read your existing credential. Please try connecting again.</p>",
    );
    return;
  }

  // Audit-visibility: a re-enrollment that lands on a DIFFERENT Microsoft
  // account than the one previously stored is legal (the user may genuinely
  // switch accounts) but worth a loud trace. It is the account-grafting shape
  // the session ⇄ state binding defends against, so log when it happens through
  // the legitimate path too. Logged after the commit so it describes a write
  // that happened.
  const before = replaced.row;
  if (before && before.entra_oid && entraOid && before.entra_oid !== entraOid) {
    logger.warn(
      `M365 broker: re-enrollment for user ${user.id} switched Microsoft accounts (oid ${before.entra_oid} → ${entraOid}, upn ${before.entra_upn ?? "?"} → ${entraUpn ?? "?"})`,
    );
    logger.info(
      JSON.stringify({
        event: "m365_enroll_account_switch",
        user_id: user.id,
        previous_oid: before.entra_oid,
        new_oid: entraOid,
      }),
    );
  }

  // Fresh grant supersedes any cached/held token state.
  m365MintService.invalidateUser(user.id);

  logger.info(
    JSON.stringify({
      event: "m365_enroll",
      user_id: user.id,
      entra_oid: entraOid,
      entra_upn: entraUpn,
      outcome: "connected",
    }),
  );
  sendHtml(
    res,
    200,
    "Microsoft 365 connected",
    `<p>Your Microsoft 365 account (<code>${escapeHtml(entraUpn)}</code>) is now connected for <code>${escapeHtml(user.email)}</code>.</p><p>You can close this tab and return to Claude — retry the tool call that sent you here.</p>`,
  );
});

m365Router.get("/m365/status", async (req, res) => {
  const user = await getSessionUser(req);
  if (!user) {
    res.status(401).json({ error: "authentication_required" });
    return;
  }
  const row = await m365TokensRepository.findByUserId(user.id);
  res.json({
    configured: isM365BrokerConfigured(),
    connected: Boolean(row && row.status === "active"),
    status: row?.status ?? "not_enrolled",
    entra_upn: row?.entra_upn ?? null,
    scopes_granted: row?.scopes_granted ?? null,
    created_at: row?.created_at ?? null,
    rotated_at: row?.rotated_at ?? null,
    last_used_at: row?.last_used_at ?? null,
  });
});

m365Router.post("/m365/disconnect", async (req, res) => {
  const user = await getSessionUser(req);
  if (!user) {
    res.status(401).json({ error: "authentication_required" });
    return;
  }
  // The gateway's own origin only. This route changes state on the strength of
  // the session cookie alone (no body, no token), so a page on another origin
  // could otherwise have a signed-in user's browser post to it. Browsers send
  // `Origin` on every POST, so a request without one, or with `null`, is not
  // the gateway's own page and is refused. Checked after the session so a
  // signed-out caller still sees the 401 every route answers.
  if (!isGatewayOrigin(req.get("origin"))) {
    logger.warn(
      `M365 broker: disconnect refused reason=origin user=${user.id}`,
    );
    res.status(403).json({ error: "origin_not_allowed" });
    return;
  }
  const deleted = await m365TokensRepository.deleteByUserId(user.id);
  m365MintService.invalidateUser(user.id);
  logger.info(
    JSON.stringify({
      event: "m365_disconnect",
      user_id: user.id,
      outcome: deleted ? "deleted" : "no_grant",
    }),
  );
  // Note: Entra offers no self-service per-app RT revocation endpoint
  // for confidential clients — deleting the ciphertext row makes the
  // grant unusable BY THIS GATEWAY immediately; org-side kill switch is
  // Entra account disable / revokeSignInSessions (design doc §5.6).
  res.json({ disconnected: deleted });
});

export default m365Router;
