import express from "express";

import type { AuditAttributedRequest } from "@/lib/audit/audit-emitter";
import { sendAuthenticationRequiredChallenge } from "@/lib/auth-challenge";
import { AuthRateLimiter } from "@/lib/auth-rate-limiter";
import { describeDbError } from "@/lib/db-error-summary";
import logger from "@/utils/logger";

import { endpointsRepository } from "../db/repositories/endpoints.repo";
import {
  type ApiKeyAuthenticatedRequest,
  authenticateApiKey,
  identifyCredential,
} from "./api-key-oauth.middleware";

/**
 * ENDPOINT-NAME PROBES, the traffic this limiter exists for.
 *
 * What marks someone walking a wordlist is many DIFFERENT names that do not
 * exist, so that is what is counted. A client that keeps retrying one removed
 * or mistyped address costs one, however often it retries. One address can
 * stand for many people (an office, a cloud service that connects for all its
 * customers), so counting requests let a single stuck client use up the budget
 * of everyone behind it.
 *
 * Its own `AuthRateLimiter` INSTANCE, with its own Map, so a scanner cannot
 * spend the endpoint data plane's failed-auth budget or the public OAuth
 * routes' budget, and vice versa.
 *
 * BUDGET: 20 unknown names per 5 minutes per client IP. Set against real
 * use rather than against the attacker, because the attacker is unbounded
 * either way once they know a name: 20 is far more mistyped names than an
 * operator produces in a sitting, and far fewer names than an enumeration run
 * needs to be worth doing.
 */
const ENDPOINT_PROBE_WINDOW_MS = 5 * 60 * 1000;
const ENDPOINT_PROBE_MAX = 20;
const endpointProbeRateLimiter = new AuthRateLimiter(
  ENDPOINT_PROBE_MAX,
  ENDPOINT_PROBE_WINDOW_MS,
);

/**
 * Throttled operator notice, same shape as the one in
 * `trpc-rate-limit.middleware`.
 *
 * A probe run is by definition high-volume and attacker-paced, so one log line
 * per probe would let the scanner size our log file for us. One line per
 * minute carrying the running total keeps the event visible without handing
 * over that lever.
 */
const PROBE_REPORT_INTERVAL_MS = 60 * 1000;
let probesTotal = 0;
let lastProbeReportAt = 0;

function reportProbe(endpointName: string, clientIp: string | undefined): void {
  probesTotal += 1;
  const now = Date.now();
  // The `!== 0` half matters under a mocked clock: a suite that pins Date to
  // the epoch would otherwise have its very first report silently swallowed.
  if (
    lastProbeReportAt !== 0 &&
    now - lastProbeReportAt < PROBE_REPORT_INTERVAL_MS
  ) {
    return;
  }
  lastProbeReportAt = now;
  // The real reason lives HERE and only here. The response deliberately does
  // not say "no such endpoint", so this log line is the only place the name
  // and the caller are recorded. Both values are attacker-controlled strings,
  // so both are JSON-stringified rather than interpolated raw: an embedded
  // newline would otherwise let a probe forge additional log lines.
  logger.warn(
    `[endpoint-lookup] unknown endpoint name ${JSON.stringify(endpointName)} ` +
      `from ${JSON.stringify(clientIp ?? "unattributed")}, ` +
      `${probesTotal} probe(s) since startup`,
  );
}

/**
 * The one answer past the limit, the same for every name. The body is the data
 * plane's own 429 (see `api-key-oauth.middleware`), so which limiter refused a
 * caller is not itself something the caller can read off it.
 */
function refuseOverLimit(res: express.Response): express.Response {
  res.set("Retry-After", String(Math.ceil(ENDPOINT_PROBE_WINDOW_MS / 1000)));
  return res.status(429).json({
    error: "too_many_requests",
    error_description:
      "Too many failed authentication attempts. Please try again later.",
    timestamp: new Date().toISOString(),
  });
}

/** The part of a response `authenticateApiKey` uses, sent to nobody. */
interface UnsentResponse {
  set(): UnsentResponse;
  status(code: number): UnsentResponse;
  json(body: unknown): UnsentResponse;
}

/**
 * What would `authenticateApiKey` answer? Asks the real check rather than
 * repeating its rules here, and keeps the answer from the caller. A refusal's
 * audit row is written as usual, with the reason the caller is not told.
 */
async function previewAuthentication(
  req: express.Request,
): Promise<{ served: boolean; status: number; body: unknown }> {
  const verdict = { served: false, status: 200, body: undefined as unknown };
  const unsent: UnsentResponse = {
    set: () => unsent,
    status(code) {
      verdict.status = code;
      return unsent;
    },
    json(body) {
      verdict.body = body;
      return unsent;
    },
  };
  await authenticateApiKey(req, unsent as unknown as express.Response, () => {
    verdict.served = true;
  });
  return verdict;
}

/** Test seam for the module-level report throttle. */
export function __resetEndpointProbeReporting(): void {
  probesTotal = 0;
  lastProbeReportAt = 0;
}

/**
 * Look up the endpoint named in the URL and stamp it on the request.
 *
 * THE 404 THIS NO LONGER SENDS was an endpoint-enumeration oracle. This
 * middleware runs BEFORE authentication on the whole `/metamcp` data plane
 * (it has to, because `authenticateApiKey` reads `req.endpoint` to decide
 * which auth mode applies), so an anonymous caller used to get a 404 saying
 * `No endpoint found with name: <name>` for a name that does not exist, and a
 * 401 for one that does. That difference answers "is this a real endpoint?"
 * for free, with no credential, at whatever rate the caller likes: a wordlist
 * plus that oracle is the whole integration estate's endpoint list. The 401
 * body then named the endpoint's auth mode on top of it, which is fixed in
 * `api-key-oauth.middleware`.
 *
 * So a name that does not exist now answers with the SAME challenge a real
 * endpoint answers an unauthenticated request with: same status, same body,
 * same header, no echo of the name asked for. There is nothing left in the
 * response to compare.
 *
 * ACCEPTED COST, because it is real and it is the price of the property: a
 * genuinely mistyped endpoint URL used to say "no endpoint found with that
 * name" and now says "authenticate". Diagnosing a typo moves to the server log
 * (see `reportProbe`) and to the admin UI, which lists endpoints to an
 * authenticated administrator and is where that answer belongs. A CORRECT
 * connector URL is unaffected in every respect, authenticated or not.
 *
 * PAST THE LIMIT the refusal is NAME-INDEPENDENT, real endpoints included,
 * which is deliberate: a limiter that only refused not-founds would rebuild the
 * very oracle above out of 429-versus-401. The one thing that still counts is a
 * good credential, because the address may be shared and its other callers did
 * nothing:
 *  - The credential is judged FIRST and on its own. Without a live one the name
 *    is never read, so nothing in the answer, its timing included, can depend
 *    on it. Below the limit a made-up credential can tell the two apart (a real
 *    endpoint refuses it without a challenge, an unknown name challenges it);
 *    this is what keeps that inside the limit.
 *  - An expired token gets the 401 that makes its client renew it, on any name.
 *    With the 429 that client could not get back in until the window ends.
 *  - A live credential is served where it opens the endpoint. Where it does
 *    not, it gets the same 429 as an unknown name, so the holder of one learns
 *    only the endpoints it may use.
 * This gate admits nobody. A request it lets pass still goes through
 * `authenticateApiKey`, which every route mounts right behind it.
 *
 * Factory so a test can supply a limiter with a small budget instead of
 * driving 20 real probes through the middleware.
 */
export function createLookupEndpoint({
  limiter = endpointProbeRateLimiter,
}: {
  limiter?: AuthRateLimiter;
} = {}) {
  return async (
    req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ) => {
    const endpointName = req.params.endpoint_name;
    // `auditClientIp` is `CF-Connecting-IP`, per-caller and not forgeable
    // through the tunnel; `req.ip` is one shared in-container address for
    // every caller and would make this a scheduled outage rather than a
    // limiter. The no-header class is EXEMPT from the limiter rather than
    // bucketed together, for the reason spelled out at length in
    // `trpc-rate-limit.middleware`: one shared "unknown" bucket is the
    // failure mode this keying exists to avoid.
    const clientIp = (req as AuditAttributedRequest).auditClientIp;
    const probeKey = clientIp ? `endpoint-probe:${clientIp}` : undefined;
    // Read-only check on purpose: `isRateLimited` counts the call it is asked
    // about, so using it here would let ordinary MCP traffic, which passes this
    // gate, fill the bucket and eventually refuse itself.
    const overLimit =
      probeKey !== undefined && limiter.isCurrentlyLimited(probeKey);

    try {
      if (overLimit) {
        const credential = await identifyCredential(req);
        if (credential === "expired") {
          // The answer an OAuth endpoint gives this token below the limit.
          return res.status(401).json({
            error: "invalid_token",
            error_description:
              "The provided OAuth token is invalid or has expired.",
            timestamp: new Date().toISOString(),
          });
        }
        if (credential !== "live") return refuseOverLimit(res);
      }

      const endpoint = await endpointsRepository.findByName(endpointName);
      if (!endpoint) {
        if (overLimit) return refuseOverLimit(res);
        if (probeKey) limiter.recordDistinctFailure(probeKey, endpointName);
        reportProbe(endpointName, clientIp);
        return sendAuthenticationRequiredChallenge(req, res);
      }

      // Add the endpoint info to the request for use in handlers
      const authReq = req as ApiKeyAuthenticatedRequest;
      authReq.namespaceUuid = endpoint.namespace_uuid;
      authReq.endpointName = endpointName;
      authReq.endpoint = endpoint;

      if (overLimit) {
        const verdict = await previewAuthentication(req);
        if (!verdict.served) {
          // A fault of ours stays one: a 429 would blame the caller for it.
          return verdict.status >= 500
            ? res.status(verdict.status).json(verdict.body)
            : refuseOverLimit(res);
        }
      }

      next();
    } catch (error) {
      logger.error("Error looking up endpoint:", describeDbError(error));
      return res.status(500).json({
        error: "Internal server error",
        message: "Failed to lookup endpoint",
        timestamp: new Date().toISOString(),
      });
    }
  };
}

// Middleware to lookup endpoint by name and add namespace info to request.
// Mounted IN FRONT of authentication on the whole `/metamcp` data plane, so an
// unknown name answers with the ordinary challenge.
export const lookupEndpoint = createLookupEndpoint();
