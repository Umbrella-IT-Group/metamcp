import express from "express";

import { matchClientIp, normalizeCidrList } from "@/lib/api-key-ip-policy";
import { AUDIT_IP_MAX, clampAuditText } from "@/lib/audit/audit-emitter";
import logger from "@/utils/logger";

/**
 * Naming the caller of a request, for everything that needs to.
 *
 * WHY THIS SITS IN `lib/` RATHER THAN BESIDE THE MIDDLEWARE THAT INTRODUCED IT.
 * It was defined in `middleware/audit-context.middleware`, which is still where
 * the trust assumption and the `trust proxy` decision are written down at
 * length — read that first. It moved here because it stopped being an audit
 * concern: the rate limiters key on it too, and `lib/auth-rate-limiter` is a
 * `lib/` module. `middleware/` imports `lib/` throughout this codebase and
 * `lib/` imports `middleware/` nowhere, so importing upward would have made
 * those two directories mutually dependent — the shape that turns into a real
 * import cycle the first time anything else is added. `audit-context.middleware`
 * re-exports both names, so existing importers are unaffected.
 */

/** Cloudflare's single-value, edge-overwritten client IP header. */
export const CLIENT_IP_HEADER = "cf-connecting-ip";

/**
 * Comma-separated addresses or networks of the proxies whose header counts.
 *
 * Unset, the header is taken from every caller, as it always was: with any
 * other default, an upgrade behind a proxy would put everybody on the proxy's
 * own address, and API-key allowlists and rate limits would refuse them all.
 */
export const CLIENT_IP_TRUSTED_PROXIES_ENV = "CLIENT_IP_TRUSTED_PROXIES";

/** Read per call, so that a test can change it within one file. */
function trustedProxies(): string[] {
  return (process.env[CLIENT_IP_TRUSTED_PROXIES_ENV] ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");
}

/**
 * Check the setting once at start, and warn when it is not there.
 *
 * An entry that cannot be read stops the start. Leaving it out would put every
 * caller on the proxy's address, and going back to the default would leave open
 * what the operator meant to close. Neither would show from outside.
 */
export function initTrustedProxies(): void {
  const entries = trustedProxies();
  if (entries.length === 0) {
    logger.warn(
      `${CLIENT_IP_TRUSTED_PROXIES_ENV} is not set: the CF-Connecting-IP header is believed from every caller. ` +
        "API-key IP allowlists, rate limits and the audit log rely on that address. " +
        "Set it to the address your tunnel or proxy connects from (see example.env).",
    );
    return;
  }
  const checked = normalizeCidrList(entries);
  if (!checked.ok) {
    throw new Error(
      `${CLIENT_IP_TRUSTED_PROXIES_ENV} cannot be read: ${checked.errors.join("; ")}`,
    );
  }
  logger.info(
    `CF-Connecting-IP is believed only from ${checked.cidrs.join(", ")} (${CLIENT_IP_TRUSTED_PROXIES_ENV})`,
  );
}

/** The parts of a request that say where it came from. */
export interface ClientIpSource {
  headers: express.Request["headers"];
  socket?: { remoteAddress?: string };
}

/**
 * The address of the caller.
 *
 * With `CLIENT_IP_TRUSTED_PROXIES` set, the header counts only on a connection
 * from one of those proxies; any other request has the address of its
 * connection, whatever its headers say.
 *
 * Returns undefined rather than a placeholder when the header should be there
 * and is not (a trusted proxy that sends none; without the setting, any direct
 * call): a NULL `actor_ip` is an honest "not known", while a fabricated one
 * would be read as evidence. Callers that need a key rather than a record, the
 * rate limiters, supply their own fallback instead.
 *
 * CLAMPED HERE, at the stamping site, rather than at each emitter. Every audit
 * row's `actor_ip` and every `x-audit-client-ip` the `/api/auth` relay stamps
 * are read from `auditClientIp`, so bounding it once here bounds all of them,
 * and a future emitter cannot forget to. See AUDIT_IP_MAX in
 * `lib/audit/audit-emitter` for why 64 loses no evidence.
 *
 * WHAT THE CLAMP DOES AND DOES NOT BUY THE LIMITERS THAT KEY ON THIS. It
 * bounds per-key SIZE, not key COUNT. A caller rotating the header still mints
 * one map entry per distinct value -- measured at 200k entries for 200k values.
 * The auth limiters reclaim their entries on a ten-minute sweep, through the
 * timer in `lib/auth-rate-limiter`. What bounds the count is the setting above
 * with a proxy that overwrites the header, plus that sweep; it is not this line.
 */
export function resolveClientIp(req: ClientIpSource): string | undefined {
  const proxies = trustedProxies();
  if (proxies.length > 0) {
    const peer = req.socket?.remoteAddress;
    const status = matchClientIp(proxies, peer);
    if (status !== "in_list" && status !== "any_ip_exemption") return peer;
  }
  const raw = req.headers[CLIENT_IP_HEADER];
  // Express lower-cases header names but an array is still possible if a
  // caller sends the header twice. Take the first value; a duplicated
  // CF-Connecting-IP is not something Cloudflare produces, so anything here
  // is malformed input and picking deterministically beats throwing.
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : clampAuditText(trimmed, AUDIT_IP_MAX);
}
