import logger from "@/utils/logger";

/**
 * A cap on the standing PENDING self-registered clients.
 *
 * WHY. `POST /oauth/register` needs no credential, and a successful pending
 * registration writes two things that outlive the request: an `oauth_clients`
 * row and an `oauth.dcr.register` row in the append-only `audit_log`. The
 * per-address limiter (utils.ts, 30 a minute per address) bounds one source,
 * not the total, and the retention sweep (./client-retention.ts) only reaps a
 * pending row after DCR_CLIENT_RETENTION_DAYS (7 by default). Between them a
 * spread-out caller can still stand up many pending clients and as many
 * permanent audit rows. This caps the number that can be waiting at once.
 *
 * WHAT IS COUNTED. Rows with `registration_source = 'dcr'` and
 * `approval_status = 'pending'`: exactly the rows the retention sweep reaps
 * after its window. Approved clients (including policy-approved ones),
 * administrator-created, client-metadata-document and rejected rows are not
 * counted, so an approved client never takes a pending slot. Approving or
 * rejecting a pending client frees its slot at once, and the sweep frees the
 * rest as they age out.
 *
 * WHAT IT NEVER REFUSES. A registration the auto-approval policy approves
 * (./dcr-auto-approval) and any registration in `open` mode: those are stored
 * approved, so they are not pending and the check is skipped for them.
 *
 * SIZING. A pending client is one a person is expected to look at within the
 * retention window. A deployment of this size sees a handful a week, so 100
 * standing is far above real use. At the default retention (7 days) a flood
 * that fills the cap holds it for at most a week unless an administrator
 * rejects the junk rows (a rejected row stops counting immediately and is
 * deleted a day later), and it bounds the audit rows those registrations add
 * to the cap plus whatever the sweep frees. Raise it with
 * DCR_MAX_PENDING_CLIENTS if legitimate pending registrations are being
 * refused; `0` or a negative value turns the cap off.
 *
 * AT THE CAP. The registration is refused with the same 400 JSON shape as
 * the door's other refusals (REGISTRATION_PENDING_LIMIT_BODY), nothing is
 * stored, and the refusal is audited through the anonymous-denial budget
 * (lib/audit/anonymous-denial-budget), so a burst at the cap writes a bounded
 * number of rows.
 */

/** Env override for the cap. `<= 0` disables it. */
export const DCR_MAX_PENDING_CLIENTS_ENV = "DCR_MAX_PENDING_CLIENTS";

/** Standing pending self-registrations allowed when the env is unset. */
export const DEFAULT_DCR_MAX_PENDING_CLIENTS = 100;

/**
 * The body of the refusal. RFC 7591 has no code for "the registry is full",
 * so this is the gateway's own error code, like `registration_disabled`
 * (./dcr-mode). Same `error` plus `error_description` shape and the same 400
 * as every other refusal on this endpoint.
 */
export const REGISTRATION_PENDING_LIMIT_BODY = Object.freeze({
  error: "registration_limit_reached",
  error_description:
    "This gateway has reached its limit of client registrations waiting for approval. Ask an administrator for a client, or try again later.",
});

let warnedAbout: string | null = null;

/**
 * Resolve the effective cap.
 *
 * Read per call so a test can exercise more than one value in a file, like
 * resolveDcrClientRetentionDays. An unparseable value falls back to the
 * default instead of switching the cap off: a typo in an env var should not
 * silently disable a control. The warning is written once per distinct bad
 * value, because this runs on an anonymous request path and a line per
 * request would be a log flood of its own.
 */
export function resolveDcrMaxPendingClients(): number {
  const raw = process.env[DCR_MAX_PENDING_CLIENTS_ENV];
  if (raw === undefined || raw.trim() === "") {
    return DEFAULT_DCR_MAX_PENDING_CLIENTS;
  }

  const trimmed = raw.trim();
  // Number() rather than parseInt, so "100abc" and "1e2" are not read as 100.
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed)) {
    if (warnedAbout !== raw) {
      warnedAbout = raw;
      logger.warn(
        `[oauth] ${DCR_MAX_PENDING_CLIENTS_ENV}=${raw} is not an integer; using default ${DEFAULT_DCR_MAX_PENDING_CLIENTS}`,
      );
    }
    return DEFAULT_DCR_MAX_PENDING_CLIENTS;
  }

  return parsed;
}

// ponytail: an in-process queue, which is exact for the one gateway process
// this fork runs. A second replica would need a Postgres advisory lock (the
// way ./oauth-user-lock does) or a conditional INSERT to keep the cap exact.
let tail: Promise<unknown> = Promise.resolve();

/**
 * Run `fn` after every earlier call has finished. The count and the insert
 * that follows it must not interleave, or N concurrent requests at the cap
 * would all read "one slot left" and all store. `tail` never rejects, so a
 * failed `fn` does not poison the queue; its error reaches only its caller.
 */
export function withPendingCapLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = tail.then(fn);
  tail = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}
