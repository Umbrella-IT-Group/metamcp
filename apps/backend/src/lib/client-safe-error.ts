/**
 * Errors whose message is written by this gateway, never by a driver, and so
 * may be put in a reply.
 *
 * A tRPC implementation returns `{ success: false, message }` as ordinary
 * response data, which tRPC's own error masking does not cover. An error
 * caught there can be a database error whose message quotes the SQL and the
 * bound values, so a catch-all names a message only through
 * `clientSafeMessage`: an error that extends `ClientSafeError` (a refusal, a
 * validation sentence or a configuration problem written for the caller)
 * keeps its message, and anything else is answered with the fixed fallback.
 * The full error still goes to the log, through `describeDbError`.
 *
 * `trpc/reply-field-safe-errors.guard.test.ts` keeps a caught error out of a
 * reply field by any other route.
 */
export class ClientSafeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ClientSafeError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** The answer for an error that is not safe to quote. */
export const INTERNAL_ERROR_MESSAGE = "Internal server error";

/**
 * The message of `error` when it is a `ClientSafeError`, otherwise `fallback`.
 * Never reads the message of any other error.
 */
export function clientSafeMessage(
  error: unknown,
  fallback: string = INTERNAL_ERROR_MESSAGE,
): string {
  return error instanceof ClientSafeError ? error.message : fallback;
}
