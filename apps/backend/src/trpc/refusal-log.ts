import { ClientSafeError } from "@/lib/client-safe-error";
import logger from "@/utils/logger";

import { OwnershipRefusal } from "../db/repositories/ownership-invariant";

/**
 * Log a refusal that is answered to the caller as a sentence (a rule, not a
 * fault): its class, or the rule an ownership refusal names, and nothing of
 * the request. Info level, because the caller was told and nothing failed.
 * Lives outside the implementation files so a caught error is never handed to
 * the logger in them (log-safe-db-errors.guard.test.ts).
 */
export function logRefusal(error: ClientSafeError, what: string): void {
  logger.info(
    `Refused ${what}: ${error instanceof OwnershipRefusal ? error.rule : error.name}`,
  );
}
