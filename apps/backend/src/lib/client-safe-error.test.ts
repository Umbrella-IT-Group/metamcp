/**
 * `clientSafeMessage` is the one route a caught error takes into a reply
 * (trpc/reply-field-safe-errors.guard.test.ts keeps every other route shut):
 * an error written for the caller keeps its message, and any other error,
 * above all a database error whose message quotes SQL and bound values, is
 * answered with the fixed sentence.
 */
import { DrizzleQueryError } from "drizzle-orm/errors";
import { describe, expect, it } from "vitest";

import { ServerNameTakenError } from "../db/repositories/mcp-server-name-rule";
import { ServerCredentialRetentionError } from "../db/repositories/mcp-server-update-plan";
import {
  OwnershipRefusal,
  ServerNotOwnedError,
} from "../db/repositories/ownership-invariant";
import {
  ClientSafeError,
  clientSafeMessage,
  INTERNAL_ERROR_MESSAGE,
} from "./client-safe-error";
import { BearerTokenKekMissingError } from "./metamcp/server-bearer-crypto";

const SECRET = "zz-sentinel-value-1234";

describe("clientSafeMessage", () => {
  it("keeps the message of an error written for the caller", () => {
    const written: Error[] = [
      new ClientSafeError("Server name is invalid"),
      new ServerNameTakenError(),
      new ServerCredentialRetentionError("Send the headers again"),
      new BearerTokenKekMissingError(),
      new OwnershipRefusal("server_not_found", "A server could not be found"),
      new ServerNotOwnedError("update"),
    ];
    for (const error of written) {
      expect(clientSafeMessage(error), error.name).toBe(error.message);
    }
  });

  it("answers any other error with the fixed sentence, whatever it says", () => {
    const driver = new DrizzleQueryError(
      `insert into "api_keys" values ($1)`,
      [SECRET],
      new Error(`duplicate key value violates unique constraint (${SECRET})`),
    );
    for (const error of [
      driver,
      new Error(`Failing row contains (${SECRET})`),
      new TypeError(SECRET),
      SECRET,
      { message: SECRET },
      null,
      undefined,
    ]) {
      expect(clientSafeMessage(error)).toBe(INTERNAL_ERROR_MESSAGE);
      expect(clientSafeMessage(error)).not.toContain(SECRET);
    }
  });

  it("uses the fallback a caller names, for an error that is not safe", () => {
    expect(clientSafeMessage(new Error(SECRET), "Failed to refresh")).toBe(
      "Failed to refresh",
    );
    expect(
      clientSafeMessage(new ClientSafeError("kept"), "Failed to refresh"),
    ).toBe("kept");
  });
});
