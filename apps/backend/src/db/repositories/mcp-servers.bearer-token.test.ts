/**
 * The bearer-token write contract of the MCP servers repository.
 *
 * Two properties are pinned, and the second is a live-outage guard:
 *
 * 1. CREATE and a re-typed UPDATE store the bearer as an `enc:v1:` envelope,
 *    never the plaintext.
 * 2. An UPDATE that carries an EMPTY bearer leaves the stored value alone. The
 *    serializer redacts bearer_token to null on every response, so the edit
 *    form re-submits an empty field on every save that did not re-type the
 *    secret; writing that empty value would blank the credential and break the
 *    upstream connection. The empty value must be dropped from the SET, not
 *    written. This test fails if update() ever writes an empty bearer again.
 *
 * Runs against a Drizzle mock (the repo destructures `db` at module load), so
 * it asserts the call SHAPE the repo produces, not the postgres engine.
 */
import { randomBytes } from "node:crypto";

import { beforeEach, describe, expect, it, vi } from "vitest";

const loggerMock = vi.hoisted(() => ({
  debug: vi.fn(),
  info: vi.fn(),
  warn: vi.fn(),
  error: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({ default: loggerMock }));

const insertChain = {
  values: vi.fn().mockReturnThis(),
  returning: vi.fn().mockResolvedValue([{ uuid: "srv-1" }]),
};
// TEST-EDIT (OAuth session on a destination change): an update compares the
// row as locked with the row written, to know whether the destination moved
// (and the stored upstream OAuth session goes), so the written row carries the
// type and URL of the locked one below: a same-destination save.
const writtenRow = { uuid: "srv-1", type: "STREAMABLE_HTTP", url: null };
const updateChain = {
  set: vi.fn().mockReturnThis(),
  where: vi.fn().mockReturnThis(),
  returning: vi.fn().mockResolvedValue([writtenRow]),
};
// update() reads the current row under FOR UPDATE in a transaction first
// (mcp-servers.repo.ts); same URL here, so the bearer contract below is the
// same-URL one.
const currentRow = {
  type: "STREAMABLE_HTTP",
  url: null,
  bearerToken: "enc:v1:stored",
  headers: {},
};
// TEST-EDIT (SPEC): create() and a rename or owner change now run in a
// transaction that takes the name's lock and looks for another server holding
// the name (db/repositories/mcp-server-name-rule), so the stand-in transaction
// gains `execute` (the lock), `insert` and a `limit` that finds no holder.
const selectChain = {
  from: vi.fn().mockReturnThis(),
  where: vi.fn().mockReturnThis(),
  for: vi.fn(async () => [currentRow]),
  limit: vi.fn(async () => []),
};

vi.mock("../index", () => ({
  db: {
    insert: vi.fn(() => insertChain),
    update: vi.fn(() => updateChain),
    transaction: vi.fn(async (run: (tx: unknown) => Promise<unknown>) =>
      run({
        select: vi.fn(() => selectChain),
        update: vi.fn(() => updateChain),
        insert: vi.fn(() => insertChain),
        execute: vi.fn(async () => ({ rows: [] })),
      }),
    ),
  },
}));

// schema.ts pulls @repo/zod-types, which vitest cannot resolve in unit mode;
// stub the one table the repo touches, with the fields used in the query shape.
vi.mock("../schema", () => ({
  mcpServersTable: {
    uuid: { name: "uuid" },
    name: { name: "name" },
    bearerToken: { name: "bearer_token" },
    created_at: { name: "created_at" },
    user_id: { name: "user_id" },
  },
}));

import {
  BEARER_ENVELOPE_PREFIX,
  BearerTokenKekMissingError,
} from "@/lib/metamcp/server-bearer-crypto";

import { mcpServersRepository } from "./mcp-servers.repo";

const VALID_KEK = randomBytes(32).toString("base64");

beforeEach(() => {
  vi.clearAllMocks();
  updateChain.set.mockReturnThis();
  updateChain.where.mockReturnThis();
  updateChain.returning.mockResolvedValue([writtenRow]);
  selectChain.from.mockReturnThis();
  selectChain.where.mockReturnThis();
  insertChain.values.mockReturnThis();
  insertChain.returning.mockResolvedValue([{ uuid: "srv-1" }]);
  process.env.M365_TOKEN_KEK = VALID_KEK;
  delete process.env.M365_KEK_ID;
});

describe("McpServersRepository bearer-token write contract", () => {
  it("stores a created bearer token as an enc:v1: envelope, not plaintext", async () => {
    await mcpServersRepository.create({
      name: "srv",
      type: "STREAMABLE_HTTP",
      bearerToken: "mcp_endpoint_key_abc123",
    } as never);

    const stored = insertChain.values.mock.calls[0][0].bearerToken;
    expect(stored.startsWith(BEARER_ENVELOPE_PREFIX)).toBe(true);
    expect(stored).not.toContain("mcp_endpoint_key_abc123");
  });

  it("stores a re-typed bearer token on update as an enc:v1: envelope", async () => {
    await mcpServersRepository.update({
      uuid: "srv-1",
      name: "srv",
      bearerToken: "mcp_new_endpoint_key",
    } as never);

    const setArg = updateChain.set.mock.calls[0][0];
    expect(setArg.bearerToken.startsWith(BEARER_ENVELOPE_PREFIX)).toBe(true);
    expect(setArg.bearerToken).not.toContain("mcp_new_endpoint_key");
  });

  it("does NOT write bearer_token on update when the field is empty", async () => {
    await mcpServersRepository.update({
      uuid: "srv-1",
      name: "srv",
      bearerToken: "",
    } as never);

    const setArg = updateChain.set.mock.calls[0][0];
    // The empty value is dropped, so drizzle leaves the stored ciphertext
    // untouched rather than blanking it. Other fields still update.
    expect(setArg).not.toHaveProperty("bearerToken");
    expect(setArg.name).toBe("srv");
  });

  it("does NOT write bearer_token on update when the field is absent", async () => {
    await mcpServersRepository.update({
      uuid: "srv-1",
      name: "srv",
    } as never);

    const setArg = updateChain.set.mock.calls[0][0];
    expect(setArg).not.toHaveProperty("bearerToken");
  });
});

// With no KEK configured the gateway refuses to store a bearer token (it must
// never write one in the clear). The refusal has to reach the caller as itself:
// it used to be flattened by handleDatabaseError into "Please check your input
// and try again", and the log showed a bare "Error", so an operator who had
// simply not set M365_TOKEN_KEK could not tell what to fix (issue #288).
describe("McpServersRepository with no token KEK configured", () => {
  const SECRET = "mcp_endpoint_key_must_not_leak_9f3a";
  const REASON = /M365_TOKEN_KEK is not configured/;

  beforeEach(() => {
    delete process.env.M365_TOKEN_KEK;
  });

  it("create with a bearer token refuses with the real reason and writes nothing", async () => {
    const attempt = mcpServersRepository.create({
      name: "srv",
      type: "STREAMABLE_HTTP",
      bearerToken: SECRET,
    } as never);

    await expect(attempt).rejects.toBeInstanceOf(BearerTokenKekMissingError);
    await expect(attempt).rejects.toThrow(REASON);
    await expect(attempt).rejects.toThrow(
      /Restore the original key if the gateway already stores encrypted credentials/,
    );
    await expect(attempt).rejects.toThrow(
      /For first-time setup, generate a key with `openssl rand -base64 32`/,
    );
    await expect(attempt).rejects.not.toThrow(/check your input/);
    expect(insertChain.values).not.toHaveBeenCalled();
  });

  it("update with a bearer token refuses with the real reason and writes nothing", async () => {
    const attempt = mcpServersRepository.update({
      uuid: "srv-1",
      name: "srv",
      bearerToken: SECRET,
    } as never);

    await expect(attempt).rejects.toThrow(REASON);
    await expect(attempt).rejects.not.toThrow(/check your input/);
    expect(updateChain.set).not.toHaveBeenCalled();
  });

  it("bulkCreate with a bearer token refuses with the real reason and writes nothing", async () => {
    const attempt = mcpServersRepository.bulkCreate([
      { name: "srv", type: "STREAMABLE_HTTP", bearerToken: SECRET },
    ] as never);

    await expect(attempt).rejects.toThrow(REASON);
    await expect(attempt).rejects.not.toThrow(/check your input/);
    expect(insertChain.values).not.toHaveBeenCalled();
  });

  it("never carries the token in the thrown message or the log", async () => {
    let message = "";
    try {
      await mcpServersRepository.create({
        name: "srv",
        type: "STREAMABLE_HTTP",
        bearerToken: SECRET,
      } as never);
    } catch (error) {
      message = (error as Error).message;
    }

    expect(message).not.toBe("");
    expect(message).not.toContain(SECRET);
    const logged = JSON.stringify(loggerMock.error.mock.calls);
    expect(logged).not.toContain(SECRET);
    // The log line names the cause (it used to be a bare "Error").
    expect(logged).toMatch(REASON);
  });

  it("still creates and updates a server that carries no bearer token", async () => {
    await expect(
      mcpServersRepository.create({
        name: "srv",
        type: "STREAMABLE_HTTP",
      } as never),
    ).resolves.toEqual({ uuid: "srv-1" });
    await expect(
      mcpServersRepository.update({ uuid: "srv-1", name: "srv" } as never),
    ).resolves.toBeDefined();
  });
});
