/**
 * The gateway does not enforce endpoint rate limits, but a database from
 * before that can still have them switched on. Start says so once, and never
 * fails because of it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { loggerMock, countWithStoredRateLimit } = vi.hoisted(() => ({
  loggerMock: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
  countWithStoredRateLimit: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({ default: loggerMock }));
vi.mock("../db/repositories", () => ({
  endpointsRepository: { countWithStoredRateLimit },
  mcpServersRepository: {},
  namespacesRepository: {},
}));
vi.mock("./bootstrap.service", () => ({
  initializeEnvironmentConfiguration: vi.fn(),
}));
vi.mock("./metamcp", () => ({ metaMcpServerPool: {} }));
vi.mock("./metamcp/server-error-tracker", () => ({ serverErrorTracker: {} }));
vi.mock("./metamcp/utils", () => ({ convertDbServerToParams: vi.fn() }));

import { initializeOnStartup } from "./startup";

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("BOOTSTRAP_ENABLE", "false");
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("stored endpoint rate limits at start", () => {
  it("warns once, naming how many endpoints have one", async () => {
    countWithStoredRateLimit.mockResolvedValue(3);

    await initializeOnStartup();

    expect(loggerMock.warn).toHaveBeenCalledTimes(1);
    expect(loggerMock.warn.mock.calls[0]?.[0]).toBe(
      "3 endpoint(s) have a rate limit stored. The gateway no longer enforces endpoint rate limits.",
    );
  });

  it("says nothing when no endpoint has one", async () => {
    countWithStoredRateLimit.mockResolvedValue(0);

    await initializeOnStartup();

    expect(loggerMock.warn).not.toHaveBeenCalled();
    expect(loggerMock.error).not.toHaveBeenCalled();
  });

  it("logs a failed check and lets the start go on", async () => {
    countWithStoredRateLimit.mockRejectedValue(new Error("connection refused"));

    await expect(initializeOnStartup()).resolves.toBeUndefined();

    expect(loggerMock.error).toHaveBeenCalledTimes(1);
    expect(loggerMock.error.mock.calls[0]?.[0]).toBe(
      "Could not check for stored endpoint rate limits (ignored):",
    );
  });
});
