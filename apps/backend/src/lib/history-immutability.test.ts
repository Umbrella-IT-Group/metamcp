import { beforeEach, describe, expect, it, vi } from "vitest";

const { loggerMock } = vi.hoisted(() => ({
  loggerMock: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

vi.mock("@/utils/logger", () => ({ default: loggerMock }));

const { clampRetentionToDbWindow, resolveHistoryImmutabilityDays } =
  await import("./history-immutability");

beforeEach(() => {
  vi.clearAllMocks();
});

describe("resolveHistoryImmutabilityDays", () => {
  it.each([[undefined], [""], ["  "]])(
    "means the 30-day default for %o, silently",
    (raw) => {
      expect(resolveHistoryImmutabilityDays(raw)).toBe(30);
      expect(loggerMock.warn).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["1", 1],
    ["7", 7],
    [" 14 ", 14],
    ["30", 30],
    ["90", 90],
    ["36500", 36500],
  ])("accepts %o as %i", (raw, expected) => {
    expect(resolveHistoryImmutabilityDays(raw)).toBe(expected);
    expect(loggerMock.warn).not.toHaveBeenCalled();
  });

  it.each([
    ["0"],
    ["-7"],
    ["7.5"],
    ["7d"],
    ["1e1"],
    ["abc"],
    ["36501"],
    ["99999999999999999999"],
  ])("falls back to 30 with a WARN for the invalid value %o", (raw) => {
    expect(resolveHistoryImmutabilityDays(raw)).toBe(30);
    const warned = loggerMock.warn.mock.calls.map(String).join("\n");
    expect(warned).toContain("HISTORY_IMMUTABILITY_DAYS");
    expect(warned).toContain("30-day default");
  });
});

describe("clampRetentionToDbWindow", () => {
  it("leaves a retention at or beyond the enforced window alone, silently", () => {
    expect(clampRetentionToDbWindow("t", 7, 7)).toBe(7);
    expect(clampRetentionToDbWindow("t", 90, 30)).toBe(90);
    expect(loggerMock.warn).not.toHaveBeenCalled();
  });

  it("raises a retention below the enforced window (env 7, database 30) and warns once", () => {
    expect(clampRetentionToDbWindow("gw", 7, 30)).toBe(30);
    expect(clampRetentionToDbWindow("gw", 7, 30)).toBe(30);
    expect(loggerMock.warn).toHaveBeenCalledTimes(1);
    const warned = String(loggerMock.warn.mock.calls[0][0]);
    expect(warned).toContain("gw retention is 7 days");
    expect(warned).toContain("30-day immutability window");

    // A different window or table is a different problem and warns again.
    clampRetentionToDbWindow("gw", 7, 45);
    clampRetentionToDbWindow("other", 7, 30);
    expect(loggerMock.warn).toHaveBeenCalledTimes(3);
  });
});
