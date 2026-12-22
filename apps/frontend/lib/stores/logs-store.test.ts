/**
 * Importing the log store must fetch nothing. The static build has one bundle,
 * so it is loaded on the sign-in page too, where the refused fetch would turn
 * the visitor's auto refresh off.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const query = vi.fn(async () => ({ success: true, data: [], totalCount: 0 }));

vi.mock("@/lib/trpc", () => ({
  vanillaTrpcClient: { frontend: { logs: { get: { query } } } },
}));

beforeEach(() => {
  vi.resetModules();
  query.mockClear();
  vi.useFakeTimers();
  vi.stubGlobal("window", { addEventListener: vi.fn() });
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: vi.fn() });
});

const source = (file: string) =>
  readFileSync(path.join(__dirname, "..", "..", file), "utf8");

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("the log store", () => {
  it("fetches only once it is asked to, and only once over", async () => {
    const { startLogsPolling } = await import("./logs-store");
    await vi.advanceTimersByTimeAsync(5000);
    expect(query).not.toHaveBeenCalled();

    startLogsPolling();
    startLogsPolling();
    await vi.advanceTimersByTimeAsync(100);
    // The first fetch of the interval, and the one made on every page load.
    expect(query).toHaveBeenCalledTimes(2);

    await vi.advanceTimersByTimeAsync(2000);
    expect(query).toHaveBeenCalledTimes(3);
  });

  it("works in a browser that refuses storage", async () => {
    const refuse = () => {
      throw new DOMException("The operation is insecure.", "SecurityError");
    };
    vi.stubGlobal("localStorage", { getItem: refuse, setItem: refuse });

    const { useLogsStore } = await import("./logs-store");
    expect(useLogsStore.getState().isAutoRefreshing).toBe(true);
    useLogsStore.getState().stopAutoRefresh();
    expect(useLogsStore.getState().isAutoRefreshing).toBe(false);
  });

  // The sidebar's own content is not mounted on a small screen until it is
  // opened, so the call has to be in the layout around it.
  it("is started by the sidebar layout", () => {
    expect(source("app/[locale]/(sidebar)/layout.tsx")).toContain(
      "startLogsPolling();",
    );
  });
});
