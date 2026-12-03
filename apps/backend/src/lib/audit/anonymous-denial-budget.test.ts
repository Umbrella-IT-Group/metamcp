/**
 * The budget for audit rows about callers with no resolved actor: per-key
 * collapse, a per-surface hourly ceiling, the counts carried on the next row
 * written, and state that is separate from origin-policy's limiter.
 *
 * The limiter takes the clock as an argument, so these cases pass `now`
 * directly instead of faking timers.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

import {
  __resetOriginPolicyStateForTesting,
  decideAuditRow,
  ORIGIN_AUDIT_CEILING_PER_WINDOW,
  ORIGIN_REPORT_INTERVAL_MS,
  ORIGIN_WINDOW_MS,
} from "../origin-policy";
import {
  __resetAnonymousDenialBudgetForTesting,
  ANONYMOUS_DENIAL_CEILING_PER_WINDOW,
  type AnonymousDenialKeyParts,
  decideAnonymousDenialRow,
} from "./anonymous-denial-budget";

const T0 = 1_800_000_000_000;

const parts = (
  overrides: Partial<AnonymousDenialKeyParts> = {},
): AnonymousDenialKeyParts => ({
  surface: "mcp_auth",
  clientAddress: "203.0.113.7",
  target: "11111111-1111-4111-8111-111111111111",
  reason: "no_credential",
  ...overrides,
});

beforeEach(() => {
  __resetAnonymousDenialBudgetForTesting();
  __resetOriginPolicyStateForTesting();
});

describe("per-key collapse", () => {
  it("writes the first refusal and swallows the rest of the minute, counting them", () => {
    expect(decideAnonymousDenialRow(parts(), T0)).toEqual({
      report: true,
      suppressed: 0,
      droppedByCeiling: 0,
    });
    for (let i = 1; i <= 500; i += 1) {
      const decision = decideAnonymousDenialRow(parts(), T0 + i);
      expect(decision.report).toBe(false);
      expect(decision.suppressed).toBe(i);
    }
    const next = decideAnonymousDenialRow(
      parts(),
      T0 + ORIGIN_REPORT_INTERVAL_MS,
    );
    expect(next).toEqual({
      report: true,
      suppressed: 500,
      droppedByCeiling: 0,
    });
  });

  it.each([
    ["address", { clientAddress: "203.0.113.8" }],
    ["endpoint", { target: "22222222-2222-4222-8222-222222222222" }],
    ["reason", { reason: "invalid_api_key" }],
    ["surface", { surface: "oauth_register" as const }],
  ])("a different %s is a different key", (_name, override) => {
    expect(decideAnonymousDenialRow(parts(), T0).report).toBe(true);
    expect(decideAnonymousDenialRow(parts(override), T0 + 1).report).toBe(true);
  });

  it("an unknown address collapses to one key instead of escaping the budget", () => {
    const unknown = parts({ clientAddress: null });
    expect(decideAnonymousDenialRow(unknown, T0).report).toBe(true);
    expect(
      decideAnonymousDenialRow(parts({ clientAddress: undefined }), T0 + 1)
        .report,
    ).toBe(false);
  });

  it("does not let a key's parts run together into another key", () => {
    // ("a", "bc") and ("ab", "c") must stay two keys.
    expect(
      decideAnonymousDenialRow(parts({ clientAddress: "a", target: "bc" }), T0)
        .report,
    ).toBe(true);
    expect(
      decideAnonymousDenialRow(
        parts({ clientAddress: "ab", target: "c" }),
        T0 + 1,
      ).report,
    ).toBe(true);
  });
});

describe("hourly ceiling", () => {
  it("many distinct keys write exactly the ceiling, then are dropped and counted", () => {
    const ceiling = ANONYMOUS_DENIAL_CEILING_PER_WINDOW.mcp_auth;
    let written = 0;
    for (let i = 0; i < ceiling + 40; i += 1) {
      const decision = decideAnonymousDenialRow(
        parts({ clientAddress: `address-${i}` }),
        T0 + i,
      );
      if (decision.report) written += 1;
    }
    expect(written).toBe(ceiling);

    const nextHour = decideAnonymousDenialRow(
      parts({ clientAddress: "address-later" }),
      T0 + ORIGIN_WINDOW_MS + 1_000,
    );
    expect(nextHour).toEqual({
      report: true,
      suppressed: 0,
      droppedByCeiling: 40,
    });
  });

  it("a key dropped by the ceiling still carries what it had swallowed", () => {
    const ceiling = ANONYMOUS_DENIAL_CEILING_PER_WINDOW.mcp_auth;
    decideAnonymousDenialRow(parts({ clientAddress: "early" }), T0);
    decideAnonymousDenialRow(parts({ clientAddress: "early" }), T0 + 1);
    decideAnonymousDenialRow(parts({ clientAddress: "early" }), T0 + 2);
    for (let i = 0; i < ceiling; i += 1) {
      decideAnonymousDenialRow(parts({ clientAddress: `fill-${i}` }), T0 + 3);
    }
    // After the interval the early key asks again, with the ceiling reached.
    const dropped = decideAnonymousDenialRow(
      parts({ clientAddress: "early" }),
      T0 + ORIGIN_REPORT_INTERVAL_MS + 10,
    );
    expect(dropped.report).toBe(false);
    expect(dropped.suppressed).toBe(2);
  });

  it("each surface has its own ceiling, so one flood cannot silence another", () => {
    const ceiling = ANONYMOUS_DENIAL_CEILING_PER_WINDOW.oauth_register;
    for (let i = 0; i < ceiling + 5; i += 1) {
      decideAnonymousDenialRow(
        parts({ surface: "oauth_register", clientAddress: `flood-${i}` }),
        T0 + i,
      );
    }
    expect(
      decideAnonymousDenialRow(
        parts({ surface: "oauth_register", clientAddress: "one-more" }),
        T0 + 1_000,
      ).report,
    ).toBe(false);
    expect(
      decideAnonymousDenialRow(
        parts({ surface: "mcp_auth", clientAddress: "real-client" }),
        T0 + 1_000,
      ).report,
    ).toBe(true);
    expect(
      decideAnonymousDenialRow(
        parts({ surface: "oauth_authorize", clientAddress: "real-client" }),
        T0 + 1_000,
      ).report,
    ).toBe(true);
  });

  it("a normal Monday burst of real clients never reaches the MCP ceiling", () => {
    // 80 clients, each opening 6 endpoints, each with the discovery 401 and
    // an immediate retry: 960 refusals, 480 of them first of their key.
    let written = 0;
    for (let client = 0; client < 80; client += 1) {
      for (let endpoint = 0; endpoint < 6; endpoint += 1) {
        const key = parts({
          clientAddress: `198.51.100.${client}`,
          target: `endpoint-${endpoint}`,
        });
        for (let attempt = 0; attempt < 2; attempt += 1) {
          if (
            decideAnonymousDenialRow(key, T0 + client * 1_000 + attempt).report
          ) {
            written += 1;
          }
        }
      }
    }
    expect(written).toBe(480);
    expect(written).toBeLessThan(ANONYMOUS_DENIAL_CEILING_PER_WINDOW.mcp_auth);
  });
});

describe("separate from the origin guard's budget", () => {
  it("a flood here leaves the origin guard's audit ceiling untouched", () => {
    for (let i = 0; i < 1_000; i += 1) {
      decideAnonymousDenialRow(parts({ clientAddress: `flood-${i}` }), T0 + i);
    }
    let originWritten = 0;
    for (let i = 0; i < ORIGIN_AUDIT_CEILING_PER_WINDOW; i += 1) {
      if (decideAuditRow(`origin-${i}`, T0 + i).report) originWritten += 1;
    }
    expect(originWritten).toBe(ORIGIN_AUDIT_CEILING_PER_WINDOW);
  });

  it("a flood of origin refusals leaves this budget untouched", () => {
    for (let i = 0; i < 200; i += 1) decideAuditRow(`origin-${i}`, T0 + i);
    expect(decideAnonymousDenialRow(parts(), T0 + 1_000).report).toBe(true);
  });
});
