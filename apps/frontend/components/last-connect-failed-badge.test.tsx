/**
 * The servers page's "last connect failed" indicator: a warning badge whose
 * tooltip says it is an indicator only (gates nothing, clears on the next
 * successful connect and on a gateway restart), when it failed, and why (the
 * reason is absent for a caller who is not shown connection detail). The
 * reason is gateway text, so it must be rendered as text, never as markup.
 */
import * as React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getTranslation, loadTranslations } from "@/lib/i18n";

import { LastConnectFailedBadge } from "./last-connect-failed-badge";

beforeEach(() => {
  // Next supplies the automatic JSX runtime; this Vitest config emits classic
  // JSX. Supply its React binding without changing the app's build config.
  vi.stubGlobal("React", React);
});
afterEach(() => vi.unstubAllGlobals());

async function render(failure: {
  at: string;
  reason: string | null;
}): Promise<string> {
  const dictionary = await loadTranslations("en");
  return renderToStaticMarkup(
    React.createElement(LastConnectFailedBadge, {
      failure,
      t: (key, params) => getTranslation(dictionary, key, params),
    }),
  );
}

describe("LastConnectFailedBadge", () => {
  it("shows the badge text and a tooltip with the hint, the time and the reason", async () => {
    const html = await render({
      at: "2026-12-14T09:30:00.000Z",
      reason: "getaddrinfo ENOTFOUND stage.example.org",
    });

    expect(html).toContain("Last connect failed</span>");
    expect(html).toContain("does not disable the server");
    expect(html).toContain("clears on the next successful connect");
    expect(html).toContain("when the gateway restarts");
    expect(html).toContain("Failed at ");
    expect(html).toContain("Reason: getaddrinfo ENOTFOUND stage.example.org");
  });

  it("leaves the reason line out when the caller is not shown one", async () => {
    const html = await render({ at: "2026-12-14T09:30:00.000Z", reason: null });

    expect(html).toContain("Last connect failed</span>");
    expect(html).not.toContain("Reason:");
  });

  it("leaves the time line out for a time it cannot read", async () => {
    const html = await render({ at: "not a date", reason: null });

    expect(html).not.toContain("Failed at");
    expect(html).not.toContain("Invalid Date");
  });

  it("renders the reason as text, never as markup", async () => {
    const html = await render({
      at: "2026-12-14T09:30:00.000Z",
      reason: '"><script>alert(1)</script>',
    });

    expect(html).not.toContain("<script>");
  });

  it.each(["ko", "zh"] as const)(
    "resolves every key in %s (falls back to the English text)",
    async (locale) => {
      const dictionary = await loadTranslations(locale);
      for (const key of ["badge", "hint", "failedAt", "reason"]) {
        const full = `mcp-servers:lastConnectFailed.${key}`;
        expect(
          getTranslation(dictionary, full, { time: "x", reason: "y" }),
        ).not.toBe(full);
      }
    },
  );
});
