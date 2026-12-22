import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

import { useTranslations } from "./useTranslations";

vi.mock("@/lib/navigation", () => ({ usePathname: () => "/en" }));

const KEY = "mcp-servers:tools.noToolsFromMcp";
const Text = () => useTranslations().t(KEY);

describe("useTranslations", () => {
  it("has the texts on the first render", () => {
    const text = renderToStaticMarkup(createElement(Text));
    expect(text).not.toBe("");
    expect(text).not.toBe(KEY);
  });
});
