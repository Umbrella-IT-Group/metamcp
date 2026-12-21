// @vitest-environment node
import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";

import { middleware } from "./middleware";

describe("page addresses", () => {
  it("sends a page with no language segment to /en and keeps the query", async () => {
    const response = await middleware(
      new NextRequest("https://gateway.example.com/consent?areq=abc", {
        headers: {
          // English is the only language shipped: neither a browser that
          // prefers another one nor a preference cookie saved before the
          // others were removed may lead to a page that no longer exists.
          "accept-language": "zh-CN,zh;q=0.9",
          cookie: "preferred-language=ko",
        },
      }),
    );

    expect(response.status).toBe(307);
    expect(response.headers.get("location")).toBe(
      "https://gateway.example.com/en/consent?areq=abc",
    );
  });
});
