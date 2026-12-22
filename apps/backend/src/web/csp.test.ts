/**
 * The policy of the web app's pages, pinned whole: a signed-in tab holds tool
 * server tokens, so a looser directive has to be a deliberate edit here.
 */
import { describe, expect, it } from "vitest";

import { buildCsp } from "./csp";

const POLICY = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "frame-src 'none'",
  "form-action 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "connect-src 'self'",
];

describe("buildCsp", () => {
  it("is this for every page", () => {
    expect(buildCsp()).toBe(POLICY.join("; "));
  });

  it("widens only the directive it is given sources for", () => {
    expect(
      buildCsp({
        formActionSources: ["https://client.example.test"],
        connectSources: ["https:"],
      }),
    ).toBe(
      POLICY.join("; ")
        .replace(
          "form-action 'self'",
          "form-action 'self' https://client.example.test",
        )
        .replace("connect-src 'self'", "connect-src 'self' https:"),
    );
  });
});
