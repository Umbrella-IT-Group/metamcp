/**
 * While both web servers exist, this one sends the headers the Next.js one
 * does: the same policy minus the script nonce, and the same base headers.
 * Deleted together with apps/frontend's middleware and next.config.js.
 */
import type { ServerResponse } from "node:http";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { consentFormActionSources } from "./consent-form-action";
import { buildCsp, type CspOptions, setBaseHeaders } from "./csp";

const FRONTEND_DIR = join(__dirname, "../../../frontend");

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("parity with the Next.js web server", () => {
  it.each<[string, CspOptions]>([
    ["every page", {}],
    ["consent", { formActionSources: ["https://client.example.test"] }],
    ["the OAuth callback", { connectSources: ["https:"] }],
  ])("has the same policy for %s", async (_name, options) => {
    const { buildContentSecurityPolicy } = (await import(
      join(FRONTEND_DIR, "lib/security-headers.ts")
    )) as {
      buildContentSecurityPolicy: (nonce: string, o: CspOptions) => string;
    };
    vi.stubEnv("NODE_ENV", "production");

    expect(buildCsp(options)).toBe(
      buildContentSecurityPolicy("N", options).replace(" 'nonce-N'", ""),
    );
  });

  it("has the same base headers", async () => {
    const { default: nextConfig } = (await import(
      join(FRONTEND_DIR, "next.config.js")
    )) as {
      default: {
        headers: () => Promise<{ headers: { key: string; value: string }[] }[]>;
      };
    };
    vi.stubEnv("NODE_ENV", "production");
    const sent: { key: string; value: string }[] = [];

    setBaseHeaders(
      {
        setHeader: (key: string, value: string) => sent.push({ key, value }),
      } as unknown as ServerResponse,
      true,
    );

    expect(sent).toEqual((await nextConfig.headers())[0]?.headers);
  });

  it("widens form-action for the same paths", async () => {
    const next = (await import(
      join(FRONTEND_DIR, "lib/consent-form-action.ts")
    )) as { consentFormActionSources: typeof consentFormActionSources };
    const areq = Buffer.from(
      JSON.stringify({ redirect_uri: "http://localhost:3118/cb" }),
    ).toString("base64url");

    for (const path of ["/en/consent", "/consent", "/en/login", "/en"]) {
      expect(consentFormActionSources(path, areq)).toEqual(
        next.consentFormActionSources(path, areq),
      );
    }
  });
});
