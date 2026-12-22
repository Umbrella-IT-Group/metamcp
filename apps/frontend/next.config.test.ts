/**
 * The value-less security headers live in next.config's headers() so they cover
 * static assets too, while the nonce'd CSP is emitted from middleware. These
 * pin the static set on /:path* and the production-only HSTS gate, and the
 * settings the container image depends on.
 */

import { describe, expect, it, vi } from "vitest";

import nextConfig from "./next.config.js";

type HeaderEntry = { key: string; value: string };
type HeaderRule = { source: string; headers: HeaderEntry[] };

async function rulesForEnv(env: string): Promise<HeaderRule[]> {
  // headers() reads NODE_ENV at call time; stubEnv sets it without tripping the
  // read-only NODE_ENV type.
  vi.stubEnv("NODE_ENV", env);
  try {
    return await (
      nextConfig as { headers: () => Promise<HeaderRule[]> }
    ).headers();
  } finally {
    vi.unstubAllEnvs();
  }
}

describe("next.config headers()", () => {
  it("applies the static security headers to every path", async () => {
    const rules = await rulesForEnv("development");
    const global = rules.find((r) => r.source === "/:path*");
    expect(global).toBeDefined();
    const byKey = new Map(global!.headers.map((h) => [h.key, h.value]));
    expect(byKey.get("X-Frame-Options")).toBe("DENY");
    expect(byKey.get("X-Content-Type-Options")).toBe("nosniff");
    expect(byKey.get("Referrer-Policy")).toBe(
      "strict-origin-when-cross-origin",
    );
    expect(byKey.get("Permissions-Policy")).toContain("geolocation=()");
  });

  it("does not set a static CSP here (the nonce'd CSP is middleware's job)", async () => {
    const rules = await rulesForEnv("production");
    const global = rules.find((r) => r.source === "/:path*");
    const keys = global!.headers.map((h) => h.key);
    expect(keys).not.toContain("Content-Security-Policy");
  });

  it("sends HSTS only in production", async () => {
    const dev = await rulesForEnv("development");
    const devGlobal = dev.find((r) => r.source === "/:path*")!;
    expect(
      devGlobal.headers.some((h) => h.key === "Strict-Transport-Security"),
    ).toBe(false);

    const prod = await rulesForEnv("production");
    const prodGlobal = prod.find((r) => r.source === "/:path*")!;
    const hsts = prodGlobal.headers.find(
      (h) => h.key === "Strict-Transport-Security",
    );
    expect(hsts?.value).toContain("max-age=");
    expect(hsts?.value).toContain("includeSubDomains");
  });
});

describe("next.config settings the container image runs on", () => {
  const config = nextConfig as {
    output?: string;
    images?: { unoptimized?: boolean };
    outputFileTracingExcludes?: Record<string, string[]>;
    experimental?: { proxyTimeout?: number };
  };

  it("lets a silent tool call run for ten minutes through the rewrites", () => {
    // Without a value Next ends a proxied request after 30 seconds of silence.
    // The streaming /mcp route sends keepalives and would hide that; a REST
    // tool call sends nothing until it is done.
    expect(config.experimental?.proxyTimeout).toBe(600_000);
  });

  it("builds the standalone server the entrypoint starts", () => {
    expect(config.output).toBe("standalone");
  });

  it("keeps the image optimizer and stray packages out of the standalone server", () => {
    expect(config.images?.unoptimized).toBe(true);
    const globs = Object.values(config.outputFileTracingExcludes ?? {}).flat();
    for (const name of ["typescript", "sharp", "@img", "source-map-support"]) {
      expect(globs).toContain(`**/node_modules/${name}/**`);
    }
  });
});
