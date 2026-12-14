/**
 * The short reason the servers page shows next to "last connect failed" is
 * text from a failed connection (an undici error, a backend's own message).
 * It must carry no header, query string, user info or token, and it must be
 * short. Oracles: the redaction contract of lib/diagnostic-redaction.ts (what
 * counts as a secret here) and the brief of the change (an origin at most,
 * never a URL path or query).
 */
import { describe, expect, it } from "vitest";

import {
  CONNECT_FAILURE_REASON_MAX_LENGTH,
  connectFailureReasonOf,
  scrubConnectFailureReason,
} from "./connect-failure-reason";

describe("scrubConnectFailureReason", () => {
  it("keeps a plain network reason as written", () => {
    expect(
      scrubConnectFailureReason("getaddrinfo ENOTFOUND stage.example.org"),
    ).toBe("getaddrinfo ENOTFOUND stage.example.org");
    expect(
      scrubConnectFailureReason("connect ECONNREFUSED 172.18.0.13:3000"),
    ).toBe("connect ECONNREFUSED 172.18.0.13:3000");
  });

  it("reduces a URL to its origin: no user info, path, query or fragment", () => {
    const out = scrubConnectFailureReason(
      "fetch failed for https://svc:hunter2@gw.example.org:8443/t/abc123token/mcp?api_key=SECRETKEY&x=1#frag",
    );
    expect(out).toBe("fetch failed for https://gw.example.org:8443");
    for (const leaked of [
      "svc",
      "hunter2",
      "abc123token",
      "SECRETKEY",
      "frag",
      "/t/",
      "?",
    ]) {
      expect(out).not.toContain(leaked);
    }
  });

  it("removes an Authorization header value and a bearer token", () => {
    const out = scrubConnectFailureReason(
      "request failed: Authorization: Bearer sk-live-aaaaaaaaaaaaaaaa and Bearer zzzzzzzzzzzzzz",
    );
    expect(out).not.toContain("sk-live-aaaaaaaaaaaaaaaa");
    expect(out).not.toContain("zzzzzzzzzzzzzz");
  });

  it("removes a secret-named pair and a cookie line", () => {
    const out = scrubConnectFailureReason(
      'bad config token=abc123def456 "password": "p4ssw0rd" Cookie: sid=1234567',
    );
    for (const leaked of ["abc123def456", "p4ssw0rd", "sid=1234567"]) {
      expect(out).not.toContain(leaked);
    }
  });

  it("removes a long opaque run and a gateway API key", () => {
    const out = scrubConnectFailureReason(
      `rejected sk_mt_AbCdEf123456 and ${"A1".repeat(30)}`,
    );
    expect(out).not.toContain("sk_mt_AbCdEf123456");
    expect(out).not.toContain("A1".repeat(30));
  });

  it("collapses line breaks and control characters to single spaces", () => {
    expect(scrubConnectFailureReason("one\r\ntwo\t\tthree\u0000four")).toBe(
      "one two three four",
    );
  });

  it("caps the length, after redaction", () => {
    const out = scrubConnectFailureReason(`x ${"word ".repeat(200)}`);
    expect(out.length).toBeLessThanOrEqual(CONNECT_FAILURE_REASON_MAX_LENGTH);
    expect(out.endsWith("...")).toBe(true);
  });

  it("answers with a fixed text when nothing readable is left", () => {
    expect(scrubConnectFailureReason("   \n ")).toBe("Connect failed");
    expect(scrubConnectFailureReason("")).toBe("Connect failed");
  });
});

describe("connectFailureReasonOf", () => {
  const BODY = "backend body text that must not be shown";

  it("names an SDK transport HTTP answer by its status, never its body", () => {
    const streamable = Object.assign(
      new Error(`Streamable HTTP error: Error POSTing to endpoint: ${BODY}`),
      { code: 502 },
    );
    const sse = Object.assign(new Error(`SSE error: ${BODY}`), { code: 500 });
    const ssePost = new Error(`Error POSTing to endpoint (HTTP 503): ${BODY}`);
    for (const [error, status] of [
      [streamable, 502],
      [sse, 500],
      [ssePost, 503],
    ] as const) {
      const reason = connectFailureReasonOf(error, "fallback");
      expect(reason).toBe(
        `the backend answered the connect with HTTP ${status}`,
      );
      expect(reason).not.toContain(BODY);
    }
  });

  it("finds that error inside a cause chain", () => {
    const inner = Object.assign(new Error(`SSE error: ${BODY}`), { code: 500 });
    const outer = new Error("connect failed", { cause: inner });
    expect(connectFailureReasonOf(outer, "fallback")).toBe(
      "the backend answered the connect with HTTP 500",
    );
  });

  it("returns the given detail for every other error", () => {
    expect(connectFailureReasonOf(new Error("terminated"), "terminated")).toBe(
      "terminated",
    );
    expect(connectFailureReasonOf("not an error", "detail")).toBe("detail");
    // A syscall-style numeric code that is not an HTTP status stays as is.
    const odd = Object.assign(new Error("SSE error: x"), { code: -32000 });
    expect(connectFailureReasonOf(odd, "detail")).toBe("detail");
  });
});
