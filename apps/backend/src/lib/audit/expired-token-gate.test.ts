import { beforeEach, describe, expect, it } from "vitest";

import {
  firstExpiredTokenSighting,
  resetExpiredTokenGateForTesting,
} from "./expired-token-gate";

beforeEach(() => {
  resetExpiredTokenGateForTesting();
});

describe("firstExpiredTokenSighting", () => {
  it("passes the first sighting of a credential and refuses the rest", () => {
    expect(firstExpiredTokenSighting("oauth.token.userinfo", "abc")).toBe(true);
    expect(firstExpiredTokenSighting("oauth.token.userinfo", "abc")).toBe(
      false,
    );
    expect(firstExpiredTokenSighting("oauth.token.userinfo", "abc")).toBe(
      false,
    );
  });

  it("keeps each action and each credential separate", () => {
    expect(firstExpiredTokenSighting("oauth.token.userinfo", "abc")).toBe(true);
    expect(firstExpiredTokenSighting("oauth.token.introspect", "abc")).toBe(
      true,
    );
    expect(firstExpiredTokenSighting("oauth.token.userinfo", "def")).toBe(true);
  });

  it("always passes a credential that could not be fingerprinted", () => {
    expect(firstExpiredTokenSighting("oauth.token.userinfo", null)).toBe(true);
    expect(firstExpiredTokenSighting("oauth.token.userinfo", null)).toBe(true);
  });

  it("stays bounded: a flood of distinct credentials clears the set", () => {
    for (let i = 0; i < 10_000; i += 1) {
      firstExpiredTokenSighting("oauth.token.userinfo", `k${i}`);
    }
    // The set was full; the next distinct key clears it, so the first key is
    // seen as new again instead of memory growing without bound.
    expect(firstExpiredTokenSighting("oauth.token.userinfo", "overflow")).toBe(
      true,
    );
    expect(firstExpiredTokenSighting("oauth.token.userinfo", "k0")).toBe(true);
  });
});
