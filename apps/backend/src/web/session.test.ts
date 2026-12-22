import { describe, expect, it, vi } from "vitest";

import { createSessionCheck } from "./session";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status });

const check = (answer: () => Promise<Response>) => {
  const handler = vi.fn((_request: Request) => answer());
  return {
    handler,
    hasSession: createSessionCheck(handler, "https://gateway.example.test"),
  };
};

describe("createSessionCheck", () => {
  it("asks for the session under APP_URL with the cookie alone", async () => {
    const { handler, hasSession } = check(async () => json({ user: {} }));

    expect(await hasSession("a=1; b=2")).toBe(true);
    const request = handler.mock.calls[0]?.[0];
    expect(request?.url).toBe(
      "https://gateway.example.test/api/auth/get-session",
    );
    expect([...(request?.headers ?? [])]).toEqual([["cookie", "a=1; b=2"]]);
  });

  it("sends no cookie header when the request had none", async () => {
    const { handler, hasSession } = check(async () => json(null));

    expect(await hasSession(undefined)).toBe(false);
    expect([...(handler.mock.calls[0]?.[0].headers ?? ["none"])]).toEqual([]);
  });

  it.each([
    ["a null body", async () => json(null)],
    ["an error status", async () => json({ user: {} }, 500)],
    ["a body that is not JSON", async () => new Response("<html>")],
    [
      "a failure",
      async (): Promise<Response> => {
        throw new Error("database is down");
      },
    ],
  ])("counts %s as signed out", async (_name, answer) => {
    expect(await check(answer).hasSession("a=1")).toBe(false);
  });
});
