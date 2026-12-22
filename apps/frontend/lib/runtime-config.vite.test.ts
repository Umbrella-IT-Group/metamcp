/** The static build reads its settings from the document's data block. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const load = async () => (await import("./runtime-config.vite")).env;

const documentWith = (textContent: string | null) => ({
  getElementById: (id: string) =>
    id === "app-config" && textContent !== null ? { textContent } : null,
});

beforeEach(() => {
  vi.resetModules();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("env", () => {
  it("reads the published block", async () => {
    vi.stubGlobal(
      "document",
      documentWith('{"NEXT_PUBLIC_APP_URL":"https://gateway.example.test"}'),
    );
    const env = await load();

    expect(env("NEXT_PUBLIC_APP_URL")).toBe("https://gateway.example.test");
    expect(env("NEXT_PUBLIC_BRANDING_ORG_NAME")).toBeUndefined();
  });

  it.each([null, ""])("is empty when the block is %j", async (content) => {
    vi.stubGlobal("document", documentWith(content));

    expect((await load())("NEXT_PUBLIC_APP_URL")).toBeUndefined();
  });

  it("reads the process environment outside a browser", async () => {
    vi.stubEnv("NEXT_PUBLIC_APP_URL", "https://env.example.test");

    expect((await load())("NEXT_PUBLIC_APP_URL")).toBe(
      "https://env.example.test",
    );
  });
});
