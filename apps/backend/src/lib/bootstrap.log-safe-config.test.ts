/**
 * The boot log names a variable and never its value: the lists that are no
 * longer read hold passwords and keys, and so does the first user's password.
 */
import { format } from "node:util";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../auth", () => ({ auth: { handler: vi.fn() } }));
vi.mock("../db", () => ({
  db: {
    // A completed bootstrap skips account creation while still running the
    // real environment parser, validation and registration-control writes
    // against stubs.
    query: {
      configTable: { findFirst: vi.fn(async () => ({ value: "true" })) },
    },
    insert: vi.fn(() => ({
      values: () => ({ onConflictDoUpdate: async () => undefined }),
    })),
  },
}));
vi.mock("./audit/admin-event", () => ({ emitAdminEvent: vi.fn() }));

import { initializeEnvironmentConfiguration } from "./bootstrap.service";

const SECRET = "fake-env-secret-ffff6666";
const LISTS = [
  "BOOTSTRAP_USERS",
  "BOOTSTRAP_API_KEYS",
  "BOOTSTRAP_NAMESPACES",
  "BOOTSTRAP_ENDPOINTS",
] as const;

beforeEach(() => {
  for (const key of [
    ...LISTS,
    "BOOTSTRAP_USER_EMAIL",
    "BOOTSTRAP_USER_PASSWORD",
  ]) {
    vi.stubEnv(key, "");
  }
  vi.stubEnv("BOOTSTRAP_ONLY_FIRST_RUN", "true");
  vi.stubEnv("BOOTSTRAP_DEBUG", "true");
  vi.spyOn(console, "log").mockImplementation(() => undefined);
  vi.spyOn(console, "warn").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

const printed = () =>
  [...vi.mocked(console.log).mock.calls, ...vi.mocked(console.warn).mock.calls]
    .map((args) => format(...args))
    .join("\n");

describe.each(LISTS)("boot output for the unread list %s", (variable) => {
  it.each([
    ["malformed JSON", `${SECRET}{`],
    ["a JSON array", JSON.stringify([{ password: SECRET, key: SECRET }])],
  ])("names the variable and not its value (%s)", async (_kind, value) => {
    vi.stubEnv(variable, value);

    await initializeEnvironmentConfiguration();

    expect(printed()).toContain(variable);
    expect(printed()).not.toContain("fake-env");
  });
});

describe("boot output for the first user", () => {
  it("does not print the password, not even one it warns about", async () => {
    vi.stubEnv("BOOTSTRAP_USER_EMAIL", "admin@example.com");
    // Under the length floor, so validation has something to say about it.
    vi.stubEnv("BOOTSTRAP_USER_PASSWORD", "fake-env-pw");

    await initializeEnvironmentConfiguration();

    expect(printed()).toContain("less than 14 characters");
    expect(printed()).not.toContain("fake-env");
  });
});
