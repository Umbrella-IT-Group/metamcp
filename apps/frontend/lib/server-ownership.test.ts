/**
 * What the server forms send for "Private" (issue #312). The forms are
 * client-side React this suite cannot mount (node environment, no DOM), so the
 * decision lives in server-ownership.ts and the forms' source is pinned to use
 * it and to never send `undefined` for Private again.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { beforeEach, describe, expect, it, vi } from "vitest";

const getSession = vi.fn();
vi.mock("@/lib/auth-client", () => ({
  authClient: { getSession: (...args: unknown[]) => getSession(...args) },
}));

import { pickPrivateOwner, resolvePrivateOwner } from "./server-ownership";

const FRONTEND = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

beforeEach(() => {
  getSession.mockReset();
});

describe("pickPrivateOwner", () => {
  it("names the signed-in user for a server that has no owner yet", () => {
    expect(pickPrivateOwner(null, "user-1")).toBe("user-1");
    expect(pickPrivateOwner(undefined, "user-1")).toBe("user-1");
    expect(pickPrivateOwner("", "user-1")).toBe("user-1");
  });

  it("keeps the stored owner, so re-picking Private does not take a server over", () => {
    expect(pickPrivateOwner("owner-9", "user-1")).toBe("owner-9");
  });

  it("returns nothing when no owner is known, never an empty string", () => {
    expect(pickPrivateOwner(null, undefined)).toBeUndefined();
    expect(pickPrivateOwner(null, null)).toBeUndefined();
    expect(pickPrivateOwner(null, "")).toBeUndefined();
  });
});

describe("resolvePrivateOwner", () => {
  it("reads the signed-in user's id from the session", async () => {
    getSession.mockResolvedValue({ data: { user: { id: "user-1" } } });
    await expect(resolvePrivateOwner(null)).resolves.toBe("user-1");
  });

  it("does not ask the session when the server already has an owner", async () => {
    await expect(resolvePrivateOwner("owner-9")).resolves.toBe("owner-9");
    expect(getSession).not.toHaveBeenCalled();
  });

  it("returns nothing when there is no session", async () => {
    getSession.mockResolvedValue({ data: null });
    await expect(resolvePrivateOwner(null)).resolves.toBeUndefined();
  });

  it("returns nothing when the session lookup fails", async () => {
    getSession.mockRejectedValue(new Error("network"));
    await expect(resolvePrivateOwner(null)).resolves.toBeUndefined();
  });
});

describe("the server forms' Private choice", () => {
  const create = readFileSync(
    path.join(FRONTEND, "app/[locale]/(sidebar)/mcp-servers/page.tsx"),
    "utf8",
  );
  const edit = readFileSync(
    path.join(FRONTEND, "components/edit-mcp-server.tsx"),
    "utf8",
  );

  it("the create form resolves the owner and no longer sends undefined", () => {
    expect(create).toContain("resolvePrivateOwner");
    expect(create).not.toContain("field.onChange(undefined)");
  });

  it("the edit form resolves the owner and no longer sets undefined", () => {
    expect(edit).toContain("resolvePrivateOwner");
    expect(edit).not.toContain('setValue("user_id", undefined)');
  });
});
