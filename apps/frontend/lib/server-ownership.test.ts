/**
 * What the server forms send for "Private" (issue #312). The forms are
 * client-side React this suite cannot mount (node environment, no DOM). Check
 * the session state with React and pin the two forms to a synchronous choice.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const useSession = vi.fn();
vi.mock("@/lib/auth-client", () => ({
  authClient: { useSession: () => useSession() },
}));

import { pickPrivateOwner, usePrivateOwner } from "./server-ownership";

const FRONTEND = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

beforeEach(() => {
  useSession.mockReturnValue({ data: null, isPending: false });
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

describe("usePrivateOwner", () => {
  function Owner({ storedOwner }: { storedOwner: string | null }) {
    const { owner, isPending } = usePrivateOwner(storedOwner);
    return `${owner ?? "unknown"}:${isPending ? "pending" : "ready"}`;
  }

  it("reads the signed-in user's id from the session", () => {
    useSession.mockReturnValue({
      data: { user: { id: "user-1" } },
      isPending: false,
    });
    expect(
      renderToStaticMarkup(createElement(Owner, { storedOwner: null })),
    ).toBe("user-1:ready");
  });

  it("lets an existing owner be picked while the session loads", () => {
    useSession.mockReturnValue({ data: null, isPending: true });
    expect(
      renderToStaticMarkup(createElement(Owner, { storedOwner: "owner-9" })),
    ).toBe("owner-9:ready");
  });

  it("keeps a new Private choice unavailable while its owner is loading", () => {
    useSession.mockReturnValue({ data: null, isPending: true });
    expect(
      renderToStaticMarkup(createElement(Owner, { storedOwner: null })),
    ).toBe("unknown:pending");
  });

  it("returns no owner when there is no session", () => {
    expect(
      renderToStaticMarkup(createElement(Owner, { storedOwner: null })),
    ).toBe("unknown:ready");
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

  it.each([
    ["create", create, "usePrivateOwner(null)", "field.onChange(privateOwner)"],
    [
      "edit",
      edit,
      "usePrivateOwner(server?.user_id)",
      'setValue("user_id", privateOwner)',
    ],
  ])(
    "sets Private synchronously in the %s form before Save can run",
    (_, source, hook, setter) => {
      const label = source.indexOf('{t("mcp-servers:private")}');
      const item = source.slice(
        source.lastIndexOf("<DropdownMenuItem", label),
        label,
      );
      expect(item).toContain("onClick={() => {");
      expect(item).not.toContain("await ");
      expect(item).toContain("disabled={privateOwnerPending}");
      expect(source).toContain(hook);
      expect(item).toContain(setter);
    },
  );
});
