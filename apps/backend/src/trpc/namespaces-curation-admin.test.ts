/**
 * RBAC gate tests for the namespace CURATION mutations gated to
 * adminProcedure per coordinator direction (2026-07-14 follow-up on
 * PR #68's own review): updateServerStatus, updateToolStatus,
 * updateToolOverrides change which servers/tools an agent sees through a
 * namespace — the same "destructive update" class as namespace
 * create/update/delete. setToolPolicy (migration 0040) joined them: one flip
 * decides whether every tool with no mapping row is served. refreshTools (namespaces) and reconnect
 * (mcpServers) stay protectedProcedure so a non-admin OWNER can still act on
 * what they own, and are commented in-line at their router definitions. That
 * is a procedure-level statement only: both carry an impl-level admin gate
 * for the PUBLIC (unowned) case, pinned by
 * `namespaces.refresh-tools.impl.test.ts` and
 * `mcp-servers.reconnect.impl.test.ts` — the "no config mutation" reading of
 * refreshTools that this file used to carry was wrong, since it upserts
 * caller-supplied tool descriptions and schemas into the shared catalog.
 *
 * Drives the real `createNamespacesRouter` (from @repo/trpc) with a
 * minimal implementations stub, through a real tRPC caller with different
 * session contexts — same approach as admin-procedure.test.ts, scoped to
 * this router so the actual wiring (not just the generic gate) is exercised.
 */

import { createNamespacesRouter } from "@repo/trpc";
import { describe, expect, it, vi } from "vitest";

const okImpl = <T>(value: T) => vi.fn().mockResolvedValue(value);

const buildRouter = (
  overrides: Partial<Parameters<typeof createNamespacesRouter>[0]> = {},
) =>
  createNamespacesRouter({
    create: okImpl({ success: true } as never),
    list: okImpl({ namespaces: [] } as never),
    listAll: okImpl({ namespaces: [] } as never),
    get: okImpl({ namespace: null } as never),
    getTools: okImpl({ tools: [] } as never),
    delete: okImpl({ success: true } as never),
    update: okImpl({ success: true } as never),
    updateServerStatus: okImpl({ success: true }),
    updateToolStatus: okImpl({ success: true, message: "updated" }),
    updateToolOverrides: okImpl({ success: true, message: "updated" }),
    setToolPolicy: okImpl({ success: true, message: "set" }),
    refreshTools: okImpl({ success: true, message: "refreshed" }),
    // TEST-EDIT (REFACTOR, topology removal): the router's new leaf-only
    // removal implementations, stubbed like their siblings.
    removalImpact: okImpl({} as never),
    remove: okImpl({} as never),
    ...overrides,
  });

const adminCtx = {
  user: { id: "admin-1", role: "admin" },
  session: { id: "s-admin" },
};
const memberCtx = {
  user: { id: "member-1", role: "member" },
  session: { id: "s-member" },
};

// Must satisfy the RFC-4122-shaped UUID regex (version nibble 1-8, variant
// nibble 8/9/a/b) — a plain repeated-digit string like "1111...1111" fails
// validation before the RBAC middleware is ever reached.
const NAMESPACE_UUID = "11111111-1111-4111-8111-111111111111";
const TOOL_UUID = "22222222-2222-4222-8222-222222222222";
const SERVER_UUID = "33333333-3333-4333-8333-333333333333";

// TEST-EDIT (uuid inputs): updateServerStatus now refuses an id that is not a
// uuid before the gate, like its siblings, so its input carries real ones.
const serverStatusInput = {
  namespaceUuid: NAMESPACE_UUID,
  serverUuid: SERVER_UUID,
  status: "INACTIVE" as const,
};

const toolStatusInput = {
  namespaceUuid: NAMESPACE_UUID,
  toolUuid: TOOL_UUID,
  serverUuid: SERVER_UUID,
  status: "INACTIVE" as const,
};
const toolOverridesInput = {
  namespaceUuid: NAMESPACE_UUID,
  toolUuid: TOOL_UUID,
  serverUuid: SERVER_UUID,
  overrideName: "renamed-tool",
};

describe("namespaces curation mutations — admin gate", () => {
  it("updateServerStatus: admin allowed, member FORBIDDEN", async () => {
    const router = buildRouter();

    await expect(
      router.createCaller(adminCtx).updateServerStatus(serverStatusInput),
    ).resolves.toEqual({ success: true });

    await expect(
      router.createCaller(memberCtx).updateServerStatus(serverStatusInput),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("updateToolStatus: admin allowed, member FORBIDDEN", async () => {
    const router = buildRouter();

    await expect(
      router.createCaller(adminCtx).updateToolStatus(toolStatusInput),
    ).resolves.toEqual({ success: true, message: "updated" });

    await expect(
      router.createCaller(memberCtx).updateToolStatus(toolStatusInput),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("updateToolOverrides: admin allowed, member FORBIDDEN", async () => {
    const router = buildRouter();

    await expect(
      router.createCaller(adminCtx).updateToolOverrides(toolOverridesInput),
    ).resolves.toEqual({ success: true, message: "updated" });

    await expect(
      router.createCaller(memberCtx).updateToolOverrides(toolOverridesInput),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("setToolPolicy: admin allowed, member FORBIDDEN, impl untouched by a member", async () => {
    const setToolPolicy = okImpl({ success: true, message: "set" });
    const router = buildRouter({ setToolPolicy });
    const input = {
      namespaceUuid: NAMESPACE_UUID,
      toolPolicy: "allowlist" as const,
    };

    await expect(
      router.createCaller(memberCtx).setToolPolicy(input),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    // The gate refuses before the implementation runs: no write, no audit row
    // claiming a member changed the policy.
    expect(setToolPolicy).not.toHaveBeenCalled();

    await expect(
      router.createCaller(adminCtx).setToolPolicy(input),
    ).resolves.toEqual({ success: true, message: "set" });
    // The audit actor is built from the session, so the audit row names the
    // administrator who flipped the policy.
    expect(setToolPolicy).toHaveBeenCalledWith(
      input,
      "admin-1",
      expect.objectContaining({ actor_id: "admin-1" }),
    );
  });

  it("setToolPolicy rejects a value outside the two policies before the impl", async () => {
    const router = buildRouter();

    await expect(
      router.createCaller(adminCtx).setToolPolicy({
        namespaceUuid: NAMESPACE_UUID,
        toolPolicy: "deny_all" as never,
      }),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  });

  // Procedure level only: the impl denies a non-admin on a PUBLIC namespace
  // (namespaces.refresh-tools.impl.test.ts). What this asserts is that the
  // mutation is still reachable by a member at all, so a non-admin owner
  // keeps it for their own namespace.
  it("refreshTools stays member-accessible (deliberate — owners keep it)", async () => {
    const router = buildRouter();

    await expect(
      router.createCaller(memberCtx).refreshTools({
        namespaceUuid: NAMESPACE_UUID,
        tools: [],
      }),
    ).resolves.toEqual({ success: true, message: "refreshed" });
  });
});
