/**
 * Unit tests for the OAuth-clients tRPC surface:
 *  - create reuses the shared registration core (bad input is rejected with
 *    the core's own message, never persisted) and returns the freshly-minted
 *    client_secret exactly once,
 *  - list NEVER echoes a stored secret — only `has_client_secret`,
 *  - delete distinguishes "deleted" from "no such client" instead of always
 *    reporting success,
 *  - every procedure is admin-gated (a registered client is gateway-level
 *    config with no per-user ownership, so unlike api-keys there is no member
 *    path at all).
 *
 * The repository is mocked (its barrel reaches db/index, which needs a live
 * DATABASE_URL); the real serializer is used so the secret-dropping is
 * genuinely exercised rather than asserted against a stub.
 */

import { createOAuthClientsRouter } from "@repo/trpc";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
  },
}));

const { oauthRepoMock } = vi.hoisted(() => ({
  oauthRepoMock: {
    upsertClient: vi.fn(),
    listClients: vi.fn(),
    deleteClient: vi.fn(),
    getClient: vi.fn(),
    approvePendingDcrClient: vi.fn(),
    rejectPendingDcrClient: vi.fn(),
  },
}));

vi.mock("../db/repositories", () => ({
  oauthRepository: oauthRepoMock,
}));

import { oauthClientsImplementations } from "./oauth-clients.impl";

const CLAUDE_CALLBACKS = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

const baseCreateInput = {
  client_name: "Claude",
  redirect_uris: CLAUDE_CALLBACKS,
  token_endpoint_auth_method: "client_secret_post" as
    | "client_secret_post"
    | "none",
  grant_types: ["authorization_code" as const],
  response_types: ["code" as const],
  scope: "admin",
};

beforeEach(() => {
  vi.clearAllMocks();
  oauthRepoMock.upsertClient.mockResolvedValue(undefined);
  oauthRepoMock.listClients.mockResolvedValue([]);
  oauthRepoMock.deleteClient.mockResolvedValue(true);
});

describe("oauthClientsImplementations.create", () => {
  it("persists the minted client and returns its credentials", async () => {
    const result = await oauthClientsImplementations.create(baseCreateInput);

    expect(result.client_id).toMatch(/^mcp_client_/);
    expect(result.client_name).toBe("Claude");
    expect(result.redirect_uris).toEqual(CLAUDE_CALLBACKS);

    expect(oauthRepoMock.upsertClient).toHaveBeenCalledTimes(1);
    // What is returned to the UI must be what was written, or the operator
    // copies a client_id that does not exist.
    expect(oauthRepoMock.upsertClient).toHaveBeenCalledWith(
      expect.objectContaining({
        client_id: result.client_id,
        redirect_uris: CLAUDE_CALLBACKS,
      }),
    );
  });

  it("returns a null secret for a PKCE public client", async () => {
    const result = await oauthClientsImplementations.create({
      ...baseCreateInput,
      redirect_uris: ["http://127.0.0.1:53821/callback"],
      token_endpoint_auth_method: "none",
    });
    expect(result.client_secret).toBeNull();
  });

  it("refuses a callback on the web without a client secret, WITHOUT writing anything", async () => {
    for (const redirect_uris of [
      CLAUDE_CALLBACKS,
      ["http://127.0.0.1:53821/callback", CLAUDE_CALLBACKS[0]],
    ]) {
      await expect(
        oauthClientsImplementations.create({
          ...baseCreateInput,
          redirect_uris,
          token_endpoint_auth_method: "none",
        }),
      ).rejects.toMatchObject({
        code: "BAD_REQUEST",
        message: expect.stringContaining("needs a client secret"),
      });
    }
    expect(oauthRepoMock.upsertClient).not.toHaveBeenCalled();
  });

  it("returns the secret once for a confidential client", async () => {
    const result = await oauthClientsImplementations.create(baseCreateInput);

    expect(result.client_secret).toMatch(/^mcp_secret_/);
    // Same value that was stored — the create response is the only place it
    // is ever disclosed, so it cannot be a different generated string.
    expect(oauthRepoMock.upsertClient).toHaveBeenCalledWith(
      expect.objectContaining({ client_secret: result.client_secret }),
    );
  });

  it("rejects an invalid redirect URI WITHOUT writing anything", async () => {
    await expect(
      oauthClientsImplementations.create({
        ...baseCreateInput,
        redirect_uris: ["myapp://callback"],
      }),
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      message: expect.stringContaining("myapp://callback"),
    });

    // The admin path must not be a way around redirect-URI validation.
    expect(oauthRepoMock.upsertClient).not.toHaveBeenCalled();
  });

  it("surfaces a repository failure as INTERNAL_SERVER_ERROR", async () => {
    oauthRepoMock.upsertClient.mockRejectedValue(new Error("db down"));

    await expect(
      oauthClientsImplementations.create(baseCreateInput),
    ).rejects.toMatchObject({ code: "INTERNAL_SERVER_ERROR" });
  });
});

describe("oauthClientsImplementations.create stamps the approval", () => {
  it("writes an admin-created client approved, whatever the input says", async () => {
    const result = await oauthClientsImplementations.create({
      ...baseCreateInput,
      approval_status: "pending",
      approved_by: "someone",
      registration_source: "dcr",
    } as typeof baseCreateInput);

    expect(result.approval_status).toBe("approved");
    const stored = oauthRepoMock.upsertClient.mock.calls[0][0];
    expect(stored).toMatchObject({
      registration_source: "admin",
      approval_status: "approved",
    });
    expect(stored).not.toHaveProperty("approved_by");
  });
});

describe("oauthClientsImplementations.approve and reject", () => {
  const adminActor = {
    actor_id: "admin-1",
    actor_label: "admin@example.test",
    actor_ip: null,
    actor_user_agent: null,
    request_id: null,
  };
  const pendingRow = {
    client_id: "mcp_client_pending",
    client_name: "Claude Code",
    redirect_uris: ["http://localhost:53682/callback"],
    registration_source: "dcr",
    approval_status: "pending",
  };

  beforeEach(() => {
    oauthRepoMock.getClient.mockResolvedValue(pendingRow);
  });

  it.each([
    ["no authenticated actor", undefined],
    ["an actor with no id", { ...adminActor, actor_id: null }],
    [
      "an admin-plane key",
      {
        ...adminActor,
        admin_plane: { key_uuid: "k-1", owner_user_id: "admin-1" },
      },
    ],
  ])("refuses %s before touching the row", async (_label, actor) => {
    for (const decide of [
      oauthClientsImplementations.approve,
      oauthClientsImplementations.reject,
    ]) {
      await expect(
        decide({ client_id: pendingRow.client_id }, actor),
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
    }
    expect(oauthRepoMock.approvePendingDcrClient).not.toHaveBeenCalled();
    expect(oauthRepoMock.rejectPendingDcrClient).not.toHaveBeenCalled();
  });

  it("approves with the session's administrator and the validated callbacks", async () => {
    oauthRepoMock.approvePendingDcrClient.mockResolvedValue({
      ...pendingRow,
      approval_status: "approved",
      approved_by: "admin-1",
      approved_at: new Date(),
      rejected_at: null,
    });
    const result = await oauthClientsImplementations.approve(
      { client_id: pendingRow.client_id },
      adminActor,
    );
    expect(result).toMatchObject({
      approval_status: "approved",
      approved_by: "admin-1",
    });
    expect(oauthRepoMock.approvePendingDcrClient).toHaveBeenCalledWith(
      pendingRow.client_id,
      pendingRow.redirect_uris,
      "admin-1",
    );
  });

  it("refuses a pending row whose callback is not loopback", async () => {
    oauthRepoMock.getClient.mockResolvedValue({
      ...pendingRow,
      redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
    });
    await expect(
      oauthClientsImplementations.approve(
        { client_id: pendingRow.client_id },
        adminActor,
      ),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    expect(oauthRepoMock.approvePendingDcrClient).not.toHaveBeenCalled();
  });

  it("reports a decision lost to a concurrent one as a conflict", async () => {
    oauthRepoMock.approvePendingDcrClient.mockResolvedValue(null);
    oauthRepoMock.getClient
      .mockResolvedValueOnce(pendingRow)
      .mockResolvedValueOnce({
        ...pendingRow,
        approval_status: "rejected",
      });
    await expect(
      oauthClientsImplementations.approve(
        { client_id: pendingRow.client_id },
        adminActor,
      ),
    ).rejects.toMatchObject({ code: "CONFLICT" });
  });
});

describe("oauthClientsImplementations.list", () => {
  it("reports secret PRESENCE and never the secret itself", async () => {
    oauthRepoMock.listClients.mockResolvedValue([
      {
        client_id: "mcp_client_abc",
        client_secret: "mcp_secret_SUPERSECRET",
        client_name: "Confidential",
        redirect_uris: CLAUDE_CALLBACKS,
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_post",
        scope: "admin",
        created_at: new Date("2026-01-01T00:00:00Z"),
        updated_at: new Date("2026-01-02T00:00:00Z"),
      },
      {
        client_id: "mcp_client_def",
        client_secret: null,
        client_name: "Public PKCE",
        redirect_uris: CLAUDE_CALLBACKS,
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        scope: "admin",
        created_at: new Date("2026-01-03T00:00:00Z"),
        updated_at: undefined,
      },
    ]);

    const result = await oauthClientsImplementations.list();

    expect(result.clients).toHaveLength(2);
    expect(result.clients[0]).toMatchObject({
      client_id: "mcp_client_abc",
      has_client_secret: true,
    });
    expect(result.clients[1]).toMatchObject({
      client_id: "mcp_client_def",
      has_client_secret: false,
      updated_at: null,
    });

    // The exfiltration guard: the raw secret must appear nowhere in the
    // serialized payload, under any key.
    expect(JSON.stringify(result)).not.toContain("SUPERSECRET");
    expect(result.clients[0]).not.toHaveProperty("client_secret");
  });

  it("returns an empty list rather than throwing when none are registered", async () => {
    await expect(oauthClientsImplementations.list()).resolves.toEqual({
      clients: [],
    });
  });

  it("surfaces a repository failure as INTERNAL_SERVER_ERROR", async () => {
    oauthRepoMock.listClients.mockRejectedValue(new Error("db down"));
    await expect(oauthClientsImplementations.list()).rejects.toMatchObject({
      code: "INTERNAL_SERVER_ERROR",
    });
  });
});

describe("oauthClientsImplementations.delete", () => {
  it("deletes by client_id", async () => {
    const result = await oauthClientsImplementations.delete({
      client_id: "mcp_client_abc",
    });

    expect(result).toEqual({
      success: true,
      message: "OAuth client deleted successfully",
    });
    expect(oauthRepoMock.deleteClient).toHaveBeenCalledWith("mcp_client_abc");
  });

  it("reports a miss instead of a false success", async () => {
    oauthRepoMock.deleteClient.mockResolvedValue(false);

    const result = await oauthClientsImplementations.delete({
      client_id: "mcp_client_gone",
    });

    // An operator who believes they revoked a live client is worse off than
    // one who is told the delete matched nothing.
    expect(result.success).toBe(false);
    expect(result.message).toBe("OAuth client not found");
  });

  it("returns a failure payload when the repository throws", async () => {
    oauthRepoMock.deleteClient.mockRejectedValue(new Error("db down"));

    const result = await oauthClientsImplementations.delete({
      client_id: "mcp_client_abc",
    });

    expect(result.success).toBe(false);
    // The driver's text is not put in the reply; the log holds it.
    expect(result.message).toBe("Internal server error");
    expect(JSON.stringify(result)).not.toContain("db down");
  });
});

describe("oauth-clients router RBAC", () => {
  // Stub implementations — this block tests the gate, not the behaviour.
  const router = createOAuthClientsRouter({
    create: vi.fn(async () => ({
      client_id: "mcp_client_x",
      client_secret: null,
      client_name: "x",
      redirect_uris: CLAUDE_CALLBACKS,
      grant_types: ["authorization_code"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: "admin",
      approval_status: "approved" as const,
      created_at: new Date(),
    })),
    list: vi.fn(async () => ({ clients: [] })),
    delete: vi.fn(async () => ({ success: true, message: "ok" })),
    approve: vi.fn(async () => ({
      client_id: "mcp_client_x",
      approval_status: "approved" as const,
      approved_by: "u-admin",
      approved_at: new Date(),
      rejected_at: null,
    })),
    reject: vi.fn(async () => ({
      client_id: "mcp_client_x",
      approval_status: "rejected" as const,
      approved_by: null,
      approved_at: null,
      rejected_at: new Date(),
    })),
  });

  const admin = router.createCaller({
    user: { id: "u-admin", role: "admin" },
    session: { id: "s1" },
  });
  const member = router.createCaller({
    user: { id: "u-member", role: "member" },
    session: { id: "s2" },
  });
  const anonymous = router.createCaller({});

  it("allows an admin on every procedure", async () => {
    await expect(admin.list()).resolves.toEqual({ clients: [] });
    await expect(admin.create(baseCreateInput)).resolves.toMatchObject({
      client_id: "mcp_client_x",
    });
    await expect(
      admin.delete({ client_id: "mcp_client_x" }),
    ).resolves.toMatchObject({ success: true });
    await expect(
      admin.approve({ client_id: "mcp_client_x" }),
    ).resolves.toMatchObject({ approval_status: "approved" });
    await expect(
      admin.reject({ client_id: "mcp_client_x" }),
    ).resolves.toMatchObject({ approval_status: "rejected" });
  });

  it("rejects a member with FORBIDDEN on every procedure", async () => {
    await expect(member.list()).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(member.create(baseCreateInput)).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    await expect(
      member.delete({ client_id: "mcp_client_x" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      member.approve({ client_id: "mcp_client_x" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      member.reject({ client_id: "mcp_client_x" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("rejects an unauthenticated caller with UNAUTHORIZED", async () => {
    await expect(anonymous.list()).rejects.toMatchObject({
      code: "UNAUTHORIZED",
    });
    await expect(anonymous.create(baseCreateInput)).rejects.toMatchObject({
      code: "UNAUTHORIZED",
    });
    await expect(
      anonymous.delete({ client_id: "mcp_client_x" }),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    await expect(
      anonymous.approve({ client_id: "mcp_client_x" }),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    await expect(
      anonymous.reject({ client_id: "mcp_client_x" }),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
  });
});

describe("oauth-clients router list with a client metadata document row", () => {
  // The enum trap: the router parses the listing with the shared output
  // schema, so a stored `cimd` row that schema does not know fails the whole
  // listing, and with it the OAuth Clients and Access pages for every
  // operator. This runs the real implementation behind the real router and
  // its real output schema.
  const admin = createOAuthClientsRouter(
    oauthClientsImplementations,
  ).createCaller({
    user: { id: "u-admin", role: "admin" },
    session: { id: "s1" },
  });

  const row = (overrides: Record<string, unknown>) => ({
    client_id: "mcp_client_abc",
    client_secret: null,
    client_name: "Hand made",
    redirect_uris: CLAUDE_CALLBACKS,
    grant_types: ["authorization_code"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
    scope: "mcp",
    approval_status: "approved",
    registration_source: "admin",
    created_at: new Date("2026-01-01T00:00:00Z"),
    updated_at: new Date("2026-01-02T00:00:00Z"),
    ...overrides,
  });

  it("lists a cimd row next to the others, keeping its source", async () => {
    oauthRepoMock.listClients.mockResolvedValue([
      row({}),
      row({
        client_id: "https://app.example.com/oauth/client.json",
        client_name: "Example",
        registration_source: "cimd",
      }),
      row({ client_id: "mcp_client_def", registration_source: "dcr" }),
      row({ client_id: "mcp_client_old", registration_source: null }),
    ]);

    const listed = await admin.list();

    expect(listed.clients.map((c) => c.registration_source)).toEqual([
      "admin",
      "cimd",
      "dcr",
      null,
    ]);
  });
});

describe("oauth-clients router list: policy approval provenance", () => {
  // The repository decides `approved_by_policy` from the registration's audit
  // marker (oauth.repo listClients). This pins that the boolean survives the
  // serializer, the shared output schema and the router, and that nothing
  // from the audit row rides along with it.
  const admin = createOAuthClientsRouter(
    oauthClientsImplementations,
  ).createCaller({
    user: { id: "u-admin", role: "admin" },
    session: { id: "s1" },
  });

  const row = (overrides: Record<string, unknown>) => ({
    client_id: "mcp_client_abc",
    client_secret: "mcp_secret_DO_NOT_LIST",
    client_secret_salt: "salt-DO-NOT-LIST",
    client_name: "Example Desktop Client",
    redirect_uris: ["http://localhost:53682/callback"],
    grant_types: ["authorization_code"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
    scope: "mcp",
    approval_status: "approved",
    registration_source: "dcr",
    approved_by: null,
    approved_at: new Date("2026-01-01T00:00:00Z"),
    registered_from_ip: "203.0.113.7",
    created_at: new Date("2026-01-01T00:00:00Z"),
    updated_at: new Date("2026-01-02T00:00:00Z"),
    ...overrides,
  });

  it("carries the repository's boolean to the wire, false when absent, and nothing else from the audit row", async () => {
    oauthRepoMock.listClients.mockResolvedValue([
      row({ client_id: "mcp_client_policy", approved_by_policy: true }),
      row({ client_id: "mcp_client_unconfirmed", approved_by_policy: false }),
      row({ client_id: "mcp_client_older_repo" }),
      row({
        client_id: "mcp_client_with_audit_junk",
        approved_by_policy: true,
        detail: { auto_approval: { entry_id: "desktop" } },
        policy_marker: true,
      }),
    ]);

    const listed = await admin.list();

    expect(
      listed.clients.map((c) => [c.client_id, c.approved_by_policy]),
    ).toEqual([
      ["mcp_client_policy", true],
      ["mcp_client_unconfirmed", false],
      ["mcp_client_older_repo", false],
      ["mcp_client_with_audit_junk", true],
    ]);
    const wire = JSON.stringify(listed);
    expect(wire).not.toContain("DO_NOT_LIST");
    expect(wire).not.toContain("DO-NOT-LIST");
    expect(wire).not.toContain('"detail"');
    expect(wire).not.toContain("auto_approval");
    expect(wire).not.toContain("policy_marker");
  });
});
