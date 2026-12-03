/**
 * An admin-plane key may create an API key only for a public, unrestricted
 * endpoint. These cases pin the other half of that rule, at the implementation
 * with the repositories doubled: the same key may not create, or re-point, a
 * public unrestricted endpoint over a namespace that a restricted or private
 * endpoint already serves, because a key created for the new endpoint would
 * reach through it what the old one keeps from that key's owner.
 *
 * What is judged is the kind of endpoint a key may be created for. A private or
 * restricted endpoint is not one, an endpoint left on its namespace keeps the
 * reach it had, and a human administrator's session is not held to THIS rule
 * (it is held to the endpoint namespace gate beside it, which every writer
 * is). The refusal is a coded CONFLICT with one fixed sentence that names no
 * endpoint and no namespace, and nothing is written. Against Postgres the
 * whole sequence is pinned in api-key-mint.integration.test.ts and
 * admin-plane-rails.integration.test.ts.
 *
 * TEST-EDIT (endpoint namespace gate): the
 * rule is now judged inside the write's transaction, under the namespace lock,
 * through the gate repository (doubled below, its "restricted or private
 * sibling" question answered by `gatedSiblingQuery`, which this suite always
 * asked of the repository), and a refusal is a coded CONFLICT instead of
 * `success: false` inside an HTTP 200. The two human cases now also pin that a
 * person's session is held to the namespace gate.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const { endpointsRepositoryMock, namespacesRepositoryMock } = vi.hoisted(
  () => ({
    endpointsRepositoryMock: {
      findByName: vi.fn(),
      create: vi.fn(),
      findByUuidWithNamespace: vi.fn(),
      update: vi.fn(),
    },
    namespacesRepositoryMock: { findByUuid: vi.fn() },
  }),
);
const { gatedSiblingQuery } = vi.hoisted(() => ({
  gatedSiblingQuery: vi.fn(),
}));

vi.mock("../db/repositories", () => ({
  ApiKeysRepository: class {
    create = vi.fn();
  },
  endpointsRepository: endpointsRepositoryMock,
  mcpServersRepository: { create: vi.fn() },
  namespacesRepository: namespacesRepositoryMock,
}));
vi.mock("../db/serializers", () => ({
  EndpointsSerializer: { serializeEndpoint: (row: unknown) => row },
}));
vi.mock("../lib/audit/admin-event", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/audit/admin-event")>()),
  emitAdminEvent: vi.fn(),
}));
vi.mock("../db/index", () => ({
  db: {
    transaction: async (callback: (tx: object) => Promise<unknown>) =>
      callback({}),
  },
}));
vi.mock("../db/repositories/audit-log-tx", () => ({
  recordAuditInTransaction: vi.fn(async () => undefined),
}));
// The change budget's lock and count cannot run on the stand-in transaction;
// it is pinned in admin-plane-budget.test.ts and against Postgres.
vi.mock("../lib/admin-plane-budget", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/admin-plane-budget")>()),
  openBudget: vi.fn(async () => null),
}));
const { gateMock } = vi.hoisted(() => ({
  gateMock: {
    /** Another endpoint over the namespace being moved TO is restricted. */
    restrictedSibling: false,
    /** Another endpoint over the namespace being moved FROM is restricted. */
    sourceRestrictedSibling: false,
  },
}));
vi.mock("../db/repositories/endpoint-gate.repo", () => ({
  endpointGateRepository: {
    lockNamespaces: vi.fn(async () => undefined),
    // The ownership check on the namespace the endpoint serves is pinned in
    // ownership-invariant.integration.test.ts and the impl cases below.
    lockNamespaceForEndpoint: vi.fn(async () => undefined),
    restrictedSiblingExists: vi.fn(
      async (_tx: unknown, namespaceUuid: string) =>
        namespaceUuid === OLD_NAMESPACE
          ? gateMock.sourceRestrictedSibling
          : gateMock.restrictedSibling,
    ),
    gatedSiblingExists: vi.fn(
      async (_tx: unknown, namespaceUuid: string, exceptUuid?: string) =>
        exceptUuid === undefined
          ? gatedSiblingQuery(namespaceUuid)
          : gatedSiblingQuery(namespaceUuid, exceptUuid),
    ),
    lockEndpoint: vi.fn(async (_tx: unknown, uuid: string) => {
      const row = await endpointsRepositoryMock.findByUuidWithNamespace(uuid);
      return row
        ? {
            uuid,
            name: row.name,
            namespace_uuid: row.namespace_uuid,
            user_id: row.user_id ?? null,
            restricted: row.restricted ?? false,
            restricted_by_api_key_uuid: null,
            restriction_recent: false,
            // TEST-EDIT (SPEC): the lock read also returns the row as locked,
            // for the update's audit row (its before-state).
            row: { ...row },
          }
        : null;
    }),
    clearRestrictionKey: vi.fn(async () => undefined),
  },
}));

import { recordAuditInTransaction } from "../db/repositories/audit-log-tx";
import { budgetClassOf } from "../lib/admin-plane-budget";
import { endpointsImplementations } from "./endpoints.impl";

const NEW_NAMESPACE = "11111111-1111-4111-8111-111111111111";
const OLD_NAMESPACE = "33333333-3333-4333-8333-333333333333";
const ENDPOINT_UUID = "22222222-2222-4222-8222-222222222222";
const OWNER_ID = "owner-admin-1";

const adminPlaneActor = (scope: "sync" | "operator") => ({
  actor_id: OWNER_ID,
  actor_label: "owner@example.test",
  actor_ip: "203.0.113.5",
  actor_user_agent: "test",
  request_id: "req-1",
  admin_plane: {
    key_uuid: "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b",
    owner_user_id: OWNER_ID,
    scope,
  },
});
const humanActor = {
  actor_id: OWNER_ID,
  actor_label: "owner@example.test",
  actor_ip: "198.51.100.9",
  actor_user_agent: "test",
  request_id: "req-2",
};

const createInput = (over: Record<string, unknown> = {}) =>
  ({
    name: "reporting",
    namespaceUuid: NEW_NAMESPACE,
    enableApiKeyAuth: true,
    requireScopedApiKey: false,
    enableClientMaxRate: false,
    enableMaxRate: false,
    enableOauth: false,
    useQueryParamAuth: false,
    createMcpServer: false,
    user_id: null,
    ...over,
  }) as Parameters<typeof endpointsImplementations.create>[0];

const updateInput = (over: Record<string, unknown> = {}) =>
  ({
    uuid: ENDPOINT_UUID,
    name: "reporting",
    namespaceUuid: NEW_NAMESPACE,
    enableApiKeyAuth: true,
    requireScopedApiKey: false,
    enableClientMaxRate: false,
    enableMaxRate: false,
    enableOauth: false,
    useQueryParamAuth: false,
    ...over,
  }) as Parameters<typeof endpointsImplementations.update>[0];

const REFUSAL =
  "An admin-plane API key cannot make a namespace public that a restricted or private endpoint already serves. Do this in the admin UI.";

beforeEach(() => {
  vi.clearAllMocks();
  gateMock.restrictedSibling = false;
  gateMock.sourceRestrictedSibling = false;
  endpointsRepositoryMock.findByName.mockResolvedValue(undefined);
  endpointsRepositoryMock.create.mockResolvedValue({
    uuid: ENDPOINT_UUID,
    name: "reporting",
  });
  // TEST-EDIT (change budget): the update's audit row now compares the row as
  // locked with the row written (endpointUpdateLoosensAccess), so the written
  // row carries the columns that comparison reads.
  endpointsRepositoryMock.update.mockResolvedValue({
    uuid: ENDPOINT_UUID,
    name: "reporting",
    namespace_uuid: NEW_NAMESPACE,
    enable_api_key_auth: true,
    require_scoped_api_key: false,
    enable_oauth: false,
  });
  gatedSiblingQuery.mockResolvedValue(false);
  endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
    uuid: ENDPOINT_UUID,
    name: "reporting",
    namespace_uuid: OLD_NAMESPACE,
    user_id: null,
    restricted: false,
  });
  namespacesRepositoryMock.findByUuid.mockResolvedValue({
    uuid: NEW_NAMESPACE,
    name: "a namespace name that must not be echoed",
    user_id: null,
  });
});

describe("endpoints.create by an admin-plane key", () => {
  it.each(["sync", "operator"] as const)(
    "refuses a public unrestricted endpoint over a namespace a restricted or private endpoint serves (%s scope), writing nothing",
    async (scope) => {
      gatedSiblingQuery.mockResolvedValue(true);

      const failure = await endpointsImplementations
        .create(createInput(), OWNER_ID, adminPlaneActor(scope))
        .catch((e) => e);

      expect(failure).toMatchObject({ code: "CONFLICT", message: REFUSAL });
      expect(gatedSiblingQuery).toHaveBeenCalledWith(NEW_NAMESPACE);
      expect(endpointsRepositoryMock.create).not.toHaveBeenCalled();
      expect(failure.message).not.toContain("namespace name");
      expect(failure.message).not.toContain(NEW_NAMESPACE);
    },
  );

  it("creates a public unrestricted endpoint over a namespace nothing gates", async () => {
    const result = await endpointsImplementations.create(
      createInput(),
      OWNER_ID,
      adminPlaneActor("operator"),
    );

    expect(result.success).toBe(true);
    expect(endpointsRepositoryMock.create).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["a private endpoint", { user_id: OWNER_ID }],
    ["a restricted endpoint", { restricted: true }],
  ])(
    "does not judge %s, which is not a kind a key may be created for",
    async (_label, over) => {
      gatedSiblingQuery.mockResolvedValue(true);
      namespacesRepositoryMock.findByUuid.mockResolvedValue({
        uuid: NEW_NAMESPACE,
        name: "ns",
        user_id: null,
      });

      const result = await endpointsImplementations.create(
        createInput(over),
        OWNER_ID,
        adminPlaneActor("operator"),
      );

      expect(result.success).toBe(true);
      expect(gatedSiblingQuery).not.toHaveBeenCalled();
    },
  );

  it("judges a restricted endpoint's move out as opening its source namespace, refusing it when no other restricted endpoint stays", async () => {
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: OLD_NAMESPACE,
      user_id: null,
      restricted: true,
    });

    const failure = await endpointsImplementations
      .update(updateInput(), OWNER_ID, adminPlaneActor("operator"))
      .catch((e) => e);
    expect(failure).toMatchObject({ code: "FORBIDDEN" });
    expect(endpointsRepositoryMock.update).not.toHaveBeenCalled();

    // A person keeps the right to move it, and another restricted endpoint
    // staying over the source keeps the key's move allowed.
    expect(
      (
        await endpointsImplementations.update(
          updateInput(),
          OWNER_ID,
          humanActor,
        )
      ).success,
    ).toBe(true);
    gateMock.sourceRestrictedSibling = true;
    expect(
      (
        await endpointsImplementations.update(
          updateInput(),
          OWNER_ID,
          adminPlaneActor("operator"),
        )
      ).success,
    ).toBe(true);
  });

  it("leaves a human administrator's session unjudged by this rule, and holds it to the namespace gate", async () => {
    gatedSiblingQuery.mockResolvedValue(true);

    const result = await endpointsImplementations.create(
      createInput(),
      OWNER_ID,
      humanActor,
    );

    expect(result.success).toBe(true);
    expect(gatedSiblingQuery).not.toHaveBeenCalled();

    // A deliberate reversal (endpoint namespace gate): with a restricted endpoint over
    // the namespace, the person's unrestricted create is refused too.
    gateMock.restrictedSibling = true;
    endpointsRepositoryMock.create.mockClear();
    const failure = await endpointsImplementations
      .create(createInput(), OWNER_ID, humanActor)
      .catch((e) => e);
    expect(failure).toMatchObject({ code: "CONFLICT" });
    expect(endpointsRepositoryMock.create).not.toHaveBeenCalled();
  });
});

describe("endpoints.update by an admin-plane key", () => {
  it("refuses re-pointing a public unrestricted endpoint at a namespace a restricted or private endpoint serves, writing nothing", async () => {
    gatedSiblingQuery.mockResolvedValue(true);

    const failure = await endpointsImplementations
      .update(updateInput(), OWNER_ID, adminPlaneActor("operator"))
      .catch((e) => e);

    expect(failure).toMatchObject({ code: "CONFLICT", message: REFUSAL });
    // The endpoint being changed does not count as one that gates the target.
    expect(gatedSiblingQuery).toHaveBeenCalledWith(
      NEW_NAMESPACE,
      ENDPOINT_UUID,
    );
    expect(endpointsRepositoryMock.update).not.toHaveBeenCalled();
  });

  it("re-points it at a namespace nothing gates", async () => {
    const result = await endpointsImplementations.update(
      updateInput(),
      OWNER_ID,
      adminPlaneActor("operator"),
    );

    expect(result.success).toBe(true);
    expect(endpointsRepositoryMock.update).toHaveBeenCalledTimes(1);
  });

  it("does not judge an endpoint left on its namespace", async () => {
    gatedSiblingQuery.mockResolvedValue(true);

    const result = await endpointsImplementations.update(
      updateInput({ namespaceUuid: OLD_NAMESPACE }),
      OWNER_ID,
      adminPlaneActor("operator"),
    );

    expect(result.success).toBe(true);
    expect(gatedSiblingQuery).not.toHaveBeenCalled();
  });

  it.each([
    ["a restricted endpoint", { user_id: null, restricted: true }],
    ["a private endpoint", { user_id: OWNER_ID, restricted: false }],
  ])(
    "does not judge %s, which is not a kind a key may be created for",
    async (_label, row) => {
      gatedSiblingQuery.mockResolvedValue(true);
      // TEST-EDIT (SPEC): a restricted endpoint an admin-plane key moves out
      // is now judged on the source side, so the namespace it leaves keeps
      // another restricted endpoint here; the subject of this case is that
      // the publish rule does not apply to it.
      gateMock.sourceRestrictedSibling = true;
      endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
        uuid: ENDPOINT_UUID,
        name: "reporting",
        namespace_uuid: OLD_NAMESPACE,
        ...row,
      });

      const result = await endpointsImplementations.update(
        updateInput(),
        OWNER_ID,
        adminPlaneActor("operator"),
      );

      expect(result.success).toBe(true);
      expect(gatedSiblingQuery).not.toHaveBeenCalled();
    },
  );

  it("judges a restricted endpoint's move out as opening its source namespace, refusing it when no other restricted endpoint stays", async () => {
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: OLD_NAMESPACE,
      user_id: null,
      restricted: true,
    });

    const failure = await endpointsImplementations
      .update(updateInput(), OWNER_ID, adminPlaneActor("operator"))
      .catch((e) => e);
    expect(failure).toMatchObject({ code: "FORBIDDEN" });
    expect(endpointsRepositoryMock.update).not.toHaveBeenCalled();

    // A person keeps the right to move it, and another restricted endpoint
    // staying over the source keeps the key's move allowed.
    expect(
      (
        await endpointsImplementations.update(
          updateInput(),
          OWNER_ID,
          humanActor,
        )
      ).success,
    ).toBe(true);
    gateMock.sourceRestrictedSibling = true;
    expect(
      (
        await endpointsImplementations.update(
          updateInput(),
          OWNER_ID,
          adminPlaneActor("operator"),
        )
      ).success,
    ).toBe(true);
  });

  it("leaves a human administrator's session unjudged by this rule, and holds it to the namespace gate", async () => {
    gatedSiblingQuery.mockResolvedValue(true);

    const result = await endpointsImplementations.update(
      updateInput(),
      OWNER_ID,
      humanActor,
    );

    expect(result.success).toBe(true);
    expect(gatedSiblingQuery).not.toHaveBeenCalled();

    // A deliberate reversal (endpoint namespace gate): moving any endpoint onto a
    // namespace a restricted endpoint guards is refused to a person too.
    gateMock.restrictedSibling = true;
    endpointsRepositoryMock.update.mockClear();
    const failure = await endpointsImplementations
      .update(updateInput(), OWNER_ID, humanActor)
      .catch((e) => e);
    expect(failure).toMatchObject({ code: "CONFLICT" });
    expect(endpointsRepositoryMock.update).not.toHaveBeenCalled();
  });
});

/**
 * The auth posture rule (`admin_plane_auth_off`): an admin-plane key's create
 * or update may not leave an endpoint with both API-key authentication and
 * OAuth off. A refusal is a coded FORBIDDEN, nothing is written, one flag on
 * is enough, and a person's session is not held to it. Pinned against
 * Postgres in admin-plane-reply-shape.integration.test.ts.
 */
describe("an admin-plane key and an endpoint with both authentication modes off", () => {
  const BOTH_OFF = { enableApiKeyAuth: false, enableOauth: false };

  it.each(["sync", "operator"] as const)(
    "refuses a create that leaves both off (%s scope), writing nothing",
    async (scope) => {
      const failure = await endpointsImplementations
        .create(createInput(BOTH_OFF), OWNER_ID, adminPlaneActor(scope))
        .catch((e) => e);

      expect(failure).toMatchObject({ code: "FORBIDDEN" });
      expect(failure.message).toContain(
        "both API-key authentication and OAuth",
      );
      expect(endpointsRepositoryMock.create).not.toHaveBeenCalled();
    },
  );

  it("judges a create that omits the flags on the stored defaults, which are on", async () => {
    const result = await endpointsImplementations.create(
      createInput({
        enableApiKeyAuth: undefined,
        enableOauth: undefined,
      }),
      OWNER_ID,
      adminPlaneActor("operator"),
    );

    expect(result.success).toBe(true);
    expect(endpointsRepositoryMock.create).toHaveBeenCalledWith(
      expect.objectContaining({
        enable_api_key_auth: true,
        enable_oauth: true,
      }),
      expect.anything(),
    );
  });

  it.each([
    [
      "API-key authentication only",
      { enableApiKeyAuth: true, enableOauth: false },
    ],
    ["OAuth only", { enableApiKeyAuth: false, enableOauth: true }],
  ])("allows a create with %s on", async (_label, flags) => {
    const result = await endpointsImplementations.create(
      createInput(flags),
      OWNER_ID,
      adminPlaneActor("operator"),
    );

    expect(result.success).toBe(true);
  });

  it("refuses an update that leaves both off, whether it sets them or leaves them to the stored row", async () => {
    const failure = await endpointsImplementations
      .update(updateInput(BOTH_OFF), OWNER_ID, adminPlaneActor("operator"))
      .catch((e) => e);
    expect(failure).toMatchObject({ code: "FORBIDDEN" });

    // A flag the request leaves out keeps the stored value: both stored off
    // and both omitted leaves both off.
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: NEW_NAMESPACE,
      user_id: null,
      restricted: false,
      enable_api_key_auth: false,
      enable_oauth: false,
    });
    const omitted = await endpointsImplementations
      .update(
        updateInput({ enableApiKeyAuth: undefined, enableOauth: undefined }),
        OWNER_ID,
        adminPlaneActor("sync"),
      )
      .catch((e) => e);
    expect(omitted).toMatchObject({ code: "FORBIDDEN" });
    expect(endpointsRepositoryMock.update).not.toHaveBeenCalled();
  });

  it("allows an update that turns one mode on, or leaves one stored on", async () => {
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: NEW_NAMESPACE,
      user_id: null,
      restricted: false,
      enable_api_key_auth: false,
      enable_oauth: false,
    });
    expect(
      (
        await endpointsImplementations.update(
          updateInput({ enableApiKeyAuth: true, enableOauth: false }),
          OWNER_ID,
          adminPlaneActor("operator"),
        )
      ).success,
    ).toBe(true);

    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: NEW_NAMESPACE,
      user_id: null,
      restricted: false,
      enable_api_key_auth: true,
      enable_oauth: false,
    });
    expect(
      (
        await endpointsImplementations.update(
          updateInput({ enableApiKeyAuth: undefined, enableOauth: false }),
          OWNER_ID,
          adminPlaneActor("operator"),
        )
      ).success,
    ).toBe(true);
  });

  it("does not hold a person's session to the rule", async () => {
    expect(
      (
        await endpointsImplementations.create(
          createInput(BOTH_OFF),
          OWNER_ID,
          humanActor,
        )
      ).success,
    ).toBe(true);
    expect(
      (
        await endpointsImplementations.update(
          updateInput(BOTH_OFF),
          OWNER_ID,
          humanActor,
        )
      ).success,
    ).toBe(true);
  });
});

/**
 * The change budget classes an endpoint update by the evidence in its own audit
 * row: `access_loosened`, computed from the row as locked and the row written.
 * Only an update that opened the endpoint (a move, or an auth flag moved to its
 * more permissive value) is `loosen`; the rest, a re-save of the same values
 * and a rename or rate-limit edit included, is an ordinary `change` within
 * the operator scope's budget.
 */
describe("the audit row of an endpoint update says whether it opened the endpoint", () => {
  const STORED = {
    uuid: ENDPOINT_UUID,
    name: "reporting",
    namespace_uuid: NEW_NAMESPACE,
    user_id: null,
    restricted: false,
    enable_api_key_auth: true,
    require_scoped_api_key: false,
    enable_oauth: false,
    enable_max_rate: false,
    max_rate: null,
  };

  /** Run one update from `before` to `after` and return the recorded detail. */
  async function recordedDetail(
    before: Record<string, unknown>,
    after: Record<string, unknown>,
    input: Record<string, unknown> = {},
  ) {
    vi.mocked(recordAuditInTransaction).mockClear();
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      ...STORED,
      ...before,
    });
    endpointsRepositoryMock.update.mockResolvedValue({ ...STORED, ...after });
    const result = await endpointsImplementations.update(
      updateInput(input),
      OWNER_ID,
      adminPlaneActor("operator"),
    );
    expect(result.success).toBe(true);
    const calls = vi.mocked(recordAuditInTransaction).mock.calls;
    expect(calls).toHaveLength(1);
    return (calls[0][1] as { detail: Record<string, unknown> }).detail;
  }

  it.each([
    ["a re-save of the same values", {}, {}],
    ["a rename", {}, { name: "reporting-renamed" }],
    ["a rate-limit edit", {}, { enable_max_rate: true, max_rate: 600 }],
    ["OAuth turned off while API keys stay on", { enable_oauth: true }, {}],
    [
      "API-key authentication turned off while OAuth stays on",
      { enable_oauth: true },
      { enable_api_key_auth: false, enable_oauth: true },
    ],
    [
      "the scoped-key requirement turned on",
      {},
      { require_scoped_api_key: true },
    ],
  ])("%s is an ordinary change", async (_label, before, after) => {
    const detail = await recordedDetail(before, { ...before, ...after });
    expect(detail.access_loosened).toBe(false);
    expect(budgetClassOf("endpoint.update", detail)).toBe("change");
  });

  it.each([
    [
      "a move to another namespace",
      { namespace_uuid: OLD_NAMESPACE },
      { namespace_uuid: NEW_NAMESPACE },
    ],
    [
      "the scoped-key requirement dropped",
      { require_scoped_api_key: true },
      { require_scoped_api_key: false },
    ],
    [
      "OAuth turned on for an endpoint that took API keys only",
      {},
      { enable_oauth: true },
    ],
  ])("%s is a loosening change", async (_label, before, after) => {
    const detail = await recordedDetail(before, { ...before, ...after });
    expect(detail.access_loosened).toBe(true);
    expect(budgetClassOf("endpoint.update", detail)).toBe("loosen");
  });

  it("charges loosen when an operator enables API keys on an OAuth-only endpoint", async () => {
    const detail = await recordedDetail(
      { enable_api_key_auth: false, enable_oauth: true },
      { enable_api_key_auth: true, enable_oauth: true },
      { enableApiKeyAuth: true, enableOauth: true },
    );

    expect(detail.access_loosened).toBe(true);
    expect(budgetClassOf("endpoint.update", detail)).toBe("loosen");
  });
});
