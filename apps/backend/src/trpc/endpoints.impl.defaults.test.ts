/**
 * Endpoint create/update defaults, and the independence of `restricted` and
 * require_scoped_api_key.
 *
 * Three behaviours pinned here:
 *
 *  - A new endpoint defaults CLOSED. Ownership is the creating admin unless the
 *    caller explicitly opts in to public (user_id: null), and a new endpoint
 *    gets a per-credential tool-call ceiling (enable_max_rate on with a
 *    conservative default budget) rather than shipping unbounded.
 *
 *  - The companion `<name>-endpoint` MCP server, and the API key minted for
 *    it, are built only when the caller asks. A create that omits
 *    `createMcpServer` gets neither.
 *
 *  - `restricted` does not force the scoped-key requirement on, on create or
 *    when editing a restricted endpoint: access groups apply to API keys by
 *    their owner, so a restricted endpoint keeps admitting each member's
 *    gateway-wide key unless an operator turns the scoped-key requirement on
 *    as a separate choice. Each value is stored as submitted.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const {
  apiKeyCreateMock,
  endpointsRepositoryMock,
  mcpServersRepositoryMock,
  namespacesRepositoryMock,
} = vi.hoisted(() => ({
  apiKeyCreateMock: vi.fn(),
  endpointsRepositoryMock: {
    findByName: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    findByUuidWithNamespace: vi.fn(),
  },
  mcpServersRepositoryMock: { create: vi.fn() },
  namespacesRepositoryMock: { findByUuid: vi.fn() },
}));

vi.mock("../db/repositories", () => ({
  ApiKeysRepository: class {
    create = apiKeyCreateMock;
  },
  endpointsRepository: endpointsRepositoryMock,
  mcpServersRepository: mcpServersRepositoryMock,
  namespacesRepository: namespacesRepositoryMock,
}));

vi.mock("../db/serializers", () => ({
  EndpointsSerializer: { serializeEndpoint: (row: unknown) => row },
}));

vi.mock("../lib/audit/admin-event", () => ({
  emitAdminEvent: vi.fn(),
}));

// TEST-EDIT (endpoint namespace gate): every
// endpoint create and update now runs in one transaction for every actor and
// asks the gate under the namespace lock (db/repositories/endpoint-gate.repo).
// The stand-ins answer as a namespace with no other restricted or private
// endpoint would, and re-read the endpoint as the doubled repository returns
// it; the gate itself is pinned in endpoint-namespace-gate.test.ts and against
// Postgres in admin-plane-rails.integration.test.ts.
vi.mock("../db/repositories/endpoint-gate.repo", () => ({
  endpointGateRepository: {
    lockNamespaces: vi.fn(async () => undefined),
    // The ownership check on the namespace the endpoint serves is pinned in
    // ownership-invariant.integration.test.ts and the impl cases below.
    lockNamespaceForEndpoint: vi.fn(async () => undefined),
    restrictedSiblingExists: vi.fn(async () => false),
    gatedSiblingExists: vi.fn(async () => false),
    lockEndpoint: vi.fn(async (_tx: unknown, uuid: string) => {
      const row = (await endpointsRepositoryMock.findByUuidWithNamespace?.(
        uuid,
      )) as
        | {
            namespace_uuid: string;
            user_id: string | null;
            restricted?: boolean;
          }
        | undefined;
      return row
        ? {
            uuid,
            name: "reporting",
            namespace_uuid: row.namespace_uuid,
            user_id: row.user_id ?? null,
            restricted: row.restricted ?? false,
            restricted_by_api_key_uuid: null,
            restriction_recent: false,
          }
        : null;
    }),
    clearRestrictionKey: vi.fn(async () => undefined),
  },
}));
vi.mock("../db/index", () => ({
  db: {
    transaction: async (callback: (tx: object) => Promise<unknown>) =>
      callback({}),
  },
}));

import { CreateEndpointRequestSchema } from "@repo/zod-types";

import { endpointGateRepository } from "../db/repositories/endpoint-gate.repo";
import { OwnershipRefusal } from "../db/repositories/ownership-invariant";
import { endpointsImplementations } from "./endpoints.impl";

const NAMESPACE_UUID = "11111111-1111-4111-8111-111111111111";
const ENDPOINT_UUID = "22222222-2222-4222-8222-222222222222";
const ADMIN_ID = "admin-1";

function createInput(overrides: Record<string, unknown> = {}) {
  return {
    name: "reporting",
    namespaceUuid: NAMESPACE_UUID,
    enableApiKeyAuth: true,
    requireScopedApiKey: false,
    enableClientMaxRate: false,
    enableMaxRate: false,
    enableOauth: true,
    useQueryParamAuth: false,
    // Off by default in these cases so the companion-server path stays out of
    // the way; it has its own dedicated test file.
    createMcpServer: false,
    ...overrides,
  } as Parameters<typeof endpointsImplementations.create>[0];
}

function updateInput(overrides: Record<string, unknown> = {}) {
  return {
    uuid: ENDPOINT_UUID,
    name: "reporting",
    namespaceUuid: NAMESPACE_UUID,
    enableApiKeyAuth: true,
    requireScopedApiKey: false,
    enableClientMaxRate: false,
    enableMaxRate: false,
    enableOauth: true,
    useQueryParamAuth: false,
    ...overrides,
  } as Parameters<typeof endpointsImplementations.update>[0];
}

beforeEach(() => {
  vi.clearAllMocks();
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
    namespace_uuid: NAMESPACE_UUID,
    enable_api_key_auth: true,
    require_scoped_api_key: false,
    enable_oauth: false,
  });
  // Public namespace so both public and private endpoints are permitted.
  namespacesRepositoryMock.findByUuid.mockResolvedValue({
    uuid: NAMESPACE_UUID,
    name: "ns",
    user_id: null,
  });
});

describe("endpoints.create: default-closed ownership", () => {
  it("defaults ownership to the creating admin when user_id is omitted", async () => {
    await endpointsImplementations.create(createInput(), ADMIN_ID);

    expect(endpointsRepositoryMock.create.mock.calls[0][0]).toMatchObject({
      user_id: ADMIN_ID,
    });
  });

  it("makes a public endpoint only on an explicit null user_id", async () => {
    await endpointsImplementations.create(
      createInput({ user_id: null }),
      ADMIN_ID,
    );

    expect(endpointsRepositoryMock.create.mock.calls[0][0]).toMatchObject({
      user_id: null,
    });
  });
});

describe("endpoints.create: restricted and require_scoped_api_key are independent", () => {
  it("leaves require_scoped_api_key off when restricted is set and false was passed", async () => {
    await endpointsImplementations.create(
      createInput({ restricted: true, requireScopedApiKey: false }),
      ADMIN_ID,
    );

    expect(endpointsRepositoryMock.create.mock.calls[0][0]).toMatchObject({
      restricted: true,
      require_scoped_api_key: false,
    });
  });

  it("keeps require_scoped_api_key on when both are asked for", async () => {
    await endpointsImplementations.create(
      createInput({ restricted: true, requireScopedApiKey: true }),
      ADMIN_ID,
    );

    expect(endpointsRepositoryMock.create.mock.calls[0][0]).toMatchObject({
      restricted: true,
      require_scoped_api_key: true,
    });
  });

  it("leaves require_scoped_api_key as-passed on an unrestricted endpoint", async () => {
    await endpointsImplementations.create(
      createInput({ restricted: false, requireScopedApiKey: false }),
      ADMIN_ID,
    );

    expect(endpointsRepositoryMock.create.mock.calls[0][0]).toMatchObject({
      restricted: false,
      require_scoped_api_key: false,
    });
  });
});

describe("endpoints.create: default tool-call ceiling", () => {
  it("supplies a conservative default budget when rate limiting is on without numbers", async () => {
    await endpointsImplementations.create(
      createInput({ enableMaxRate: true }),
      ADMIN_ID,
    );

    const persisted = endpointsRepositoryMock.create.mock.calls[0][0];
    expect(persisted.enable_max_rate).toBe(true);
    expect(persisted.max_rate).toBeGreaterThan(0);
    expect(persisted.max_rate_seconds).toBeGreaterThan(0);
  });

  it("respects an explicit budget instead of the default", async () => {
    await endpointsImplementations.create(
      createInput({ enableMaxRate: true, maxRate: 5, maxRateSeconds: 1 }),
      ADMIN_ID,
    );

    expect(endpointsRepositoryMock.create.mock.calls[0][0]).toMatchObject({
      enable_max_rate: true,
      max_rate: 5,
      max_rate_seconds: 1,
    });
  });
});

describe("endpoints.create: companion MCP server is opt-in at the API", () => {
  // These go through `CreateEndpointRequestSchema.parse` because the default
  // lives in the schema, not the impl: the tRPC router parses the wire input
  // with it before the impl runs, so a caller that omits the flag reaches the
  // impl with whatever the schema filled in.
  const wireInput = (overrides: Record<string, unknown> = {}) =>
    CreateEndpointRequestSchema.parse({
      name: "reporting",
      namespaceUuid: NAMESPACE_UUID,
      enableApiKeyAuth: true,
      requireScopedApiKey: false,
      enableClientMaxRate: false,
      enableMaxRate: false,
      ...overrides,
    });

  beforeEach(() => {
    mcpServersRepositoryMock.create.mockResolvedValue({});
    apiKeyCreateMock.mockResolvedValue({ key: "sk_mt_fresh_scoped_value" });
  });

  it("mints no key and creates no loopback server row when createMcpServer is omitted", async () => {
    const input = wireInput();

    const result = await endpointsImplementations.create(input, ADMIN_ID);

    expect(result.success).toBe(true);
    expect(apiKeyCreateMock).not.toHaveBeenCalled();
    expect(mcpServersRepositoryMock.create).not.toHaveBeenCalled();
    expect(input.createMcpServer).toBe(false);
  });

  it("still builds the companion server and its key on an explicit opt-in", async () => {
    const result = await endpointsImplementations.create(
      wireInput({ createMcpServer: true }),
      ADMIN_ID,
    );

    expect(result.success).toBe(true);
    expect(apiKeyCreateMock).toHaveBeenCalledTimes(1);
    expect(mcpServersRepositoryMock.create).toHaveBeenCalledTimes(1);
    expect(mcpServersRepositoryMock.create.mock.calls[0][0]).toMatchObject({
      name: "reporting-endpoint",
      bearerToken: "sk_mt_fresh_scoped_value",
    });
  });
});

describe("endpoints.update: a restricted endpoint keeps the submitted require_scoped_api_key", () => {
  it("honors require_scoped_api_key false when the endpoint is already restricted", async () => {
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: NAMESPACE_UUID,
      restricted: true,
      user_id: ADMIN_ID,
      namespace: { uuid: NAMESPACE_UUID, name: "ns", user_id: null },
    });

    await endpointsImplementations.update(
      updateInput({ requireScopedApiKey: false }),
      ADMIN_ID,
    );

    expect(endpointsRepositoryMock.update.mock.calls[0][0]).toMatchObject({
      require_scoped_api_key: false,
    });
  });

  it("honors require_scoped_api_key false on an unrestricted endpoint", async () => {
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: NAMESPACE_UUID,
      restricted: false,
      user_id: ADMIN_ID,
      namespace: { uuid: NAMESPACE_UUID, name: "ns", user_id: null },
    });

    await endpointsImplementations.update(
      updateInput({ requireScopedApiKey: false }),
      ADMIN_ID,
    );

    expect(endpointsRepositoryMock.update.mock.calls[0][0]).toMatchObject({
      require_scoped_api_key: false,
    });
  });
});

/**
 * The namespace an endpoint serves is judged again on its locked row inside the
 * write (db/repositories/ownership-invariant; the locks and both orders of the
 * race are pinned against Postgres in ownership-invariant.integration.test.ts).
 * Here: the write is told who the endpoint will belong to and who is asking,
 * and a refusal from it is answered with its own sentence, never a failure.
 */
describe("endpoints.create and endpoints.update judge the namespace in the write", () => {
  const lock = vi.mocked(endpointGateRepository.lockNamespaceForEndpoint);
  const refusal = new OwnershipRefusal(
    "public_endpoint_private_namespace",
    'Access denied: Public endpoints can only use public namespaces. Namespace "ns" is private',
  );

  it("create states whether the endpoint is public and who is asking", async () => {
    await endpointsImplementations.create(
      createInput({ user_id: null }),
      ADMIN_ID,
    );
    await endpointsImplementations.create(
      createInput({ name: "mine" }),
      ADMIN_ID,
    );

    expect(lock.mock.calls[0][1]).toEqual({
      namespaceUuid: NAMESPACE_UUID,
      endpointIsPublic: true,
      callerUserId: ADMIN_ID,
    });
    expect(lock.mock.calls[1][1]).toEqual({
      namespaceUuid: NAMESPACE_UUID,
      endpointIsPublic: false,
      callerUserId: ADMIN_ID,
    });
  });

  it("create answers a refusal with its sentence and writes nothing", async () => {
    lock.mockRejectedValueOnce(refusal);

    const result = await endpointsImplementations.create(
      createInput({ user_id: null }),
      ADMIN_ID,
    );

    expect(result).toEqual({ success: false, message: refusal.message });
    expect(endpointsRepositoryMock.create).not.toHaveBeenCalled();
  });

  it("update judges the namespace only when the endpoint moves, as the locked row's owner", async () => {
    const OTHER_NAMESPACE = "33333333-3333-4333-8333-333333333333";
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: OTHER_NAMESPACE,
      restricted: false,
      user_id: null,
      namespace: { uuid: OTHER_NAMESPACE, name: "ns", user_id: null },
    });

    await endpointsImplementations.update(updateInput(), ADMIN_ID);
    expect(lock.mock.calls[0][1]).toEqual({
      namespaceUuid: NAMESPACE_UUID,
      endpointIsPublic: true,
      callerUserId: ADMIN_ID,
    });

    lock.mockClear();
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: NAMESPACE_UUID,
      restricted: false,
      user_id: null,
      namespace: { uuid: NAMESPACE_UUID, name: "ns", user_id: null },
    });
    await endpointsImplementations.update(updateInput(), ADMIN_ID);
    expect(lock).not.toHaveBeenCalled();
  });

  it("update answers a refusal on a move with its sentence and writes nothing", async () => {
    const OTHER_NAMESPACE = "33333333-3333-4333-8333-333333333333";
    endpointsRepositoryMock.findByUuidWithNamespace.mockResolvedValue({
      uuid: ENDPOINT_UUID,
      name: "reporting",
      namespace_uuid: OTHER_NAMESPACE,
      restricted: false,
      user_id: null,
      namespace: { uuid: OTHER_NAMESPACE, name: "ns", user_id: null },
    });
    lock.mockRejectedValueOnce(refusal);

    const result = await endpointsImplementations.update(
      updateInput(),
      ADMIN_ID,
    );

    expect(result).toEqual({ success: false, message: refusal.message });
    expect(endpointsRepositoryMock.update).not.toHaveBeenCalled();
  });

  it("does not put a driver error's text in the reply", async () => {
    endpointsRepositoryMock.create.mockRejectedValueOnce(
      new Error(
        'Failed query: insert into "endpoints" params: zz-sentinel-value',
      ),
    );

    const result = await endpointsImplementations.create(
      createInput(),
      ADMIN_ID,
    );

    expect(result).toEqual({
      success: false,
      message: "Internal server error",
    });
  });
});
