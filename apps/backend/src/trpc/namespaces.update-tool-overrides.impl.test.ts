/**
 * Unit tests for the override cache clear of `namespaces.updateToolOverrides`,
 * the only writer of a tool's override fields (a name, a title, a description
 * or an annotation override). After a committed write it drops the namespace's
 * cached overrides, so the next listing and alias lookup read the table again.
 * A refused or failed write changes nothing and must clear nothing.
 *
 * The repositories are mocked so the unit needs no postgres.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/utils/logger", () => ({
  default: {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
  },
}));

// The `../db/repositories` barrel and the override module both reach db/index,
// which needs a live DATABASE_URL; no table is read here.
vi.mock("../db/index", () => ({ db: {} }));
vi.mock("../db/repositories", () => ({
  mcpServersRepository: {},
  namespaceMappingsRepository: { updateToolOverrides: vi.fn() },
  namespacesRepository: { findByUuid: vi.fn() },
  toolsRepository: {},
}));

vi.mock("../lib/audit/admin-event", () => ({
  emitAdminEvent: vi.fn(),
}));

vi.mock("../lib/metamcp/metamcp-middleware/filter-tools.functional", () => ({
  clearFilterCache: vi.fn(),
}));

vi.mock(
  "../lib/metamcp/metamcp-middleware/tool-overrides.functional",
  async (importOriginal) => ({
    ...(await importOriginal<
      typeof import("../lib/metamcp/metamcp-middleware/tool-overrides.functional")
    >()),
    clearOverrideCache: vi.fn(),
  }),
);

vi.mock("../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {},
}));

import {
  namespaceMappingsRepository,
  namespacesRepository,
} from "../db/repositories";
import { emitAdminEvent } from "../lib/audit/admin-event";
import { clearOverrideCache } from "../lib/metamcp/metamcp-middleware/tool-overrides.functional";
import { namespacesImplementations } from "./namespaces.impl";

const NAMESPACE_UUID = "11111111-1111-4111-8111-111111111111";
const ACTOR = {
  actor_id: "admin-1",
  actor_label: "admin@example.invalid",
  actor_ip: null,
  actor_user_agent: null,
  request_id: null,
};

const INPUT = {
  namespaceUuid: NAMESPACE_UUID,
  toolUuid: "33333333-3333-4333-8333-333333333333",
  serverUuid: "44444444-4444-4444-8444-444444444444",
  overrideName: "modern",
  overrideTitle: null,
  overrideDescription: null,
  overrideAnnotations: { readOnlyHint: false },
};

const dbNamespace = (overrides: Record<string, unknown> = {}) =>
  ({
    uuid: NAMESPACE_UUID,
    name: "universal",
    user_id: null,
    ...overrides,
  }) as never;

const update = (userId: string = "admin-1") =>
  namespacesImplementations.updateToolOverrides(INPUT, userId, ACTOR);

beforeEach(() => {
  vi.clearAllMocks();
});

describe("namespaces.updateToolOverrides clears the override cache", () => {
  it("clears that namespace's cache once the write has committed", async () => {
    vi.mocked(namespacesRepository.findByUuid).mockResolvedValue(dbNamespace());
    vi.mocked(
      namespaceMappingsRepository.updateToolOverrides,
    ).mockImplementation(async () => {
      // Not before the row is written.
      expect(clearOverrideCache).not.toHaveBeenCalled();
      return {} as never;
    });

    const result = await update();

    expect(result.success).toBe(true);
    expect(vi.mocked(clearOverrideCache).mock.calls).toEqual([
      [NAMESPACE_UUID],
    ]);
    expect(emitAdminEvent).toHaveBeenCalledTimes(1);
  });

  it("clears nothing when the namespace is missing, belongs to someone else, or holds no such tool", async () => {
    vi.mocked(namespacesRepository.findByUuid).mockResolvedValue(undefined);
    expect((await update()).success).toBe(false);

    vi.mocked(namespacesRepository.findByUuid).mockResolvedValue(
      dbNamespace({ user_id: "someone-else" }),
    );
    expect((await update("admin-1")).success).toBe(false);
    expect(
      namespaceMappingsRepository.updateToolOverrides,
    ).not.toHaveBeenCalled();

    vi.mocked(namespacesRepository.findByUuid).mockResolvedValue(dbNamespace());
    vi.mocked(
      namespaceMappingsRepository.updateToolOverrides,
    ).mockResolvedValue(undefined as never);
    expect((await update()).success).toBe(false);

    vi.mocked(
      namespaceMappingsRepository.updateToolOverrides,
    ).mockRejectedValue(new Error("write failed"));
    expect((await update()).success).toBe(false);

    expect(clearOverrideCache).not.toHaveBeenCalled();
    expect(emitAdminEvent).not.toHaveBeenCalled();
  });
});
