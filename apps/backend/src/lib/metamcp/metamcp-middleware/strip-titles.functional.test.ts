/**
 * The title step's own promises; what each door then sends is pinned in
 * ../tool-list-wire.test.ts. It reads an in-memory stand-in for the tables
 * (see tool-mapping-db.fixtures).
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import type {
  FakeQuery,
  FakeToolMappingState,
} from "./tool-mapping-db.fixtures";

const { state, queries } = vi.hoisted(() => ({
  state: {
    servers: [],
    mappings: [],
    mounts: [],
    namespaces: [],
  } as FakeToolMappingState,
  queries: [] as FakeQuery[],
}));

vi.mock("drizzle-orm", async (importOriginal) => ({
  ...(await importOriginal<typeof import("drizzle-orm")>()),
  ...(await import("./tool-mapping-db.fixtures")).drizzleConditionStubs,
}));
vi.mock(
  "../../../db/schema",
  async () =>
    (await import("./tool-mapping-db.fixtures")).toolMappingSchemaStub,
);
vi.mock("../../../db/index", async () => ({
  db: (await import("./tool-mapping-db.fixtures")).createToolMappingDb(
    state,
    queries,
  ),
}));
vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const { createStripTitlesListToolsMiddleware } = await import(
  "./strip-titles.functional"
);

const NS = "ns-1";
const OURS = { uuid: "github-ours", name: "github" };
const FOREIGN = { uuid: "github-foreign", name: "github" };

const titled = (name: string) => ({
  name,
  title: "A title",
  inputSchema: { type: "object" as const },
  annotations: { title: "Another", readOnlyHint: true },
});

const list = async (names: string[]) =>
  (
    await createStripTitlesListToolsMiddleware()(async () => ({
      tools: names.map(titled),
    }))(
      { method: "tools/list", params: {} },
      { namespaceUuid: NS, sessionId: "sess-1" },
    )
  ).tools;

beforeEach(() => {
  queries.length = 0;
  state.failOn = undefined;
  state.servers = [FOREIGN, OURS];
  state.namespaces = [{ uuid: NS, toolPolicy: "allow_all" }];
  // FOREIGN shares the name and is mounted only in another namespace.
  state.mounts = [
    { namespaceUuid: "ns-2", serverUuid: FOREIGN.uuid },
    { namespaceUuid: NS, serverUuid: OURS.uuid },
  ];
  state.mappings = [
    {
      namespaceUuid: NS,
      serverUuid: OURS.uuid,
      toolName: "read",
      status: "ACTIVE",
    },
  ];
});

describe("the title step", () => {
  it("resolves a prefix among this namespace's mounts only", async () => {
    const [tool] = await list(["github__read"]);

    expect(tool).not.toHaveProperty("title");
    expect(tool.annotations).toEqual({ readOnlyHint: true });
  });

  it("makes two reads for a listing, however long", async () => {
    await list(["github__read", "github__a", "github__b", "other__c"]);

    expect(queries.map((query) => query.table).sort()).toEqual([
      "mappings",
      "servers",
    ]);
  });

  it.each(["servers", "mappings"] as const)(
    "lists every tool unchanged when the %s read fails, never an empty list",
    async (table) => {
      state.failOn = { [table]: true };

      expect(await list(["github__read", "github__a"])).toEqual(
        ["github__read", "github__a"].map(titled),
      );
    },
  );
});
