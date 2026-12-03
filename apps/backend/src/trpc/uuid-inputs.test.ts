/**
 * The uuid request fields of the namespace, endpoint and server procedures are
 * `z.string().uuid()`, because each names a uuid column. An id that is not a
 * uuid is refused by the input schema, before the gate and the implementation,
 * so it never reaches a query that would fail on it (and would have to be
 * answered from the database's own error).
 */
import { createAppRouter } from "@repo/trpc";
import { describe, expect, it } from "vitest";

const reached: string[] = [];
const stub = (router: string) =>
  new Proxy(
    {},
    {
      get: (_t, prop) =>
        typeof prop === "string"
          ? async () => {
              reached.push(`${router}.${prop}`);
              return {};
            }
          : undefined,
    },
  );
const ROUTERS = [
  "mcpServers",
  "namespaces",
  "endpoints",
  "oauth",
  "oauthClients",
  "oauthTokens",
  "users",
  "tools",
  "apiKeys",
  "config",
  "logs",
  "accessGroups",
  "endpointPresentation",
  "audit",
];
const appRouter = createAppRouter({
  frontend: Object.fromEntries(ROUTERS.map((r) => [r, stub(r)])) as never,
});
const admin = {
  user: { id: "admin-1", role: "admin", email: "a@example.test" },
  session: { id: "s" },
};
const GOOD = "11111111-1111-4111-8111-111111111111";
const BAD = "not-a-uuid' OR '1'='1";

async function call(path: string, input: unknown) {
  const [group, router, procedure] = path.split(".");
  const caller = appRouter.createCaller(admin as never) as unknown as Record<
    string,
    Record<string, Record<string, (i: unknown) => Promise<unknown>>>
  >;
  reached.length = 0;
  try {
    await caller[group][router][procedure](input);
    return { code: null as string | null, reached: [...reached] };
  } catch (error) {
    return {
      code: (error as { code?: string }).code ?? null,
      reached: [...reached],
    };
  }
}

const cases: Array<[string, (id: string) => unknown]> = [
  ["frontend.mcpServers.get", (uuid) => ({ uuid })],
  ["frontend.mcpServers.delete", (uuid) => ({ uuid })],
  ["frontend.namespaces.get", (uuid) => ({ uuid })],
  ["frontend.namespaces.delete", (uuid) => ({ uuid })],
  ["frontend.endpoints.get", (uuid) => ({ uuid })],
  ["frontend.endpoints.delete", (uuid) => ({ uuid })],
  [
    "frontend.namespaces.update",
    (uuid) => ({ uuid, name: "ns", mcpServerUuids: [GOOD] }),
  ],
  [
    "frontend.namespaces.update",
    (id) => ({ uuid: GOOD, name: "ns", mcpServerUuids: [id] }),
  ],
  [
    "frontend.namespaces.create",
    (id) => ({ name: "ns", mcpServerUuids: [id] }),
  ],
  [
    "frontend.namespaces.updateServerStatus",
    (id) => ({ namespaceUuid: id, serverUuid: GOOD, status: "ACTIVE" }),
  ],
  [
    "frontend.namespaces.updateServerStatus",
    (id) => ({ namespaceUuid: GOOD, serverUuid: id, status: "ACTIVE" }),
  ],
  [
    "frontend.endpoints.update",
    (uuid) => ({
      uuid,
      name: "ep",
      namespaceUuid: GOOD,
      enableClientMaxRate: false,
      enableMaxRate: false,
    }),
  ],
];

describe("uuid inputs are refused as input, before the implementation", () => {
  it.each(cases)("%s refuses an id that is not a uuid", async (path, build) => {
    const outcome = await call(path, build(BAD));
    expect(outcome.code).toBe("BAD_REQUEST");
    expect(outcome.reached).toEqual([]);
  });

  it.each(cases)(
    "%s accepts a uuid and reaches the implementation",
    async (path, build) => {
      // The stub answers {}, which an output schema may refuse; what matters
      // is that the input passed and the implementation was reached.
      const outcome = await call(path, build(GOOD));
      expect(outcome.code).not.toBe("BAD_REQUEST");
      expect(outcome.reached).toHaveLength(1);
    },
  );
});
