/**
 * The OpenAPI bridge runs each tool call inside THIS request's caller scope
 * (`caller-context-store`), built by the real `callerBinding` from the
 * request the auth middleware stamped, the same binding the Streamable-HTTP
 * and SSE legs enter. The auditing middleware and the pooled backend fetch
 * read that scope; the end-to-end header behaviour is pinned in
 * `../verified-caller-forwarding.test.ts`. This file pins the scope itself:
 * what it holds, that overlapping calls each see their own across awaits,
 * that the handler-context fallback holds the same binding, and that nothing
 * is left in scope after the call.
 *
 * Mocked at tool-execution's own import boundary (pool, consumer lookup and
 * the handler chain), so no postgres and no backend are needed.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  type CallerContext,
  getCallerContext,
} from "../../../lib/metamcp/caller-context-store";

const h = vi.hoisted(() => ({
  createMiddlewareEnabledHandlers: vi.fn(),
  resolveClientIdentity: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock("../../../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: { getOpenApiServer: vi.fn(async () => ({})) },
}));
vi.mock("../../../lib/metamcp/consumer-identity-resolver", () => ({
  resolveClientIdentity: h.resolveClientIdentity,
}));
vi.mock("./handlers", () => ({
  createMiddlewareEnabledHandlers: h.createMiddlewareEnabledHandlers,
}));

import { executeToolWithMiddleware } from "./tool-execution";

type Req = Parameters<typeof executeToolWithMiddleware>[0];

function makeRes() {
  const res = {
    statusCode: 200,
    body: undefined as unknown,
    status: vi.fn((code: number) => {
      res.statusCode = code;
      return res;
    }),
    json: vi.fn((body: unknown) => {
      res.body = body;
      return res;
    }),
  };
  return res;
}

/** A request as `authenticateApiKey` and `auditContextMiddleware` leave it. */
function apiKeyRequest(n: number, actor?: string): Req {
  return {
    namespaceUuid: "ns-shared",
    params: { tool_name: "team__echo" },
    headers: actor ? { "x-mcp-actor": actor } : {},
    authMethod: "api_key",
    apiKeyUuid: `00000000-0000-4000-8000-00000000000${n}`,
    apiKeyUserId: `user-${n}`,
    auditRequestId: `req-${n}`,
    auditClientIp: `198.51.100.${n}`,
  } as unknown as Req;
}

function oauthRequest(): Req {
  return {
    namespaceUuid: "ns-shared",
    params: { tool_name: "team__echo" },
    headers: {},
    authMethod: "oauth",
    oauthUserId: "user-oauth",
    oauthClientId: "mcp_client_first",
    oauthTokenFamilyId: "family-1",
    auditRequestId: "req-oauth",
  } as unknown as Req;
}

/** What each call saw: the scope before and after an await, and the fallback. */
interface Seen {
  before: CallerContext | undefined;
  afterAwait: CallerContext | undefined;
  fallbackCaller: CallerContext | undefined;
  fallbackLabel: string | undefined;
}

let seen: Seen[];
let release: () => void;
let gate: Promise<void>;

beforeEach(() => {
  vi.clearAllMocks();
  seen = [];
  gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  h.resolveClientIdentity.mockImplementation(
    async (auth: Record<string, string | undefined>) => {
      const userId = auth.apiKeyUserId ?? auth.oauthUserId;
      return {
        name: `label for ${userId}`,
        account: userId
          ? { userId, email: `${userId}@example.com` }
          : undefined,
      };
    },
  );
  h.createMiddlewareEnabledHandlers.mockImplementation(
    (
      _sessionId: string,
      _namespaceUuid: string,
      clientName: string | undefined,
      caller: CallerContext | undefined,
    ) => ({
      handlerContext: {},
      callToolWithMiddleware: async () => {
        const before = getCallerContext();
        // Every call waits here until the test releases them all, so the
        // calls overlap and the second read happens after the others ran.
        await gate;
        seen.push({
          before,
          afterAwait: getCallerContext(),
          fallbackCaller: caller,
          fallbackLabel: clientName,
        });
        return { content: [{ type: "text", text: "ok" }] };
      },
    }),
  );
});

describe("OpenAPI bridge caller scope", () => {
  it("each overlapping call runs in its own request's full binding, and nothing stays in scope", async () => {
    const requests = [
      apiKeyRequest(1, "tech@example.com"),
      apiKeyRequest(2),
      oauthRequest(),
      apiKeyRequest(3),
    ];
    const responses = requests.map(() => makeRes());
    const running = requests.map((req, index) =>
      executeToolWithMiddleware(req, responses[index] as never, {}),
    );
    // Let every call reach the gate before any finishes.
    await vi.waitFor(() =>
      expect(h.createMiddlewareEnabledHandlers).toHaveBeenCalledTimes(4),
    );
    release();
    await Promise.all(running);

    for (const res of responses) expect(res.statusCode).toBe(200);
    expect(getCallerContext()).toBeUndefined();

    const byRequest = Object.fromEntries(
      seen.map((s) => [s.afterAwait?.requestId, s]),
    );
    expect(Object.keys(byRequest).sort()).toEqual([
      "req-1",
      "req-2",
      "req-3",
      "req-oauth",
    ]);
    expect(byRequest["req-1"].afterAwait).toEqual({
      apiKeyUuid: "00000000-0000-4000-8000-000000000001",
      authMethod: "api_key",
      userId: "user-1",
      actsAsUserId: undefined,
      oauthClientId: undefined,
      oauthTokenFamilyId: undefined,
      callerIp: "198.51.100.1",
      requestId: "req-1",
      assertedActor: "tech@example.com",
      clientName: "label for user-1",
      email: "user-1@example.com",
    });
    expect(byRequest["req-oauth"].afterAwait).toMatchObject({
      authMethod: "oauth",
      userId: "user-oauth",
      oauthClientId: "mcp_client_first",
      oauthTokenFamilyId: "family-1",
      email: "user-oauth@example.com",
      clientName: "label for user-oauth",
    });
    expect(byRequest["req-2"].afterAwait?.assertedActor).toBeUndefined();
    for (const s of seen) {
      // The same binding before and after the await, and the fallback
      // carrier on the handler context is that binding too.
      expect(s.before).toEqual(s.afterAwait);
      expect(s.fallbackCaller).toEqual(s.afterAwait);
      expect(s.fallbackLabel).toBe(s.afterAwait?.clientName);
    }
  });

  it("a credential that resolves no user still runs in a scope that names no one", async () => {
    release();
    const req = {
      namespaceUuid: "ns-shared",
      params: { tool_name: "team__echo" },
      headers: {},
      authMethod: "api_key",
      apiKeyUuid: "00000000-0000-4000-8000-000000000009",
      auditRequestId: "req-ownerless",
    } as unknown as Req;
    const res = makeRes();
    await executeToolWithMiddleware(req, res as never, {});

    expect(res.statusCode).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0].afterAwait).toMatchObject({
      apiKeyUuid: "00000000-0000-4000-8000-000000000009",
      userId: undefined,
      email: undefined,
      requestId: "req-ownerless",
    });
  });
});
