/**
 * A server an earlier version stored as STDIO or SSE stays on every page that
 * shows servers: it renders, is marked as not supported, is never shown as
 * healthy or offered a connection, and can still be edited and deleted. A
 * Streamable HTTP server on the same page is unchanged.
 */
import type { McpServer, NamespaceServer } from "@repo/zod-types";
import * as React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { state, useConnection } = vi.hoisted(() => ({
  state: { servers: [] as unknown[] },
  useConnection: vi.fn(() => ({
    connectionStatus: "disconnected",
    connect: vi.fn(),
    disconnect: vi.fn(),
    makeRequest: vi.fn(),
  })),
}));

vi.mock("@/lib/trpc", () => {
  const mutation = { useMutation: () => ({ mutate: vi.fn() }) };
  return {
    trpc: {
      useUtils: () => ({}),
      frontend: {
        mcpServers: {
          list: {
            useQuery: () => ({ data: { success: true, data: state.servers } }),
          },
          get: {
            useQuery: () => ({
              data: { success: true, data: state.servers[0] },
              isLoading: false,
            }),
          },
          update: mutation,
          delete: mutation,
        },
        namespaces: { updateServerStatus: mutation },
      },
    },
  };
});
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
  notFound: () => {
    throw new Error("not found");
  },
}));
vi.mock("@/lib/auth-client", () => ({
  authClient: { useSession: () => ({ data: null, isPending: false }) },
}));
vi.mock("@/hooks/useTranslations", () => ({
  useTranslations: () => ({ t: (key: string) => key }),
}));
vi.mock("@/hooks/useConnection", () => ({ useConnection }));

import McpServerDetailPage from "@/app/[locale]/(sidebar)/mcp-servers/[uuid]/page";
import { McpServersList } from "@/app/[locale]/(sidebar)/mcp-servers/mcp-servers-list";
import { NamespaceServersTable } from "@/app/[locale]/(sidebar)/namespaces/[uuid]/components/namespace-servers-table";

const BADGE = "mcp-servers:unsupportedType.badge";
const HEALTHY = "mcp-servers:list.noError";

const server = (overrides: Partial<McpServer>): McpServer => ({
  uuid: "11111111-1111-4111-8111-111111111111",
  name: "alpha",
  description: null,
  type: "STREAMABLE_HTTP",
  url: "https://alpha.example.test/mcp",
  created_at: "2026-10-01T00:00:00.000Z",
  bearerToken: null,
  headers: {},
  user_id: null,
  ...overrides,
});
const UNSUPPORTED = [
  server({ name: "old-local", type: "STDIO", url: null }),
  server({
    uuid: "22222222-2222-4222-8222-222222222222",
    name: "old-stream",
    type: "SSE",
    url: "https://old.example.test/sse",
  }),
];
const count = (html: string, text: string) => html.split(text).length - 1;

beforeEach(() => {
  // Next supplies the automatic JSX runtime; Vitest emits classic JSX.
  vi.stubGlobal("React", React);
  useConnection.mockClear();
});
afterEach(() => vi.unstubAllGlobals());

describe("a server of an unsupported connection type", () => {
  it("is listed as not supported, never as having no error", () => {
    state.servers = UNSUPPORTED;
    const html = renderToStaticMarkup(React.createElement(McpServersList));

    expect(html).toContain("old-local");
    expect(html).toContain("old-stream");
    expect(count(html, BADGE)).toBe(2);
    expect(html).not.toContain(HEALTHY);
  });

  it("does not change how a Streamable HTTP server beside it is listed", () => {
    state.servers = [...UNSUPPORTED, server({ uuid: "3", name: "beta" })];
    const html = renderToStaticMarkup(React.createElement(McpServersList));

    expect(html).toContain("beta");
    expect(count(html, BADGE)).toBe(2);
    expect(count(html, HEALTHY)).toBe(1);
  });

  it("is marked in the servers table of a namespace that mounts it", () => {
    const servers = [...UNSUPPORTED, server({ uuid: "3", name: "beta" })].map(
      (entry) => ({ ...entry, status: "ACTIVE" }) as NamespaceServer,
    );
    const html = renderToStaticMarkup(
      React.createElement(NamespaceServersTable, {
        servers,
        namespaceUuid: "44444444-4444-4444-8444-444444444444",
      }),
    );

    for (const { name } of servers) expect(html).toContain(name);
    expect(count(html, BADGE)).toBe(2);
  });

  const detail = () => {
    const params = { uuid: "11111111-1111-4111-8111-111111111111" };
    return renderToStaticMarkup(
      React.createElement(McpServerDetailPage, {
        // Already settled, so `use` reads it without suspending.
        params: Object.assign(Promise.resolve(params), {
          status: "fulfilled",
          value: params,
        }),
      }),
    );
  };

  it.each(UNSUPPORTED)(
    "has a page for a $type server that offers edit and delete but no connection",
    (stored) => {
      state.servers = [stored];
      const html = detail();

      expect(html).toContain(stored.name);
      expect(html).toContain(BADGE);
      expect(html).toContain("mcp-servers:unsupportedType.detail");
      expect(html).toContain("mcp-servers:detail.editServer");
      expect(html).toContain("mcp-servers:detail.deleteServer");
      expect(html).not.toContain("mcp-servers:detail.mcpConnection");
      expect(html).not.toContain("mcp-servers:list.inspect");
      expect(useConnection).toHaveBeenCalledWith(
        expect.objectContaining({ enabled: false }),
      );
    },
  );

  it("leaves the page of a Streamable HTTP server connecting as before", () => {
    state.servers = [server({})];
    const html = detail();

    expect(html).not.toContain(BADGE);
    expect(html).toContain("mcp-servers:detail.mcpConnection");
    expect(useConnection).toHaveBeenCalledWith(
      expect.objectContaining({ enabled: true }),
    );
  });
});
