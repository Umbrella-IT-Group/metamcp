/**
 * The namespace lookups tools/list and every other handler read.
 *
 * `getMcpServers` answers the routable servers and swallows a database error
 * into `{}`; tools/call routing, prompts, resources and the OpenAPI bridge
 * rely on that. tools/list must not: an unsupported server left out, or a
 * failed read, looked like "this namespace mounts nothing" and produced a
 * successful empty listing. `getNamespaceListingServers` is the tools/list
 * read: it keeps the servers of an unsupported type (apart from the routable
 * ones) and lets a database error propagate.
 *
 * The database is a chain stub (this fork has no live-database test
 * harness); `eq` and `and` record their arguments so the filters each read
 * applies can be asserted without generating SQL.
 */
import type { McpServerType } from "@repo/zod-types";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { whereMock, oauthMock } = vi.hoisted(() => ({
  whereMock: vi.fn(),
  oauthMock: vi.fn(),
}));

vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));

vi.mock("drizzle-orm", () => ({
  eq: (column: unknown, value: unknown) => ({ eq: [column, value] }),
  and: (...conditions: unknown[]) => ({ and: conditions }),
}));

vi.mock("../../db/index", () => {
  const chain = {
    from: () => chain,
    innerJoin: () => chain,
    where: whereMock,
  };
  return { db: { select: () => chain } };
});

vi.mock("../../db/schema", () => ({
  mcpServersTable: {
    uuid: "mcp_servers.uuid",
    name: "mcp_servers.name",
    description: "mcp_servers.description",
    type: "mcp_servers.type",
    url: "mcp_servers.url",
    created_at: "mcp_servers.created_at",
    bearerToken: "mcp_servers.bearerToken",
    headers: "mcp_servers.headers",
  },
  namespaceServerMappingsTable: {
    namespace_uuid: "mappings.namespace_uuid",
    mcp_server_uuid: "mappings.mcp_server_uuid",
    status: "mappings.status",
  },
}));

vi.mock("../../db/repositories/index", () => ({
  oauthSessionsRepository: { findByMcpServerUuid: oauthMock },
}));

import { getMcpServers, getNamespaceListingServers } from "./fetch-metamcp";

const NAMESPACE_EQ = { eq: ["mappings.namespace_uuid", "ns-1"] };
const ACTIVE_EQ = { eq: ["mappings.status", "ACTIVE"] };

const row = (
  uuid: string,
  name: string,
  type: McpServerType = "STREAMABLE_HTTP",
) => ({
  uuid,
  name,
  description: null,
  type,
  url: type === "STDIO" ? null : `http://${name}:3000/mcp`,
  created_at: new Date("2026-10-21T00:00:00Z"),
  bearerToken: null,
  headers: {},
  status: "ACTIVE",
});

beforeEach(() => {
  whereMock.mockReset();
  oauthMock.mockReset();
  oauthMock.mockResolvedValue(undefined);
});

describe("getNamespaceListingServers (the tools/list read)", () => {
  it("keeps servers of an unsupported type, apart from the routable ones", async () => {
    whereMock.mockResolvedValue([
      row("s-local", "local", "STDIO"),
      row("s-legacy", "legacy", "SSE"),
      row("s-itglue", "itglue"),
    ]);

    const listing = await getNamespaceListingServers("ns-1");

    expect(Object.keys(listing.routable)).toEqual(["s-itglue"]);
    expect(listing.unsupported).toEqual({
      "s-local": { uuid: "s-local", name: "local" },
      "s-legacy": { uuid: "s-legacy", name: "legacy" },
    });
    // Full parameters for the server the gateway does connect.
    expect(listing.routable["s-itglue"]).toMatchObject({
      uuid: "s-itglue",
      name: "itglue",
      type: "STREAMABLE_HTTP",
      url: "http://itglue:3000/mcp",
      status: "active",
    });
  });

  it("applies the mount filter and no other", async () => {
    whereMock.mockResolvedValue([]);

    await getNamespaceListingServers("ns-1");
    expect(whereMock).toHaveBeenLastCalledWith({
      and: [NAMESPACE_EQ, ACTIVE_EQ],
    });

    await getNamespaceListingServers("ns-1", true);
    expect(whereMock).toHaveBeenLastCalledWith({ and: [NAMESPACE_EQ] });
  });

  it("lets a failed read propagate instead of answering an empty namespace", async () => {
    whereMock.mockRejectedValue(new Error("connection terminated"));
    await expect(getNamespaceListingServers("ns-1")).rejects.toThrow(
      "connection terminated",
    );
  });

  it("lets a failed credential read propagate too", async () => {
    whereMock.mockResolvedValue([row("s-ninja", "ninja")]);
    oauthMock.mockRejectedValue(new Error("connection terminated"));
    await expect(getNamespaceListingServers("ns-1")).rejects.toThrow(
      "connection terminated",
    );
  });
});

describe("getMcpServers (every other caller)", () => {
  it("answers the routable servers only", async () => {
    whereMock.mockResolvedValue([
      row("s-local", "local", "STDIO"),
      row("s-legacy", "legacy", "SSE"),
      row("s-itglue", "itglue"),
    ]);

    const servers = await getMcpServers("ns-1");

    expect(whereMock).toHaveBeenLastCalledWith({
      and: [NAMESPACE_EQ, ACTIVE_EQ],
    });
    expect(Object.keys(servers)).toEqual(["s-itglue"]);
    expect(servers["s-itglue"]).toMatchObject({ status: "active" });

    await getMcpServers("ns-1", true);
    expect(whereMock).toHaveBeenLastCalledWith({ and: [NAMESPACE_EQ] });
  });

  it("still answers {} when the read fails", async () => {
    whereMock.mockRejectedValue(new Error("connection terminated"));
    await expect(getMcpServers("ns-1")).resolves.toEqual({});
  });
});
