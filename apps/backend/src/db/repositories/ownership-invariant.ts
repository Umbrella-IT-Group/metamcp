import { and, asc, eq, inArray, isNull } from "drizzle-orm";

import { ClientSafeError } from "@/lib/client-safe-error";

import {
  endpointsTable,
  mcpServersTable,
  namespaceServerMappingsTable,
  namespacesTable,
} from "../schema";
import type { DbTransaction } from "./db-executor";

/**
 * The ownership invariant between servers, namespaces and endpoints, judged
 * inside the write that could break it.
 *
 * THE INVARIANT. An owner of NULL is public. A public namespace mounts only
 * public servers, and a public endpoint serves only a public namespace. A
 * private server in a public namespace, or a private namespace behind a public
 * endpoint, would show one owner's settings to every caller of the public
 * surface in front of it.
 *
 * Every writer that can break it states it again under locks, because a read
 * made before the transaction can be overtaken:
 *
 *  - a server's owner change (`mcpServers.update`) refuses when a public
 *    namespace mounts the server (`refuseServerPrivateInPublicNamespace`);
 *  - a namespace's owner change, create or mount edit (`namespaces.update`,
 *    `namespaces.create`) locks the servers it would mount and refuses a
 *    private one for a namespace that is public afterwards, whether the
 *    request carried a server list or not (`lockMountableServers`);
 *  - a namespace's change to private (`namespaces.update`) refuses when a
 *    public endpoint serves it (`refuseNamespaceBehindPublicEndpoint`);
 *  - an endpoint create or move locks the namespace it will serve and refuses
 *    a private one for a public endpoint (`lockNamespaceForEndpoint`).
 *
 * WHY THE ORDER IS SAFE. Each check runs after the writer holds the row it
 * could race: the server row FOR UPDATE for a server change, the namespace row
 * FOR UPDATE for a namespace change, and FOR SHARE on the server rows a mount
 * names or on the namespace row an endpoint names. FOR SHARE conflicts with
 * FOR UPDATE and not with another FOR SHARE, so a mount or an endpoint and the
 * owner change it depends on each run entirely before or after the other, and
 * the one that runs second reads the first one's committed row (READ
 * COMMITTED sees every row committed before a statement starts). The locks
 * follow db/repositories/admin-plane-locks: endpoint namespace gate (3),
 * endpoint rows (5), namespace rows (5a), then server rows (9b). A namespace
 * change reads its endpoints and an owner change reads the mounts without
 * locking them, which never waits, so no cycle forms.
 *
 * A write that leaves an owner as it is, and a rename or a save with no list,
 * is not judged for a violation that already exists: only the write that
 * changes what the invariant reads is refused.
 */

export type OwnershipRule =
  | "server_not_found"
  | "server_not_permitted"
  | "namespace_not_found"
  | "namespace_not_permitted"
  | "public_namespace_private_server"
  | "public_endpoint_private_namespace"
  | "server_private_in_public_namespace"
  | "namespace_private_behind_public_endpoint";

/**
 * A refusal of the invariant. The message names no owner and is written for
 * the administrator who made the request, so it may be put in the reply.
 */
export class OwnershipRefusal extends ClientSafeError {
  readonly rule: OwnershipRule;

  constructor(rule: OwnershipRule, message: string) {
    super(message);
    this.name = "OwnershipRefusal";
    this.rule = rule;
  }
}

/**
 * Thrown when the caller does not own the server as the write locked it. The
 * message is the one the tRPC layer has always answered a non-owner with.
 */
export class ServerNotOwnedError extends ClientSafeError {
  constructor(operation: "update" | "delete") {
    super(`Access denied: You can only ${operation} servers you own`);
    this.name = "ServerNotOwnedError";
  }
}

/**
 * The sentence for a public namespace that would mount a private server, as
 * the namespace procedures have always said it.
 */
export function publicNamespacePrivateServerRefusal(
  serverName: string,
): OwnershipRefusal {
  return new OwnershipRefusal(
    "public_namespace_private_server",
    `Access denied: Public namespaces can only contain public MCP servers. Server "${serverName}" is private`,
  );
}

/** The sentence for a public endpoint over a private namespace. */
export function publicEndpointPrivateNamespaceRefusal(
  namespaceName: string,
): OwnershipRefusal {
  return new OwnershipRefusal(
    "public_endpoint_private_namespace",
    `Access denied: Public endpoints can only use public namespaces. Namespace "${namespaceName}" is private`,
  );
}

/**
 * A server whose owner is being set to a person must not be mounted in a
 * public namespace. Call it after the server row is locked FOR UPDATE.
 */
export async function refuseServerPrivateInPublicNamespace(
  tx: DbTransaction,
  serverUuid: string,
): Promise<void> {
  const [mounted] = await tx
    .select({ namespace_uuid: namespaceServerMappingsTable.namespace_uuid })
    .from(namespaceServerMappingsTable)
    .innerJoin(
      namespacesTable,
      eq(namespacesTable.uuid, namespaceServerMappingsTable.namespace_uuid),
    )
    .where(
      and(
        eq(namespaceServerMappingsTable.mcp_server_uuid, serverUuid),
        isNull(namespacesTable.user_id),
      ),
    )
    .limit(1);
  if (mounted) {
    throw new OwnershipRefusal(
      "server_private_in_public_namespace",
      "A server mounted in a public namespace cannot be made private. Remove it from its public namespaces first, or keep it public.",
    );
  }
}

/**
 * A namespace that is becoming private must not be served by a public
 * endpoint. Call it after the namespace row is locked FOR UPDATE.
 */
export async function refuseNamespaceBehindPublicEndpoint(
  tx: DbTransaction,
  namespaceUuid: string,
): Promise<void> {
  const [endpoint] = await tx
    .select({ uuid: endpointsTable.uuid })
    .from(endpointsTable)
    .where(
      and(
        eq(endpointsTable.namespace_uuid, namespaceUuid),
        isNull(endpointsTable.user_id),
      ),
    )
    .limit(1);
  if (endpoint) {
    throw new OwnershipRefusal(
      "namespace_private_behind_public_endpoint",
      "A namespace served by a public endpoint cannot be made private. Move or remove the public endpoint first, or keep the namespace public.",
    );
  }
}

/**
 * Lock the servers a namespace will mount (FOR SHARE, in uuid order) and judge
 * them as the rows are now: each must exist, the caller must be allowed to use
 * it (public, or the caller's own), and none may be private when the
 * namespace is public after the write. Call it after the namespace row is
 * locked, or for a namespace the transaction is creating.
 *
 * `callerUserId` is omitted only by a writer that has no caller to judge.
 */
export async function lockMountableServers(
  tx: DbTransaction,
  input: {
    serverUuids: readonly string[];
    namespaceIsPublic: boolean;
    callerUserId?: string;
  },
): Promise<void> {
  const wanted = [
    ...new Set(input.serverUuids.map((uuid) => uuid.toLowerCase())),
  ];
  if (wanted.length === 0) return;
  const rows = await tx
    .select({
      uuid: mcpServersTable.uuid,
      name: mcpServersTable.name,
      user_id: mcpServersTable.user_id,
    })
    .from(mcpServersTable)
    .where(inArray(mcpServersTable.uuid, wanted))
    .orderBy(asc(mcpServersTable.uuid))
    .for("share");
  if (rows.length !== wanted.length) {
    throw new OwnershipRefusal(
      "server_not_found",
      "One or more selected MCP servers could not be found",
    );
  }
  for (const server of rows) {
    if (
      input.callerUserId !== undefined &&
      server.user_id &&
      server.user_id !== input.callerUserId
    ) {
      throw new OwnershipRefusal(
        "server_not_permitted",
        `Access denied: You don't have permission to use server "${server.name}"`,
      );
    }
    if (input.namespaceIsPublic && server.user_id !== null) {
      throw publicNamespacePrivateServerRefusal(server.name);
    }
  }
}

/**
 * Lock the namespace an endpoint will serve (FOR SHARE) and judge it as the
 * row is now: it must exist, the caller must be allowed to use it, and it must
 * be public when the endpoint is. Call it under the endpoint namespace gate
 * lock and, for a move, after the endpoint row is locked.
 */
export async function lockNamespaceForEndpoint(
  tx: DbTransaction,
  input: {
    namespaceUuid: string;
    endpointIsPublic: boolean;
    callerUserId?: string;
  },
): Promise<void> {
  const [namespace] = await tx
    .select({
      name: namespacesTable.name,
      user_id: namespacesTable.user_id,
    })
    .from(namespacesTable)
    .where(eq(namespacesTable.uuid, input.namespaceUuid))
    .for("share");
  if (!namespace) {
    throw new OwnershipRefusal(
      "namespace_not_found",
      "Selected namespace could not be found",
    );
  }
  if (
    input.callerUserId !== undefined &&
    namespace.user_id &&
    namespace.user_id !== input.callerUserId
  ) {
    throw new OwnershipRefusal(
      "namespace_not_permitted",
      `Access denied: You don't have permission to use namespace "${namespace.name}"`,
    );
  }
  if (input.endpointIsPublic && namespace.user_id !== null) {
    throw publicEndpointPrivateNamespaceRefusal(namespace.name);
  }
}
