import {
  DatabaseEndpoint,
  DatabaseEndpointWithNamespace,
  EndpointCreateInput,
  EndpointUpdateInput,
} from "@repo/zod-types";
import { and, count, desc, eq, isNull, or, sql } from "drizzle-orm";

import { db } from "../index";
import { endpointsTable, namespacesTable } from "../schema";
import type { DbExecutor } from "./db-executor";

export class EndpointsRepository {
  async create(
    input: EndpointCreateInput,
    // The caller's transaction when it holds one (an admin-plane write records
    // its audit row in the same transaction). Omitted, the pool is used.
    executor?: DbExecutor,
  ): Promise<DatabaseEndpoint> {
    const [createdEndpoint] = await (executor ?? db)
      .insert(endpointsTable)
      .values({
        name: input.name,
        description: input.description,
        namespace_uuid: input.namespace_uuid,
        enable_api_key_auth: input.enable_api_key_auth ?? true,
        require_scoped_api_key: input.require_scoped_api_key ?? false,
        // Persisted here so an endpoint can be created already-restricted.
        // Independent of require_scoped_api_key.
        restricted: input.restricted ?? false,
        // When the restriction began (migration 0047). Created restricted is
        // not a transition an admin-plane key made, so the key half of the
        // marker stays NULL: such a restriction is never one a key may roll
        // back.
        restricted_at: input.restricted ? sql`clock_timestamp()` : null,
        enable_oauth: input.enable_oauth ?? false,
        use_query_param_auth: input.use_query_param_auth ?? false,
        user_id: input.user_id,
      })
      .returning();

    if (!createdEndpoint) {
      throw new Error("Failed to create endpoint");
    }

    return createdEndpoint;
  }

  async findAll(): Promise<DatabaseEndpoint[]> {
    return await db
      .select({
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
      })
      .from(endpointsTable)
      .orderBy(desc(endpointsTable.created_at));
  }

  // Find endpoints accessible to a specific user (public + user's own endpoints)
  async findAllAccessibleToUser(userId: string): Promise<DatabaseEndpoint[]> {
    return await db
      .select({
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
      })
      .from(endpointsTable)
      .where(
        or(
          isNull(endpointsTable.user_id), // Public endpoints
          eq(endpointsTable.user_id, userId), // User's own endpoints
        ),
      )
      .orderBy(desc(endpointsTable.created_at));
  }

  // Find endpoints accessible to a specific user with namespace data (public + user's own endpoints)
  async findAllAccessibleToUserWithNamespaces(
    userId: string,
  ): Promise<DatabaseEndpointWithNamespace[]> {
    const endpointsData = await db
      .select({
        // Endpoint fields
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
        // Namespace fields
        namespace: {
          uuid: namespacesTable.uuid,
          name: namespacesTable.name,
          description: namespacesTable.description,
          created_at: namespacesTable.created_at,
          updated_at: namespacesTable.updated_at,
          user_id: namespacesTable.user_id,
          tool_policy: namespacesTable.tool_policy,
        },
      })
      .from(endpointsTable)
      .innerJoin(
        namespacesTable,
        eq(endpointsTable.namespace_uuid, namespacesTable.uuid),
      )
      .where(
        or(
          isNull(endpointsTable.user_id), // Public endpoints
          eq(endpointsTable.user_id, userId), // User's own endpoints
        ),
      )
      .orderBy(desc(endpointsTable.created_at));

    return endpointsData;
  }

  // Find only public endpoints (no user ownership)
  async findPublicEndpoints(): Promise<DatabaseEndpoint[]> {
    return await db
      .select({
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
      })
      .from(endpointsTable)
      .where(isNull(endpointsTable.user_id))
      .orderBy(desc(endpointsTable.created_at));
  }

  // Find endpoints owned by a specific user
  async findByUserId(userId: string): Promise<DatabaseEndpoint[]> {
    return await db
      .select({
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
      })
      .from(endpointsTable)
      .where(eq(endpointsTable.user_id, userId))
      .orderBy(desc(endpointsTable.created_at));
  }

  async findAllWithNamespaces(): Promise<DatabaseEndpointWithNamespace[]> {
    const endpointsData = await db
      .select({
        // Endpoint fields
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
        // Namespace fields
        namespace: {
          uuid: namespacesTable.uuid,
          name: namespacesTable.name,
          description: namespacesTable.description,
          created_at: namespacesTable.created_at,
          updated_at: namespacesTable.updated_at,
          user_id: namespacesTable.user_id,
          tool_policy: namespacesTable.tool_policy,
        },
      })
      .from(endpointsTable)
      .innerJoin(
        namespacesTable,
        eq(endpointsTable.namespace_uuid, namespacesTable.uuid),
      )
      .orderBy(desc(endpointsTable.created_at));

    return endpointsData;
  }

  async findByUuid(uuid: string): Promise<DatabaseEndpoint | undefined> {
    const [endpoint] = await db
      .select({
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
      })
      .from(endpointsTable)
      .where(eq(endpointsTable.uuid, uuid));

    return endpoint;
  }

  async findByUuidWithNamespace(
    uuid: string,
  ): Promise<DatabaseEndpointWithNamespace | undefined> {
    const [endpointData] = await db
      .select({
        // Endpoint fields
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
        // Namespace fields
        namespace: {
          uuid: namespacesTable.uuid,
          name: namespacesTable.name,
          description: namespacesTable.description,
          created_at: namespacesTable.created_at,
          updated_at: namespacesTable.updated_at,
          user_id: namespacesTable.user_id,
          tool_policy: namespacesTable.tool_policy,
        },
      })
      .from(endpointsTable)
      .innerJoin(
        namespacesTable,
        eq(endpointsTable.namespace_uuid, namespacesTable.uuid),
      )
      .where(eq(endpointsTable.uuid, uuid));

    return endpointData;
  }

  async findByName(name: string): Promise<DatabaseEndpoint | undefined> {
    const [endpoint] = await db
      .select({
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
      })
      .from(endpointsTable)
      .where(eq(endpointsTable.name, name));

    return endpoint;
  }

  /**
   * Does this deployment have ANY OAuth-enabled endpoint?
   *
   * Backs the unscoped `/.well-known/oauth-*` discovery documents (upstream
   * issue #277): those carry no endpoint in their path, so the only honest
   * question they can answer is whether this gateway runs an OAuth
   * authorization server at all. A deployment where every endpoint is
   * API-key-only must not advertise one — Claude Code ≥ v2.1.85 does RFC 9728
   * discovery before connecting and abandons its configured bearer token the
   * moment it finds OAuth metadata.
   *
   * `limit(1)` and a single projected column because this runs on an
   * unauthenticated public route; `findAll()` would drag every row and every
   * column back for a boolean.
   */
  async hasOAuthEnabledEndpoint(): Promise<boolean> {
    const [row] = await db
      .select({ uuid: endpointsTable.uuid })
      .from(endpointsTable)
      .where(eq(endpointsTable.enable_oauth, true))
      .limit(1);

    return Boolean(row);
  }

  /**
   * How many endpoints still have a rate limit switched on from before the
   * gateway stopped enforcing one. Read once at start, to say so in the log.
   */
  async countWithStoredRateLimit(): Promise<number> {
    const [row] = await db
      .select({ endpoints: count() })
      .from(endpointsTable)
      .where(
        or(
          eq(endpointsTable.enable_max_rate, true),
          eq(endpointsTable.enable_client_max_rate, true),
        ),
      );

    return row?.endpoints ?? 0;
  }

  // Find endpoint by name within user scope (for uniqueness checks)
  async findByNameAndUserId(
    name: string,
    userId: string | null,
  ): Promise<DatabaseEndpoint | undefined> {
    const [endpoint] = await db
      .select({
        uuid: endpointsTable.uuid,
        name: endpointsTable.name,
        description: endpointsTable.description,
        namespace_uuid: endpointsTable.namespace_uuid,
        enable_api_key_auth: endpointsTable.enable_api_key_auth,
        require_scoped_api_key: endpointsTable.require_scoped_api_key,
        enable_oauth: endpointsTable.enable_oauth,
        use_query_param_auth: endpointsTable.use_query_param_auth,
        restricted: endpointsTable.restricted,
        created_at: endpointsTable.created_at,
        updated_at: endpointsTable.updated_at,
        user_id: endpointsTable.user_id,
      })
      .from(endpointsTable)
      .where(
        and(
          eq(endpointsTable.name, name),
          userId
            ? eq(endpointsTable.user_id, userId)
            : isNull(endpointsTable.user_id),
        ),
      )
      .limit(1);

    return endpoint;
  }

  async deleteByUuid(uuid: string): Promise<DatabaseEndpoint | undefined> {
    const [deletedEndpoint] = await db
      .delete(endpointsTable)
      .where(eq(endpointsTable.uuid, uuid))
      .returning();

    return deletedEndpoint;
  }

  async update(
    input: EndpointUpdateInput,
    executor?: DbExecutor,
  ): Promise<DatabaseEndpoint> {
    const [updatedEndpoint] = await (executor ?? db)
      .update(endpointsTable)
      .set({
        name: input.name,
        description: input.description,
        namespace_uuid: input.namespace_uuid,
        enable_api_key_auth: input.enable_api_key_auth,
        require_scoped_api_key: input.require_scoped_api_key,
        enable_oauth: input.enable_oauth,
        use_query_param_auth: input.use_query_param_auth,
        user_id: input.user_id,
        updated_at: new Date(),
      })
      .where(eq(endpointsTable.uuid, input.uuid))
      .returning();

    if (!updatedEndpoint) {
      throw new Error("Failed to update endpoint");
    }

    return updatedEndpoint;
  }
}

// Export the repository instance
export const endpointsRepository = new EndpointsRepository();
