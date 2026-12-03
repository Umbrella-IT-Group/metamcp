import {
  CreateNamespaceRequestSchema,
  CreateNamespaceResponseSchema,
  DeleteNamespaceResponseSchema,
  GetNamespaceResponseSchema,
  GetNamespaceToolsRequestSchema,
  GetNamespaceToolsResponseSchema,
  ListNamespacesResponseSchema,
  RefreshNamespaceToolsRequestSchema,
  RefreshNamespaceToolsResponseSchema,
  SetNamespaceToolPolicyRequestSchema,
  SetNamespaceToolPolicyResponseSchema,
  UpdateNamespaceRequestSchema,
  UpdateNamespaceResponseSchema,
  UpdateNamespaceServerStatusRequestSchema,
  UpdateNamespaceServerStatusResponseSchema,
  UpdateNamespaceToolOverridesRequestSchema,
  UpdateNamespaceToolOverridesResponseSchema,
  UpdateNamespaceToolStatusRequestSchema,
  UpdateNamespaceToolStatusResponseSchema,
} from "@repo/zod-types";
import { z } from "zod";

import {
  adminProcedure,
  type AuditActor,
  auditActor,
  protectedProcedure,
  router,
  type ServerDetailLevel,
  serverDetailLevelOf,
} from "../../trpc";
import {
  type TopologyRemovalImplementations,
  topologyRemovalProcedures,
} from "./topology-removal";

// Define the namespaces router with procedure definitions
// The actual implementation will be provided by the backend
export const createNamespacesRouter = (
  // These are the implementation functions that the backend will provide
  implementations: {
    create: (
      input: z.infer<typeof CreateNamespaceRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof CreateNamespaceResponseSchema>>;
    list: (
      userId: string,
    ) => Promise<z.infer<typeof ListNamespacesResponseSchema>>;
    // Every namespace regardless of owner; reached only through the
    // admin-gated `listAll` procedure below.
    listAll: () => Promise<z.infer<typeof ListNamespacesResponseSchema>>;
    // `detail`: the namespace response embeds server objects, so it carries
    // the same connection redaction contract as the mcpServers router, decided
    // the same way (`serverDetailLevelOf`, from the verified request context)
    // and required.
    get: (
      input: {
        uuid: string;
      },
      userId: string,
      detail: ServerDetailLevel,
    ) => Promise<z.infer<typeof GetNamespaceResponseSchema>>;
    getTools: (
      input: z.infer<typeof GetNamespaceToolsRequestSchema>,
      userId: string,
    ) => Promise<z.infer<typeof GetNamespaceToolsResponseSchema>>;
    delete: (
      input: {
        uuid: string;
      },
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof DeleteNamespaceResponseSchema>>;
    update: (
      input: z.infer<typeof UpdateNamespaceRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof UpdateNamespaceResponseSchema>>;
    updateServerStatus: (
      input: z.infer<typeof UpdateNamespaceServerStatusRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof UpdateNamespaceServerStatusResponseSchema>>;
    updateToolStatus: (
      input: z.infer<typeof UpdateNamespaceToolStatusRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof UpdateNamespaceToolStatusResponseSchema>>;
    updateToolOverrides: (
      input: z.infer<typeof UpdateNamespaceToolOverridesRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof UpdateNamespaceToolOverridesResponseSchema>>;
    setToolPolicy: (
      input: z.infer<typeof SetNamespaceToolPolicyRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof SetNamespaceToolPolicyResponseSchema>>;
    // `isAdmin` decides whether a PUBLIC (unowned) namespace may be
    // refreshed, for the reason spelled out at the procedure below. Threaded
    // from `ctx.user.role` at the call site, like `get`'s flag above.
    refreshTools: (
      input: z.infer<typeof RefreshNamespaceToolsRequestSchema>,
      userId: string,
      isAdmin: boolean,
      actor: AuditActor,
    ) => Promise<z.infer<typeof RefreshNamespaceToolsResponseSchema>>;
  } & TopologyRemovalImplementations,
) => {
  return router({
    // Leaf-only removal by an admin or the operator key (see
    // ./topology-removal); the broad `delete` below stays human-only.
    ...topologyRemovalProcedures(implementations),

    // Protected: List all namespaces
    list: protectedProcedure
      .output(ListNamespacesResponseSchema)
      .query(async ({ ctx }) => {
        return await implementations.list(ctx.user.id);
      }),

    // Admin only: every namespace, whoever owns it, each row carrying its
    // owner in `user_id` (null = public). A separate procedure rather than an
    // admin branch inside `list`, because `list` has consumers that match rows
    // by NAME (the platform's config sync does so over `mcpServers.list`), and
    // a row owned by someone else appearing in their results under a familiar
    // name could be matched and overwritten. `list` keeps its public-plus-own
    // semantics for everyone, admins included.
    listAll: adminProcedure
      .output(ListNamespacesResponseSchema)
      .query(async () => {
        return await implementations.listAll();
      }),

    // Protected: Get single namespace by UUID
    get: protectedProcedure
      .input(z.object({ uuid: z.string().uuid() }))
      .output(GetNamespaceResponseSchema)
      .query(async ({ input, ctx }) => {
        return await implementations.get(
          input,
          ctx.user.id,
          serverDetailLevelOf(ctx),
        );
      }),

    // Protected: Get tools for namespace from mapping table
    getTools: protectedProcedure
      .input(GetNamespaceToolsRequestSchema)
      .output(GetNamespaceToolsResponseSchema)
      .query(async ({ input, ctx }) => {
        return await implementations.getTools(input, ctx.user.id);
      }),

    // Admin only: Create namespace
    create: adminProcedure
      .input(CreateNamespaceRequestSchema)
      .output(CreateNamespaceResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.create(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: Delete namespace
    delete: adminProcedure
      .input(z.object({ uuid: z.string().uuid() }))
      .output(DeleteNamespaceResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.delete(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: Update namespace
    update: adminProcedure
      .input(UpdateNamespaceRequestSchema)
      .output(UpdateNamespaceResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.update(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: Update server status within namespace. This is namespace
    // CURATION — it changes which servers' tools an agent sees through the
    // namespace, the same "destructive update" class as create/update/delete
    // above, so it gets the same gate.
    updateServerStatus: adminProcedure
      .input(UpdateNamespaceServerStatusRequestSchema)
      .output(UpdateNamespaceServerStatusResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.updateServerStatus(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: Update tool status within namespace. Curation, same
    // reasoning as updateServerStatus.
    updateToolStatus: adminProcedure
      .input(UpdateNamespaceToolStatusRequestSchema)
      .output(UpdateNamespaceToolStatusResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.updateToolStatus(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: Update tool overrides within namespace. Curation, same
    // reasoning as updateServerStatus.
    updateToolOverrides: adminProcedure
      .input(UpdateNamespaceToolOverridesRequestSchema)
      .output(UpdateNamespaceToolOverridesResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.updateToolOverrides(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: switch the namespace between `allow_all` (a tool with no
    // mapping row is served) and `allowlist` (only ACTIVE rows are served).
    // Curation, and the widest form of it: one flip hides or exposes every
    // tool in the namespace that has no row, so it gets the same gate as
    // updateToolStatus and its own audit event (`namespace.tool_policy`).
    setToolPolicy: adminProcedure
      .input(SetNamespaceToolPolicyRequestSchema)
      .output(SetNamespaceToolPolicyResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.setToolPolicy(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Protected (deliberate) at the PROCEDURE level so a non-admin owner can
    // still refresh a namespace they own — but the "not a config mutation"
    // half of the old note here was wrong, and the impl now enforces the
    // correction. The tools in the input are caller-supplied, and the impl
    // upserts their description and inputSchema into the shared `tools`
    // catalog and writes ACTIVE namespace tool mappings from them, so a
    // caller who can reach it for a namespace can rewrite what downstream
    // MCP clients are told a tool does and re-activate mappings that
    // `updateToolStatus` (adminProcedure) had switched off. On a PUBLIC
    // namespace the impl's ownership test is vacuous, so the role is what
    // has to decide it — threaded below, same shape as `reconnect` on the
    // mcpServers router.
    refreshTools: protectedProcedure
      .input(RefreshNamespaceToolsRequestSchema)
      .output(RefreshNamespaceToolsResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.refreshTools(
          input,
          ctx.user.id,
          ctx.user.role === "admin",
          auditActor(ctx),
        );
      }),
  });
};
