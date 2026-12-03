import {
  CreateEndpointRequestSchema,
  CreateEndpointResponseSchema,
  DeleteEndpointResponseSchema,
  GetEndpointResponseSchema,
  ListEndpointsResponseSchema,
  UpdateEndpointRequestSchema,
  UpdateEndpointResponseSchema,
} from "@repo/zod-types";
import { z } from "zod";

import {
  adminProcedure,
  type AuditActor,
  auditActor,
  protectedProcedure,
  router,
} from "../../trpc";
import {
  type TopologyRemovalImplementations,
  topologyRemovalProcedures,
} from "./topology-removal";

// Define the endpoints router with procedure definitions
// The actual implementation will be provided by the backend
export const createEndpointsRouter = (
  // These are the implementation functions that the backend will provide
  implementations: {
    create: (
      input: z.infer<typeof CreateEndpointRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof CreateEndpointResponseSchema>>;
    list: (
      userId: string,
    ) => Promise<z.infer<typeof ListEndpointsResponseSchema>>;
    // Every endpoint regardless of owner; reached only through the
    // admin-gated `listAll` procedure below.
    listAll: () => Promise<z.infer<typeof ListEndpointsResponseSchema>>;
    get: (
      input: {
        uuid: string;
      },
      userId: string,
    ) => Promise<z.infer<typeof GetEndpointResponseSchema>>;
    delete: (
      input: {
        uuid: string;
      },
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof DeleteEndpointResponseSchema>>;
    update: (
      input: z.infer<typeof UpdateEndpointRequestSchema>,
      userId: string,
      actor: AuditActor,
    ) => Promise<z.infer<typeof UpdateEndpointResponseSchema>>;
  } & TopologyRemovalImplementations,
) => {
  return router({
    // Leaf-only removal by an admin or the operator key (see
    // ./topology-removal); the broad `delete` below stays human-only.
    ...topologyRemovalProcedures(implementations),

    // Protected: List all endpoints
    list: protectedProcedure
      .output(ListEndpointsResponseSchema)
      .query(async ({ ctx }) => {
        return await implementations.list(ctx.user.id);
      }),

    // Admin only: every endpoint, whoever owns it, each row carrying its
    // owner in `user_id` (null = public). Separate from `list` for the reason
    // given on `namespaces.listAll`: `list` keeps its public-plus-own result
    // for every caller, so a consumer matching rows by name never meets a
    // row it could not see before.
    listAll: adminProcedure
      .output(ListEndpointsResponseSchema)
      .query(async () => {
        return await implementations.listAll();
      }),

    // Protected: Get single endpoint by UUID
    get: protectedProcedure
      .input(z.object({ uuid: z.string().uuid() }))
      .output(GetEndpointResponseSchema)
      .query(async ({ input, ctx }) => {
        return await implementations.get(input, ctx.user.id);
      }),

    // Admin only: Create endpoint
    create: adminProcedure
      .input(CreateEndpointRequestSchema)
      .output(CreateEndpointResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.create(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: Delete endpoint
    delete: adminProcedure
      .input(z.object({ uuid: z.string().uuid() }))
      .output(DeleteEndpointResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.delete(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),

    // Admin only: Update endpoint
    update: adminProcedure
      .input(UpdateEndpointRequestSchema)
      .output(UpdateEndpointResponseSchema)
      .mutation(async ({ input, ctx }) => {
        return await implementations.update(
          input,
          ctx.user.id,
          auditActor(ctx),
        );
      }),
  });
};
