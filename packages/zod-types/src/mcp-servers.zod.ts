import { z } from "zod";

// zod 4 types z.enum(...).options as a plain string[] rather than the
// readonly literal tuple zod 3 produced. Drizzle's pgEnum needs a non-empty
// literal tuple ([string, ...string[]]) to infer its column as the literal
// union, so we keep the values as `as const` tuples and build both the zod
// enum and the drizzle pgEnum from the same single source of truth.
export const MCP_SERVER_TYPES = ["STDIO", "SSE", "STREAMABLE_HTTP"] as const;
export const MCP_SERVER_STATUSES = ["ACTIVE", "INACTIVE"] as const;
export const MCP_SERVER_ERROR_STATUSES = ["NONE", "ERROR"] as const;

export const McpServerTypeEnum = z.enum(MCP_SERVER_TYPES);
export const McpServerStatusEnum = z.enum(MCP_SERVER_STATUSES);

export type McpServerType = z.infer<typeof McpServerTypeEnum>;

// The one connection type the gateway opens to a tool server. STDIO and SSE
// stay in MCP_SERVER_TYPES because the database enum has them, and a row an
// older version stored with one must still be readable, renamed and deleted.
export const SUPPORTED_MCP_SERVER_TYPE = "STREAMABLE_HTTP" as const;

export const isSupportedMcpServerType = (
  type: string,
): type is typeof SUPPORTED_MCP_SERVER_TYPE =>
  type === SUPPORTED_MCP_SERVER_TYPE;

export const UNSUPPORTED_MCP_SERVER_TYPE_MESSAGE =
  "This gateway connects to tool servers over Streamable HTTP only; STDIO and SSE servers are no longer supported.";

// The type an import entry stands for: case-insensitive, with the spellings
// client config files use. An unknown one is returned as written, so the
// refusal can name it.
const importedServerType = (
  type: string | undefined,
  command: string | undefined,
): string => {
  const upper = type?.toUpperCase();
  if (!upper) return command ? "STDIO" : SUPPORTED_MCP_SERVER_TYPE;
  if (upper === "STD") return "STDIO";
  if (upper === "STREAMABLEHTTP" || upper === "HTTP") {
    return SUPPORTED_MCP_SERVER_TYPE;
  }
  return upper;
};

const isValidUrl = (url: string | undefined): boolean => {
  if (!url || url.trim() === "") {
    return false;
  }
  try {
    new URL(url);
    return true;
  } catch {
    return false;
  }
};

// Define the form schema (includes UI-specific fields)
export const createServerFormSchema = z
  .object({
    name: z
      .string()
      .min(1, "validation:serverName.required")
      .regex(/^[a-zA-Z0-9_-]+$/, "validation:serverName.invalidCharacters")
      .refine(
        (value) => !/_{2,}/.test(value),
        "validation:serverName.consecutiveUnderscores",
      ),
    description: z.string().optional(),
    url: z.string().optional(),
    bearerToken: z.string().optional(),
    headers: z.string().optional(),
    user_id: z.string().nullable().optional(),
  })
  .refine((data) => isValidUrl(data.url), {
    message: "validation:url.required",
    path: ["url"],
  });

export type CreateServerFormData = z.infer<typeof createServerFormSchema>;

// Form schema for editing servers
export const EditServerFormSchema = z
  .object({
    name: z
      .string()
      .min(1, "validation:serverName.required")
      .regex(/^[a-zA-Z0-9_-]+$/, "validation:serverName.invalidCharacters")
      .refine(
        (value) => !/_{2,}/.test(value),
        "validation:serverName.consecutiveUnderscores",
      ),
    description: z.string().optional(),
    url: z.string().optional(),
    bearerToken: z.string().optional(),
    // Remove the stored bearer token on save. Needed when the URL changes
    // and the server should have no token at the new address.
    clearBearerToken: z.boolean().optional(),
    headers: z.string().optional(),
    user_id: z.string().nullable().optional(),
  })
  .refine((data) => isValidUrl(data.url), {
    message: "validation:url.required",
    path: ["url"],
  });

export type EditServerFormData = z.infer<typeof EditServerFormSchema>;

export const CreateMcpServerRequestSchema = z
  .object({
    name: z
      .string()
      .min(1, "Name is required")
      .regex(
        /^[a-zA-Z0-9_-]+$/,
        "Server name must only contain letters, numbers, underscores, and hyphens",
      )
      .refine(
        (value) => !/_{2,}/.test(value),
        "Server name cannot contain consecutive underscores",
      ),
    description: z.string().optional(),
    // Only the supported type is stored. The other two parse so the backend
    // can refuse them with a readable message instead of a schema error.
    type: McpServerTypeEnum.default(SUPPORTED_MCP_SERVER_TYPE),
    url: z.string().optional(),
    bearerToken: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    user_id: z.string().nullable().optional(),
  })
  .refine(
    (data) => !isSupportedMcpServerType(data.type) || isValidUrl(data.url),
    { message: "URL is required and must be valid", path: ["url"] },
  );

export const McpServerSchema = z.object({
  uuid: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  type: McpServerTypeEnum,
  url: z.string().nullable(),
  created_at: z.string(),
  bearerToken: z.string().nullable(),
  headers: z.record(z.string(), z.string()),
  user_id: z.string().nullable(),
  // The servers list only: when this server's most recent connect failed. An
  // indicator that gates nothing. Held in the gateway's memory, so a restart
  // clears it. `reason` is a short scrubbed text, null for a caller who is not
  // shown connection detail (see McpServersSerializer).
  last_connect_failure: z
    .object({ at: z.string(), reason: z.string().nullable() })
    .optional(),
});

export const CreateMcpServerResponseSchema = z.object({
  success: z.boolean(),
  data: McpServerSchema.optional(),
  message: z.string().optional(),
});

export const ListMcpServersResponseSchema = z.object({
  success: z.boolean(),
  data: z.array(McpServerSchema),
  message: z.string().optional(),
});

export const GetMcpServerResponseSchema = z.object({
  success: z.boolean(),
  data: McpServerSchema.optional(),
  message: z.string().optional(),
});

// Bulk import schemas
export const BulkImportMcpServerSchema = z
  .object({
    // Read only to recognise a stdio entry that names no type, the usual shape
    // in an MCP client's config file, so the import can refuse it by name.
    command: z.string().optional(),
    url: z.string().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    description: z.string().optional(),
    type: z.string().optional(),
  })
  .transform(({ command, type, ...entry }) => ({
    ...entry,
    type: importedServerType(type, command),
  }))
  .refine(
    (data) => !isSupportedMcpServerType(data.type) || isValidUrl(data.url),
    { message: "URL is required and must be valid", path: ["url"] },
  );

export const BulkImportMcpServersRequestSchema = z.object({
  mcpServers: z.record(z.string(), BulkImportMcpServerSchema),
});

export const BulkImportMcpServersResponseSchema = z.object({
  success: z.boolean(),
  imported: z.number(),
  errors: z.array(z.string()).optional(),
  message: z.string().optional(),
});

// MCP Server types
export type CreateMcpServerRequest = z.infer<
  typeof CreateMcpServerRequestSchema
>;
export type McpServer = z.infer<typeof McpServerSchema>;
export type CreateMcpServerResponse = z.infer<
  typeof CreateMcpServerResponseSchema
>;
export type ListMcpServersResponse = z.infer<
  typeof ListMcpServersResponseSchema
>;
export type GetMcpServerResponse = z.infer<typeof GetMcpServerResponseSchema>;
export type BulkImportMcpServer = z.infer<typeof BulkImportMcpServerSchema>;
export type BulkImportMcpServersRequest = z.infer<
  typeof BulkImportMcpServersRequestSchema
>;
export type BulkImportMcpServersResponse = z.infer<
  typeof BulkImportMcpServersResponseSchema
>;

export const DeleteMcpServerRequestSchema = z.object({
  uuid: z.string().uuid(),
});

export const DeleteMcpServerResponseSchema = z.object({
  success: z.boolean(),
  message: z.string().optional(),
  error: z.string().optional(),
});

export const UpdateMcpServerRequestSchema = z
  .object({
    uuid: z.string().uuid(),
    name: z
      .string()
      .min(1, "Name is required")
      .regex(
        /^[a-zA-Z0-9_-]+$/,
        "Server name must only contain letters, numbers, underscores, and hyphens",
      )
      .refine(
        (value) => !/_{2,}/.test(value),
        "Server name cannot contain consecutive underscores",
      ),
    description: z.string().optional(),
    // Only the supported type is stored. The other two parse so the backend
    // can refuse them with a readable message instead of a schema error.
    type: McpServerTypeEnum.default(SUPPORTED_MCP_SERVER_TYPE),
    url: z.string().optional(),
    // A non-empty value replaces the stored bearer token; blank or omitted
    // keeps it, unless the update changes the URL (then the update must
    // replace or clear it, see mcp-servers.repo.ts planServerUpdate).
    bearerToken: z.string().optional(),
    // Remove the stored bearer token. Not together with a new bearerToken.
    clearBearerToken: z.boolean().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    user_id: z.string().nullable().optional(),
    // The marker of the metadata-only variant below. Declared here as a key
    // that may never be present, so a request carrying it is judged by the
    // strict variant alone: this schema drops unknown keys, and without the
    // declaration a metadata-only request that also names a connection field
    // would parse as a full update with the marker silently stripped.
    metadata_only: z.never().optional(),
  })
  .refine((data) => !(data.clearBearerToken === true && data.bearerToken), {
    message:
      "clearBearerToken and a new bearerToken cannot be sent in the same update",
    path: ["clearBearerToken"],
  })
  .refine(
    (data) => !isSupportedMcpServerType(data.type) || isValidUrl(data.url),
    { message: "URL is required and must be valid", path: ["url"] },
  );

export const UpdateMcpServerResponseSchema = z.object({
  success: z.boolean(),
  data: McpServerSchema.optional(),
  message: z.string().optional(),
  error: z.string().optional(),
});

/**
 * The metadata-only variant of `mcpServers.update`: a rename and/or a new
 * description, and nothing else. It exists so a caller that is not allowed to
 * set a server's connection (and is never shown the stored one) can still
 * rename a server without resending its URL: the full variant above requires
 * it.
 *
 * Strict on purpose: any other key (a connection field, an owner, an unknown
 * name) rejects the whole request, it is never dropped. `reason` and `run_id`
 * are the change-context fields the procedure base reads from the raw input
 * (see @repo/trpc `changeContextOf`); they are listed so a strict parse
 * accepts them, and are validated there.
 */
export const UpdateMcpServerMetadataRequestSchema = z
  .strictObject({
    uuid: z.string().uuid(),
    metadata_only: z.literal(true),
    name: z
      .string()
      .min(1, "Name is required")
      .regex(
        /^[a-zA-Z0-9_-]+$/,
        "Server name must only contain letters, numbers, underscores, and hyphens",
      )
      .refine(
        (value) => !/_{2,}/.test(value),
        "Server name cannot contain consecutive underscores",
      )
      .optional(),
    description: z.string().optional(),
    reason: z.string().nullish(),
    run_id: z.string().nullish(),
  })
  .refine((data) => data.name !== undefined || data.description !== undefined, {
    message: "A metadata-only update must carry a name or a description",
    path: ["name"],
  });

/**
 * What `mcpServers.update` accepts: the metadata-only variant, or the full
 * variant it has always taken. The two cannot be confused (the full variant
 * refuses the `metadata_only` key, the other requires it).
 */
export const UpdateMcpServerAnyRequestSchema = z.union([
  UpdateMcpServerMetadataRequestSchema,
  UpdateMcpServerRequestSchema,
]);

export type DeleteMcpServerRequest = z.infer<
  typeof DeleteMcpServerRequestSchema
>;

export type DeleteMcpServerResponse = z.infer<
  typeof DeleteMcpServerResponseSchema
>;

export type UpdateMcpServerRequest = z.infer<
  typeof UpdateMcpServerRequestSchema
>;
export type UpdateMcpServerMetadataRequest = z.infer<
  typeof UpdateMcpServerMetadataRequestSchema
>;
export type UpdateMcpServerAnyRequest = z.infer<
  typeof UpdateMcpServerAnyRequestSchema
>;

export type UpdateMcpServerResponse = z.infer<
  typeof UpdateMcpServerResponseSchema
>;

// Reconnect: force-drop the gateway's pooled upstream connection(s) for a
// server so every downstream consumer re-lists its tools on the next request.
// The full cascade (active + idle slots) is what busts a warm pooled
// connection still serving its connect-time tool list after an upstream
// rename/add — the update path's idle-only refresh cannot.
export const ReconnectMcpServerRequestSchema = z.object({
  uuid: z.string().uuid(),
});

export const ReconnectMcpServerResponseSchema = z.object({
  success: z.boolean(),
  message: z.string().optional(),
  error: z.string().optional(),
});

export type ReconnectMcpServerRequest = z.infer<
  typeof ReconnectMcpServerRequestSchema
>;

export type ReconnectMcpServerResponse = z.infer<
  typeof ReconnectMcpServerResponseSchema
>;

// Repository-specific schemas
export const McpServerCreateInputSchema = z.object({
  name: z
    .string()
    .regex(
      /^[a-zA-Z0-9_-]+$/,
      "Server name must only contain letters, numbers, underscores, and hyphens",
    )
    .refine(
      (value) => !/_{2,}/.test(value),
      "Server name cannot contain consecutive underscores",
    ),
  description: z.string().nullable().optional(),
  type: McpServerTypeEnum,
  url: z.string().nullable().optional(),
  bearerToken: z.string().nullable().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  user_id: z.string().nullable().optional(),
});

export const McpServerUpdateInputSchema = z.object({
  uuid: z.string(),
  name: z
    .string()
    .regex(
      /^[a-zA-Z0-9_-]+$/,
      "Server name must only contain letters, numbers, underscores, and hyphens",
    )
    .refine(
      (value) => !/_{2,}/.test(value),
      "Server name cannot contain consecutive underscores",
    )
    .optional(),
  description: z.string().nullable().optional(),
  type: McpServerTypeEnum.optional(),
  url: z.string().nullable().optional(),
  bearerToken: z.string().nullable().optional(),
  clearBearerToken: z.boolean().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  user_id: z.string().nullable().optional(),
});

export type McpServerCreateInput = z.infer<typeof McpServerCreateInputSchema>;
export type McpServerUpdateInput = z.infer<typeof McpServerUpdateInputSchema>;

// Database-specific schemas (raw database results with Date objects)
export const DatabaseMcpServerSchema = z.object({
  uuid: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  type: McpServerTypeEnum,
  url: z.string().nullable(),
  created_at: z.date(),
  bearerToken: z.string().nullable(),
  headers: z.record(z.string(), z.string()),
  user_id: z.string().nullable(),
});

export type DatabaseMcpServer = z.infer<typeof DatabaseMcpServerSchema>;
