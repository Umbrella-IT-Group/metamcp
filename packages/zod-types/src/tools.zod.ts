import { z } from "zod";

// Define tool-specific status enum
export const ToolStatusEnum = z.enum(["ACTIVE", "INACTIVE"]);

// Tool schema
export const ToolSchema = z.object({
  uuid: z.string().uuid(),
  name: z.string(),
  title: z.string().nullable().optional(),
  description: z.string().nullable(),
  toolSchema: z.object({
    type: z.literal("object"),
    properties: z.record(z.string(), z.any()).optional(),
    required: z.array(z.string()).optional(),
  }),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime(),
  mcp_server_uuid: z.string().uuid(),
});

export type Tool = z.infer<typeof ToolSchema>;

// Get tools by MCP server UUID
export const GetToolsByMcpServerUuidRequestSchema = z.object({
  mcpServerUuid: z.string().uuid(),
});

export const GetToolsByMcpServerUuidResponseSchema = z.object({
  success: z.boolean(),
  data: z.array(ToolSchema),
  message: z.string().optional(),
});

// Save tools to database
export const CreateToolRequestSchema = z.object({
  mcpServerUuid: z.string().uuid(),
  tools: z.array(
    z.object({
      name: z.string(),
      description: z.string().optional(),
      inputSchema: z.object({
        type: z.literal("object").optional(),
        properties: z.record(z.string(), z.any()).optional(),
        required: z.array(z.string()).optional(),
      }),
    }),
  ),
});

export const CreateToolResponseSchema = z.object({
  success: z.boolean(),
  count: z.number(),
  message: z.string().optional(),
  error: z.string().optional(),
});

export const ToolUpsertInputSchema = z.object({
  tools: z.array(
    z.object({
      name: z.string(),
      description: z.string().nullable().optional(),
      inputSchema: z
        .object({
          properties: z.record(z.string(), z.any()).optional(),
          required: z.array(z.string()).optional(),
        })
        .optional(),
    }),
  ),
  mcpServerUuid: z.string(),
});

export type ToolUpsertInput = z.infer<typeof ToolUpsertInputSchema>;

// Database-specific schemas (raw database results with Date objects)
export const DatabaseToolSchema = z.object({
  uuid: z.string(),
  name: z.string(),
  title: z.string().nullable().optional(),
  description: z.string().nullable(),
  toolSchema: z.object({
    type: z.literal("object"),
    properties: z.record(z.string(), z.any()).optional(),
    required: z.array(z.string()).optional(),
  }),
  created_at: z.date(),
  updated_at: z.date(),
  mcp_server_uuid: z.string(),
});

export type DatabaseTool = z.infer<typeof DatabaseToolSchema>;
