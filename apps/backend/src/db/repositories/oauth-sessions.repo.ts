import {
  DatabaseOAuthSession,
  OAuthSessionCreateInput,
  OAuthSessionUpdateInput,
} from "@repo/zod-types";
import { and, eq, sql } from "drizzle-orm";

import { db } from "../index";
import { oauthSessionsTable } from "../schema";
import type { DbExecutor } from "./db-executor";

export class OAuthSessionsRepository {
  async findByMcpServerUuid(
    mcpServerUuid: string,
  ): Promise<DatabaseOAuthSession | undefined> {
    const [session] = await db
      .select()
      .from(oauthSessionsTable)
      .where(eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid))
      .limit(1);

    return session;
  }

  async create(input: OAuthSessionCreateInput): Promise<DatabaseOAuthSession> {
    const [createdSession] = await db
      .insert(oauthSessionsTable)
      .values({
        mcp_server_uuid: input.mcp_server_uuid,
        ...(input.client_information && {
          client_information: input.client_information,
        }),
        ...(input.tokens && { tokens: input.tokens }),
        ...(input.code_verifier && { code_verifier: input.code_verifier }),
      })
      .returning();

    return createdSession;
  }

  async update(
    input: OAuthSessionUpdateInput,
  ): Promise<DatabaseOAuthSession | undefined> {
    const [updatedSession] = await db
      .update(oauthSessionsTable)
      .set({
        ...(input.client_information && {
          client_information: input.client_information,
        }),
        ...(input.tokens && { tokens: input.tokens }),
        ...(input.code_verifier && { code_verifier: input.code_verifier }),
        updated_at: sql`NOW()`,
      })
      .where(eq(oauthSessionsTable.mcp_server_uuid, input.mcp_server_uuid))
      .returning();

    return updatedSession;
  }

  async upsert(input: OAuthSessionUpdateInput): Promise<DatabaseOAuthSession> {
    // Check if session exists
    const existingSession = await this.findByMcpServerUuid(
      input.mcp_server_uuid,
    );

    if (existingSession) {
      // Update existing session
      const updatedSession = await this.update(input);
      if (!updatedSession) {
        throw new Error("Failed to update OAuth session");
      }
      return updatedSession;
    } else {
      // Create new session
      return await this.create(input);
    }
  }

  /**
   * Replace a session's tokens only if the row is still the one a server-side
   * refresh read: same row id (a session deleted and recreated has a new one),
   * the same access and refresh tokens (a re-authorization from the Inspector,
   * or another refresh, replaced them) and the same `client_information` (the
   * Inspector registers a client, and writes it, before it has tokens for it;
   * a new registration means the tokens about to land belong to another
   * client). Compare-and-swap, so a refresh that finishes late never
   * overwrites newer credentials. Returns whether the row was written.
   *
   * `client_information` is compared as jsonb (`IS NOT DISTINCT FROM`, so a
   * NULL read matches NULL): jsonb equality ignores key order and whitespace,
   * so the value read and serialised back compares equal. `updated_at` is not
   * used: the column keeps microseconds and a JavaScript Date only
   * milliseconds, so the value read could never match.
   */
  async replaceTokensIfUnchanged(input: {
    sessionUuid: string;
    mcpServerUuid: string;
    expectedAccessToken: string;
    expectedRefreshToken: string;
    expectedClientInformation: unknown;
    tokens: NonNullable<OAuthSessionUpdateInput["tokens"]>;
  }): Promise<boolean> {
    const expectedClient =
      input.expectedClientInformation == null
        ? null
        : JSON.stringify(input.expectedClientInformation);
    const updated = await db
      .update(oauthSessionsTable)
      .set({ tokens: input.tokens, updated_at: sql`NOW()` })
      .where(
        and(
          eq(oauthSessionsTable.uuid, input.sessionUuid),
          eq(oauthSessionsTable.mcp_server_uuid, input.mcpServerUuid),
          sql`${oauthSessionsTable.tokens}->>'access_token' = ${input.expectedAccessToken}`,
          sql`${oauthSessionsTable.tokens}->>'refresh_token' = ${input.expectedRefreshToken}`,
          sql`${oauthSessionsTable.client_information} IS NOT DISTINCT FROM ${expectedClient}::jsonb`,
        ),
      )
      .returning({ uuid: oauthSessionsTable.uuid });
    return updated.length > 0;
  }

  /**
   * Delete a server's stored upstream OAuth session. `executor` is the
   * caller's transaction when it holds one (a server update clears the session
   * in the transaction that moves the server, under the server row's lock);
   * omitted, the pool is used.
   */
  async deleteByMcpServerUuid(
    mcpServerUuid: string,
    executor?: DbExecutor,
  ): Promise<DatabaseOAuthSession | undefined> {
    const [deletedSession] = await (executor ?? db)
      .delete(oauthSessionsTable)
      .where(eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid))
      .returning();

    return deletedSession;
  }
}

export const oauthSessionsRepository = new OAuthSessionsRepository();
