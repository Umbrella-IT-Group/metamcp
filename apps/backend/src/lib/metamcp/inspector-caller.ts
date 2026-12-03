import type express from "express";

import type { AuditAttributedRequest } from "@/lib/audit/audit-emitter";

import { resolveCallerContext } from "./caller-context";
import type { CallerContext } from "./caller-context-store";

// The Inspector's two proxy routers (`routers/mcp-proxy/metamcp.ts`, the
// namespace Inspector, and `routers/mcp-proxy/server.ts`, the direct-to-one-
// server Inspector) attribute their tool calls through this one function, so
// both write the same `session` caller binding. It lives here, not in either
// router, so neither imports the other's module graph.

/**
 * The session user, as `betterAuthMcpMiddleware` leaves it on the request —
 * same shape `requireAdminMcpMiddleware` and `mcp-proxy/server.ts` read.
 */
type SessionUser = { id?: string; role?: string; email?: unknown };

/**
 * Caller binding for tool calls driven from the Inspector (migration 0030).
 *
 * Every route here is admin-session-gated by the parent router, so the actor
 * is a better-auth user rather than a credential: there is no api-key uuid and
 * no OAuth token to record. Without this the tool calls an admin makes while
 * testing a namespace wrote fully un-attributed audit rows, which read exactly
 * like rows from a path that lost its identity plumbing.
 *
 * `auth_method` is therefore a THIRD value, `session`, and it is the
 * discriminator for this traffic — which is why no `clientName` label is
 * invented here. That column means "the resolved consumer identity"
 * (api-key name / OAuth user email) and there is no consumer on this surface.
 * `callerIp` / `requestId` still come from `auditContextMiddleware`, which is
 * mounted app-wide ahead of every router.
 *
 * `email` is the signed-in admin's own account email, read with the session
 * on this request, for the verified caller header (`verified-caller.ts`
 * names this credential `session`). It is taken only alongside the same
 * user's id: a session that yields no id yields no email either.
 */
export function inspectorCaller(req: express.Request): CallerContext {
  const user = (req as express.Request & { user?: SessionUser }).user;
  const email =
    typeof user?.id === "string" &&
    user.id !== "" &&
    typeof user.email === "string" &&
    user.email !== ""
      ? user.email
      : undefined;
  return {
    ...resolveCallerContext(req as AuditAttributedRequest),
    authMethod: "session",
    userId: user?.id,
    email,
  };
}
