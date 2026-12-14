# Threat model for the umbrella branch of MetaMCP

This document covers the code in this repository on the `umbrella` branch. The threat model for any particular deployment of it is kept separately and is not part of this repository (see `SECURITY.md`). Where this file mentions a deployment, it means what the code itself assumes and documents.

## What this project is

MetaMCP is an aggregator and gateway for the Model Context Protocol (MCP). An administrator registers upstream MCP servers, groups them into namespaces, and publishes each namespace as one or more endpoints. MCP clients connect to an endpoint, authenticate, and see one merged tool list. Their tool calls are routed to the right upstream server and the results come back through the gateway.

The repository is a TypeScript pnpm workspace:

- `apps/backend`: the Express 5 gateway (port 12009). It serves the MCP endpoints, the OAuth 2.1 authorization server for MCP clients, the management API (tRPC), the better-auth sign-in routes, an admin-only proxy used by the Inspector page, and a Microsoft 365 per-user token broker. State is in PostgreSQL through Drizzle.
- `apps/frontend`: the Next.js management UI (port 12008). It proxies the backend's public paths through rewrites and enforces a nonce-based Content-Security-Policy in middleware.
- `packages/trpc` and `packages/zod-types`: the shared tRPC router definitions, role gates and request schemas.

The `umbrella` branch is a hardened downstream of `metatool-ai/metamcp` (`main`). It adds role-based access control, hashed API keys, an OAuth consent and client-approval flow, fail-closed defaults, an append-only audit log, rate limiting, SSRF and CORS policy, and other changes listed under "What the fork hardened".

## Actors and credentials

| Actor | How it authenticates | What it is meant to be able to do |
|---|---|---|
| Anonymous internet caller | Nothing | Reach the health check, the OAuth and well-known metadata documents, the sign-in routes, dynamic client registration (held for approval), and the 401 challenge on every protected route. Nothing else. |
| MCP client with an API key | `Authorization: Bearer` key or `X-API-Key` header, or a query parameter where an endpoint enables it | Use the endpoints its key is scoped to (one endpoint, or gateway-wide for older keys). The key's owner's access groups still apply on restricted endpoints. |
| MCP client with an OAuth token | Access token from this gateway's authorization server | Use endpoints that enable OAuth, as the signed-in user who consented. Tokens are not bound to one endpoint, so a restricted endpoint checks the user's access groups on every request. |
| Member | better-auth session | Sign in and use the procedures open to a non-administrator, on the resources visible to them (public ones and their own). Administrative writes, the Inspector proxy and the detailed health routes are refused. |
| Administrator | better-auth session with role `admin` | Everything: servers, namespaces, endpoints, keys, users, OAuth clients, audit log, the Inspector proxy. |
| Admin-plane API key | Bearer key marked `admin_plane`, scope `sync` or `operator` | The tRPC procedures of its scope only, acting with its owner's role, with change budgets, a reason on each write and an audit row. Used for automation. |
| Upstream MCP server | Chosen and configured by an administrator | Answer the requests the gateway sends it. Its output is untrusted data. |
| Child process | Started by the gateway for a stdio server, only when `ALLOW_STDIO_SERVERS=true` | Run the command an administrator stored. |

## Where untrusted input enters

Everything below is reachable from the network.

1. Routes that answer before any gateway session or MCP credential exists, or that run their own authentication: `GET /health`, `/.well-known/*`, `/oauth/authorize`, `/oauth/consent/*`, `/oauth/authorize/decision`, `/oauth/callback`, `/oauth/token`, `/oauth/introspect`, `/oauth/revoke`, `POST /oauth/register`, `/oauth/userinfo`, `/api/auth/*` (sign-in, callbacks, session reads; relayed to better-auth by `routers/auth-relay.ts`), and `/m365/*` (enrollment and callback). Bodies, headers, query strings and the `Origin` header are all attacker-controlled.
2. The MCP data plane: `/metamcp/:endpoint_name/mcp` (Streamable HTTP), `/sse` and `/message` (legacy SSE), and `/api/*` (an OpenAPI view of the same tools). The endpoint name in the path, the `Mcp-Session-Id` header, the JSON-RPC body and tool arguments are attacker-controlled before authentication succeeds, and tool arguments stay caller-controlled afterwards.
3. Authenticated management input: tRPC procedures under `/trpc` (session cookie, or an admin-plane bearer key), and the admin-gated `/mcp-proxy/*` routes, which accept a URL and transport settings for the Inspector. Server definitions an administrator stores (URL, command, arguments, environment, headers, bearer token, OpenAPI document) are later used to open outbound connections or start processes.
4. Upstream MCP server output: tool lists, tool descriptions and schemas, tool results, errors, notifications, progress messages, the `endpoint` event an SSE upstream advertises, redirects, and OAuth metadata. The gateway parses and forwards all of it.
5. Client metadata documents: when an operator allowlists them, the gateway fetches a document from a URL named by an anonymous client (`routers/oauth/cimd*.ts`).
6. Environment and configuration, as set by the operator: `example.env` documents the variables. Treat the process environment as trusted.

## Trust boundaries

1. Internet to gateway. Nothing is trusted until the route's own gate has run. Protected routes answer an unknown endpoint name, a missing credential and a wrong credential with the same challenge so that endpoint names cannot be enumerated.
2. MCP client to endpoint. A credential admits a caller to specific endpoints, not to the estate. Endpoint scoping of API keys, per-endpoint access groups (`restricted`), per-endpoint authentication switches, and the disabled-account check all apply per request.
3. Caller to caller. Pooled backend connections, sessions and tool results are shared infrastructure. One caller must never read another caller's session, results, per-user tokens or stored upstream credentials. A pooled session is bound to the credential that created it.
4. Member to administrator. The role comes from the user's database row, not from anything the client sends, and a disabled account is refused even while its session cookie is still valid. Administrative tRPC procedures, the Inspector proxy and the detailed health routes sit behind the admin check, which passes only on `role === "admin"`.
5. Gateway to upstream server. The gateway holds shared service credentials for upstream servers and forwards only what the design says it forwards. Upstream output is data, never instructions to the gateway.
6. Gateway to host. The gateway process holds the database credential, signing secrets and stored upstream credentials. Starting a child process is refused unless `ALLOW_STDIO_SERVERS=true`, and the command comes only from a stored server row, never from a request.
7. Application to database. The optional runtime role split (`METAMCP_RUNTIME_DB_PASSWORD`) keeps the audit tables append-only for the credential that serves requests.

## What the fork hardened

These are deliberate properties of the `umbrella` branch. A way around any of them is a finding, even when upstream never had the property.

- Role-based access control on the management API, the Inspector proxy, and detailed health output. A member is not meant to receive admin data.
- API keys are stored as a SHA-256 hash plus the last four characters, shown once, and redacted from every list, get and update response. Upstream credentials and OAuth tokens are redacted from API responses too.
- Stdio servers are refused to create, import, proxy or start unless `ALLOW_STDIO_SERVERS=true`. The proxy's spawn command is read from the stored row only.
- Outbound destination checks on the Inspector's remote transports (public addresses only, re-checked on redirects and on advertised SSE endpoints). The pooled data plane allows private ranges, because upstream servers usually sit on private networks, but refuses ranges that are never a legitimate backend, such as link-local metadata addresses.
- OAuth hardening: PKCE with S256 only, allowlisted redirect URIs, a consent screen with a signed request, single-use authorization codes with replay detection, refresh-token rotation in families, anonymous client registration held as `pending` until an administrator approves it and limited to loopback callbacks, input size caps, failure-bounded token endpoints, and RFC 7009 client matching on revocation.
- Fail-closed defaults: self-registration off, unauthenticated endpoints only with an explicit opt-in, no usable example credentials, a refusal to boot on the shipped placeholder signing key, and a refusal to boot in production on a shipped placeholder bootstrap password.
- Origin and CORS policy: credentialed CORS only for an allowlist, a deliberate policy per router, and an `Origin` check on the MCP routes (`MCP_ORIGIN_POLICY`, `audit` by default and `enforce` as an option).
- Rate limits and body limits on the failure paths: failed authentication, credential sign-in, client registration, and the tRPC surface.
- An append-only audit log for authentication and administrative events, a tool-call audit with caller binding, immutability windows enforced by database triggers, and an optional `NOSUPERUSER` runtime role.
- Per-endpoint access groups, so that "completed an OAuth flow" does not mean "can reach every endpoint".
- Per-user Microsoft 365 token custody: refresh tokens are sealed to the owning row, rotation is compare-and-swap, and a token is minted only for a tool call.
- Bare `id_token` sign-in through better-auth (no state, no PKCE) is refused in a request hook.

## Components that matter most

Rank by how directly an anonymous or low-privilege caller can reach them.

1. `apps/backend/src/routers/oauth/`: the authorization server, token endpoint, registration, consent, client metadata documents, userinfo.
2. `apps/backend/src/middleware/api-key-oauth.middleware.ts`, `lib/endpoint-access-control.ts`, `middleware/lookup-endpoint-middleware.ts`: how a request becomes an identity and an endpoint decision.
3. `apps/backend/src/routers/public-metamcp/` and `lib/metamcp/`: the data plane, session pool, tool routing, the OpenAPI bridge, caller binding, and the credentials forwarded to upstream servers.
4. `apps/backend/src/trpc/`, `packages/trpc/src/trpc.ts`, `lib/admin-plane-*.ts`: procedure gates, ownership checks, admin-plane scopes and budgets, redaction in serializers.
5. `apps/backend/src/routers/mcp-proxy/`, `lib/metamcp/url-guard.ts`, `lib/metamcp/stdio-policy.ts`, `lib/stdio-transport/`: process spawning and outbound connections.
6. `apps/backend/src/auth.ts`, `routers/auth-relay.ts`, `lib/bootstrap*`: sign-in, SSO, sign-up gating, bootstrap accounts.
7. `apps/backend/src/routers/m365.ts`, `lib/m365/`: the per-user token broker.
8. `apps/backend/src/db/`: migrations, repositories, raw SQL and constraints.

Less important, still in scope: `apps/frontend` (the UI, middleware and its CSP), logging and audit code, the container and compose files in this repository.

## How to exercise it

The image has PostgreSQL installed and stopped, with an empty migrated database `metamcp_test` that trusts local connections, plus the built output and every dependency. There is no network.

```
pg_ctlcluster "$(ls /usr/lib/postgresql)" main start
export DATABASE_URL=postgresql://itest@127.0.0.1:5432/metamcp_test
export TEST_DATABASE_URL="$DATABASE_URL"
pnpm -C apps/backend test               # unit suites; the Postgres-backed cases skip without TEST_DATABASE_URL
pnpm -C apps/backend test:integration   # the Postgres-backed suites
pnpm -C apps/frontend test
```

To run the gateway on port 12009, set `DATABASE_URL`, `APP_URL`, `NEXT_PUBLIC_APP_URL`, a random `BETTER_AUTH_SECRET`, an administrator through `BOOTSTRAP_USER_EMAIL`, `BOOTSTRAP_USER_PASSWORD` and `METAMCP_ADMIN_EMAIL` (the same address), then run `pnpm -C apps/backend start`. Sign in with `POST /api/auth/sign-in/email` and an `Origin` header equal to `APP_URL`. Variables are documented in `example.env`. Every hardening above has a test that pins it, so `apps/backend/src/**/*.test.ts` is the best map of intended behaviour, and a test that should fail after you change a guard is a useful signal. Credentials in tests, fixtures and `example.env` are placeholders.

## How we rate severity

Rate by who must act, what they need first, and what they gain.

Critical:
- A caller with no valid credential gains access that needs one: any bypass of endpoint authentication, OAuth consent, client approval, PKCE, redirect URI validation, or token and code checks; minting or forging tokens, keys, sessions or codes.
- Crossing an identity or tenancy boundary: one credential reaching an endpoint, namespace, session, tool result, per-user token or stored upstream credential that belongs to another caller or that its scope excludes.
- Remote code execution or command injection in the gateway process by anyone other than an administrator, or by an administrator when the stdio gate is closed (a bypass of `ALLOW_STDIO_SERVERS`, or a spawn command taken from request input).
- Disclosure of stored secrets (API keys, upstream bearer tokens, refresh tokens, token envelopes, signing secrets, password hashes) to an unauthorized party.
- SQL injection reachable without a credential.

High:
- A member or an endpoint-scoped credential escalating to administrator or to a wider scope, including a `sync` admin-plane key doing `operator` work.
- Server-side request forgery from a non-administrator, or from an administrator past the Inspector destination checks, that reaches internal services or cloud metadata with a working request.
- Stored or reflected XSS that runs script in an administrator's session, or a CSRF that changes state for an administrator.
- Defeating the audit guarantees (rewriting or deleting audit rows, suppressing the row for a sensitive action) by anyone other than a database owner.
- Cross-user data exposure through shared caches, pooled connections or logs.
- Unauthenticated memory or connection exhaustion that one request or a few requests can trigger and that does not recover.

Medium:
- Weaknesses in the administrator-only surface that exceed the administrator's intended power, for example reading a credential the UI is meant to redact, or acting without an audit row.
- Unauthenticated denial of service that needs sustained volume, and missing limits on an anonymous path.
- Information disclosure that helps an attacker but exposes no secret: endpoint or user enumeration, version and topology detail, internal error text.
- Logic errors in rate limiting, session lifetime or token expiry with a real but bounded effect.

Low:
- Hardening gaps with no demonstrated path to impact, missing defence in depth, and issues that need an already-privileged caller doing something they could do directly.
- Denial of service by an authenticated caller against their own quota or session.
- Verbose logging that records no secret.

Raise a rating when the issue is chained from an anonymous position, and lower it when a precondition is off by default. A finding that needs `ALLOW_UNAUTHENTICATED_ENDPOINTS=true` or `ALLOW_STDIO_SERVERS=true` to matter is at most medium unless it also bypasses the gate those switches provide.

## Not a vulnerability

- An administrator can register an upstream server, and with `ALLOW_STDIO_SERVERS=true` a stdio command, that runs code or reaches an internal address. That is the product. A finding must show someone other than an administrator doing it, or the gate being bypassed.
- Administrators can read and manage everything, including the audit log. Administrators cannot read API key values, which are hashed.
- The gateway forwards tool calls and results as the upstream server defines them. Prompt injection carried in an upstream server's tool descriptions or results is a property of MCP. Report it only if the gateway lets one upstream's output change routing, identity or authorization for another.
- A new sign-in or OAuth client that waits for administrator approval is working as designed.

## Out of scope

- Code paths present upstream but not on this branch (the `ai-dev` branch and later upstream work). Report those to `metatool-ai/metamcp`.
- Third-party dependencies. A version-only advisory is tracked by dependency tooling and is not needed here. Report a dependency problem when you can show that this code reaches the vulnerable function with attacker-controlled input.
- Deployment configuration that this repository does not ship: reverse proxies, TLS, firewalls, edge and tunnel settings, and secrets handling by the operator. The compose files, Dockerfiles and `example.env` in this repository are in scope.
- Client IP attribution reads a single edge-set header (`CF-Connecting-IP`), and the code documents that this is trustworthy only when the edge proxy is the sole way in. A caller who can reach the gateway directly can choose that value, which affects audit attribution and per-IP rate limit keys. Report this only if it lets a caller bypass authentication or authorization.
- Findings in tests, fixtures, documentation, the `docs` site content, and the scanner image itself (trust authentication on the local database, the `itest` role, a root shell).
- Findings that require physical access, a compromised host, or a compromised database owner.
