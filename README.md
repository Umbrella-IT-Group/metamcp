# MetaMCP — Umbrella IT Group fork

> **A maintained downstream fork of [`metatool-ai/metamcp`](https://github.com/metatool-ai/metamcp).**
> Upstream went effectively unmaintained from **2026-02-08 through mid-June 2026**. During that window we carried the community's open PRs plus our own reliability and security-hardening fixes on top of upstream, on the [`umbrella`](https://github.com/Umbrella-IT-Group/metamcp/tree/umbrella) branch — the default and deployable line of this repo. `main` mirrors upstream. MIT-licensed; upstream copyright preserved. Full change record: [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md).

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![GHCR](https://img.shields.io/badge/GHCR-umbrella--it--group%2Fmetamcp-green.svg?style=flat-square&logo=github)](https://github.com/Umbrella-IT-Group/metamcp/pkgs/container/metamcp)
[![Upstream](https://img.shields.io/badge/upstream-metatool--ai%2Fmetamcp-blue.svg?style=flat-square&logo=github)](https://github.com/metatool-ai/metamcp)

</div>

**MetaMCP** is an MCP proxy that dynamically aggregates multiple MCP servers into a single unified MCP server and applies middleware. Because MetaMCP is itself an MCP server, it plugs into **any** MCP client. This fork keeps that product intact and concentrates on making it hold up as a long-running, self-hosted gateway.

![MetaMCP Diagram](metamcp.svg)

---

## Contents

- [Why this fork exists](#why-this-fork-exists)
- [Stability](#stability)
- [What we focus on](#what-we-focus-on)
- [What we added over upstream](#what-we-added-over-upstream)
- [Security](#security)
- [Where we diverged from upstream](#where-we-diverged-from-upstream)
- [Branch model](#branch-model)
- [Relationship to upstream and attribution](#relationship-to-upstream-and-attribution)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Concepts](#concepts)
- [Connect a client](#connect-a-client)
- [Authentication](#authentication)
- [Architecture](#architecture)
- [Contributing and upstreaming](#contributing-and-upstreaming)
- [License](#license)
- [Credits](#credits)

## Why this fork exists

MetaMCP is a genuinely useful piece of infrastructure, and its author was candid about the maintenance slowdown (see upstream's [`recent-updates.md`](recent-updates.md)). For roughly four months there were no merges upstream while real, spec-level bugs sat in open PRs — chief among them an OAuth defect that disconnected Claude.ai custom MCP connectors every 60 minutes.

When upstream stalled, those fixes needed to live on a line that could actually be built and shipped. So `umbrella` became that line: community PRs upstream hadn't reviewed yet, plus patches for defects that surface in long-running gateway deployments. In June 2026 upstream revived on its `ai-dev` branch and merged a large batch of community work — including several contributions from this fork. We reconciled which deltas converged upstream and made a deliberate decision to keep maintaining a separate line (details in [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md)).

## Stability

Upstream's `ai-dev` README links this repository directly, in its "Latest Update" banner:

> There is also a community maintained fork (ty a lot!): https://github.com/Umbrella-IT-Group/metamcp

Two things to read honestly here. Upstream frames `ai-dev` as its **experimental** line — its own README asks you to *"test before you build the image based on this branch"* because it *"contains ai agent changes"* — and offers this fork as the community-maintained alternative. Upstream does **not** use the word "stable"; that framing is this fork's, not an upstream endorsement.

What we can state factually:

- `umbrella` is the maintained, deployable line of this repo: every change lands there first, and the published image is built from it.
- Every merge to `umbrella` passes type-check, lint, backend `vitest`, and a full production Docker build before it ships.
- The fixes here are reliability and security-hardening fixes on top of upstream, and each ships with regression tests (the fork carries 300+ backend test cases beyond the upstream baseline).

We make **no guarantee for your environment**. Read [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md) for the full per-change record, and test the image before you depend on it — the same advice upstream gives for `ai-dev`.

## What we focus on

One thing: **reliability of a self-hosted gateway that stays connected**. The consumers this fork targets — Claude.ai custom connectors, Claude Code, n8n, and long-running agents — hold long-lived sessions and reconnect poorly when a backend or the gateway restarts under them. Our work concentrates on four properties:

- **Session survival across restarts** — a gateway restart, a backend container swap, or a transport drop should be transparent to connected clients, not a manual `reconnect` ritual.
- **OAuth longevity** — connectors authenticate once and stay authenticated, instead of dropping on a hardcoded 1-hour token.
- **Access control (RBAC)** — not every authenticated user should be a full admin.
- **Observability** — who called which tool, whether a backend is actually reachable, and what the pool is really doing.

## What we added over upstream

Grouped by the property they defend. Every entry maps to one or more fork PRs documented in [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md).

### Session survival across restarts

- **Session-lost and transport-lost recovery** — detectors that recognize the many wrap shapes of a dead backend session (`-32600 "Session not found"`) or a dead transport (`"Not connected"`), walking `.cause` chains and nested envelopes, wired into every proxy call site (tools/call, dynamic-find, aggregate list handlers, and the OpenAPI bridge). Recovery invalidates the stale pooled connection and retries once, transparently. A tool call is retried only when the failure proves the backend never ran it (an HTTP 404 "Session not found" answer, or a transport closed before the send); a timeout or a connection dropped mid-call reaches the client instead, so the gateway does not re-send a call that may already have executed.
- **Tool calls route by prefix, and an unreachable server is never reported as an unknown tool**: a `tools/call` the session has no route for touches only the servers whose name matches the tool's prefix. If that server has no live session, it gets a short bounded warm-up when a curation row names it for the tool or, under the `allow_all` tool policy, as the prefix's own server (an `allowlist` namespace still routes only on an ACTIVE row). A server that is mounted but cannot be used (error-gated, no session after the warm-up, not answering its tool list, or missing from a failed read of the namespace's servers) answers `Backend "<server>" is unavailable (<reason>): tool "<name>" was not run. Retry the call.` with JSON-RPC `data.code: "backend_unavailable"` and `retryable: true`; `Unknown tool` is kept for a prefix no mounted server carries and when every mounted server under that prefix answered its tool list without this one. Same-named mounted servers are tracked separately, so one negative listing cannot hide another owner's failure. Parallel calls that fail on one dead pooled connection share one recovery, and a connection another recovery already retired is not invalidated again. A cached replacement that has since been retired is reacquired before a late failure retries.
- **Lazy session recovery across gateway restarts** — session metadata is persisted to an `mcp_sessions` table on init (session id, namespace, endpoint, hashed auth principal, init params). After the gateway restarts with an empty in-memory pool, a returning client's cached `Mcp-Session-Id` is re-validated against the table in constant time, the transport is rebuilt, and the request is replayed — including replaying the MCP `initialize` handshake so the rebuilt transport is actually usable.
- **`boot_id` + `capability_hash` recovery gating** — recovery is allowed only when the gateway's advertised capability set is unchanged since the session was created. A frozen capability object is both declared on the server and hashed; a matching hash means recovery is safe, a differing hash forces a clean re-init. This prevents handing a client a transport whose negotiated capabilities are stale.
- **Auto-nuke stale sessions on capability change** — on the first boot after a capability change, rows whose `capability_hash` no longer matches are deleted in one pass, so a capability-changing deploy surfaces the client re-init path at most once instead of wedging sessions indefinitely.

### Connection-pool robustness

- **Subprocess leak fix** — child processes of terminated STDIO servers no longer leak and eventually OOM the host (graceful SIGTERM + a concurrency-safe idle-session guard).
- **LRU eviction at the global connection cap** — the total-connections cap is a soft LRU bound, not a hard refuse that deadlocks the pool when it fills with persistent sessions.
- **Connection caps honor their env vars** — `MAX_TOTAL_CONNECTIONS` / `MAX_CONNECTIONS_PER_SERVER` are actually enforced (a long-standing bug had the singleton hardcode 100 / 5 regardless of configuration).
- **HTTP/SSE transport-drop detection + exponential reconnect backoff** — parity with STDIO's process-crash handling, so idle HTTP/SSE backends don't sit on dead sockets after a container swap.
- **Active-connection health sweeps + half-open probes** — active pooled connections are health-checked (not just idle ones), and error-gated backends get a periodic half-open probe so a recovered backend heals hands-free.
- **Public-session TTL sweeper** — idle public StreamableHTTP sessions are reaped on a configurable TTL (row-preserving, so the consumer lazy-recovers on its next request), fixing pool saturation from clients that never send a `DELETE`.

### OAuth longevity

- **OAuth `refresh_token` grant** — implements the refresh-token grant that upstream advertised in discovery metadata but rejected at the token endpoint (the root cause of connectors dropping every 60 minutes). Refresh tokens are single-use / rotate on redemption. Rotation is atomic: one refresh token mints at most once, and a second presentation of a rotated-out token (including a client retrying a refresh whose reply it lost) revokes that token's whole family, so the client signs in again.
- **Env-configurable token TTLs** — access, refresh, and better-auth session lifetimes are all env-var configurable, with defaults tuned for connectors that lack revoke-friendly UX: **24h access / 365d refresh / 30d session**.

### Access control

- **RBAC admin gate on tRPC mutations** — a `users.role` (`admin` / `member`) surfaced into the session; an `adminProcedure` gates all destructive/config mutations (create/update/delete of servers, namespaces, endpoints; namespace curation; tools catalog writes; global config; API-key administration; public-key minting). Members keep read surfaces and manage their own private keys. Plus API-key `last_used_at` telemetry. Administrators are named by configuration; see [Administrators](#administrators).
- **Admin list-all**: `namespaces.listAll`, `endpoints.listAll` and `mcpServers.listAll` are admin-only and return every row with its owner (`user_id`, null for public), so administrators can see rows owned by other users. Opening, editing or deleting such a row still requires being its owner. The existing `list` procedures are unchanged (public rows plus the caller's own, for admins too), because consumers that match rows by name, such as a config sync over `mcpServers.list`, must not start seeing rows they never saw before. The namespace create form always creates a public namespace and no longer offers a "For myself" option, which never made a namespace private.
- **Ownership invariant**: an owner of `null` is public. A public namespace mounts only public servers, and a public endpoint serves only a public namespace. Every write that could break it judges it again on locked rows inside its own transaction: a server's owner change is refused while a public namespace mounts the server, a namespace's owner change is refused when it would leave a private server in a public namespace (with or without `mcpServerUuids` in the request) or put a private namespace behind a public endpoint, and a namespace create or edit, an endpoint create or move, judges the servers or the namespace it names. Two competing writes are judged one after the other, so the one that commits second is refused on what the first committed. A server's owner and the caller's ownership are read from the row as locked, so an owner another writer set meanwhile is never written back. A change of a server's URL or type deletes its stored upstream OAuth session in the same transaction.
- **Per-namespace tool policy**: each namespace is either `allow_all` (the default: a tool with no curation row is served, so a tool added to a server later appears there without review) or `allowlist` (only tools switched on in the namespace are listed or callable, so a new tool stays hidden until an administrator switches it on). Set with the admin-only `namespaces.setToolPolicy` (audited as `namespace.tool_policy`; also a switch on the namespace page) and returned as `tool_policy` on every namespace response. A tools refresh in an allowlist namespace records new tools switched off and never changes an existing tool's state. Saving a namespace's server list reconciles rows: rows of servers that left the list are deleted (by a person's save; an admin-plane key's save keeps them, see "Topology rules for admin-plane keys"), retained tool and server rows keep their status, overrides and identity, and new tool rows start ACTIVE under `allow_all` and INACTIVE under `allowlist` ([#212](https://github.com/Umbrella-IT-Group/metamcp/pull/212)). Ships inert: every existing namespace is `allow_all`, and setting it back is the rollback.
- **Endpoint access groups** — named groups that decide which people may reach which endpoints, by OAuth sign-in or through an API key they own, so publishing one connector per business system no longer means publishing all of them to everyone who can log in or holds a key. See [Access groups](#access-groups).
- **API-key IP allowlists**: per-key or global CIDR lists in audit or enforce mode, checked on the data plane, token introspection and the admin-plane bearer. OAuth is never affected. See [API-key IP allowlists](#api-key-ip-allowlists).

### Observability

- **`/health/upstream` rollup** — a health endpoint reporting per-backend reachability and pool config, truthful for down HTTP/SSE backends (which never trip the STDIO crash breaker).
- **Live Logs with consumer identity + tool-call auditing** — the Live Logs view records connection, tool-call, client-session, and server events with categories and filters; every proxied `tools/call` is audited with the authenticated caller (API-key name or OAuth email), tool, backend, duration, and outcome. A persistent `tool_call_audit` table stores a hash of arguments with configurable retention. Argument values are never stored, with one deliberate exception: the value of six allowlisted selector keys (`mode`, `action`, `profile`, `operation`, `entity`, `method`) when it is a short identifier. The argument key names are stored too (`args_shape`), so "which mode, which parameters" friction is queryable per consumer. A tool's structured in-band refusal (an `error` envelope on a result with `isError` unset) is recorded as a failure too, with the tool's own code token in `error_detail`; see [Audit outcome classes](#audit-outcome-classes).
- **Durable gateway event history** — the Live Logs page has a **History** mode backed by a persistent `gateway_events` table, so connection, client-session, server and system activity survives a restart instead of living only in a 2000-entry in-memory buffer. Browsable by time range, category, level, server, client and message substring, with keyset paging. Rows are **immutable for 30 days by default** (`HISTORY_IMMUTABILITY_DAYS`) at the database level (UPDATE and TRUNCATE are refused at any age; DELETE is refused inside the window), and age out after `GATEWAY_EVENTS_RETENTION_DAYS`.

### No-reboot tool updates

- **`tools/list_changed` propagation** — the gateway advertises `listChanged: true` and forwards backend tool-list changes to clients, instead of requiring a reconnect to learn about new/removed tools.
- **Full-definition tool hashing + periodic sweep** — tool-list drift is detected on the full `{name, description, inputSchema}` (not just names), and a periodic pull sweep catches updates that arrive as container replacements (where no push notification survives).
- **Per-server "Reconnect Server"** — a UI action that flushes a single backend's pooled connection without restarting the gateway.
- **Re-notify after a backend restart**: a session whose `tools/list` could not reach a backend (typically one mid-restart, right after the gateway announced `list_changed` for it, or one held by its error gate) is sent `notifications/tools/list_changed` again once that backend answers `tools/list` (for an error-gated backend, only after its gate is reset), so a client that re-listed into the restart gets the tools back without reconnecting. A listing in which no server listed any tool while one could not be reached (an error-gated server counts as unreachable and is still never connected to) is a JSON-RPC error (`data.code: "backend_unavailable"`, `retryable: true`), never an empty tool list; so is a listing that could not read the namespace's servers (`data.reason: "namespace_lookup_failed"`). A session is re-notified at most 5 times in a row for one backend (each time it re-listed into a failure again); after that it keeps its reduced listing, with one WARN, until it reconnects or a listing reaches the backend (that resets the count). `MCP_TOOLS_LIST_RENOTIFY` turns the re-notify off and `MCP_TOOLS_LIST_RENOTIFY_MAX_ROUNDS` sets the bound.

### Per-endpoint presentation

- **Endpoint presentation**: a title and a short instructions paragraph that every client receives at `initialize`, and an option to leave output schemas out of `tools/list`, set per endpoint by a human administrator from the endpoint's edit dialog. Ships inert: an endpoint with no settings is served exactly as before, and `MCP_ENDPOINT_PRESENTATION=off` turns the feature off for every endpoint. See [Endpoint presentation](#endpoint-presentation).
- **Lean tool listing**: an endpoint can list four tools (`search_tools`, `describe_tool`, `call_tool`, `call_write_tool`) instead of its whole catalog, for clients that load every tool definition into context up front. Search and describe read the same policy-filtered listing a normal client gets, and both call tools run the real tool through the same middleware chain as a direct call, so audit, overrides, the retired-tool redirect and the namespace policy apply to the real tool name. It is opt-in per endpoint, meant for a separate "lean twin" endpoint and never for an existing one, and `MCP_LEAN_LISTING=off` turns it off. See [Lean tool listing](#lean-tool-listing).

## Security

This fork treats the gateway as an internet-facing, multi-user service and hardens it
accordingly. Beyond the reliability work above, the `umbrella` branch adds defense-in-depth
across the management and OAuth surfaces:

- **Role-based access control** on the management API and the Inspector/proxy routes — admin
  actions and diagnostics require an admin session, not merely an authenticated one.
- **Secret redaction** in API responses — API-key values, per-server credentials, and OAuth
  tokens are never returned in list/get/update payloads.
- **API keys hashed at rest** — the `api_keys` table stores a SHA-256 of each key plus its
  last four characters, never the key itself, so read access to that table (a backup, a
  replica, a `psql` session) no longer yields working credentials. A key is shown exactly
  once, in the response that mints it; it cannot be read back out of `api_keys` afterwards, so
  an uncopied key must be re-minted. Bearer tokens configured on MCP-server rows are a separate
  store and are still held as given — including the freshly minted key an auto-created endpoint
  server is configured with — so `mcp_servers.bearer_token` remains in scope for database-read
  exposure. Existing keys keep working across the upgrade — the migration hashes what is
  already stored rather than requiring a re-mint. `BOOTSTRAP_API_KEYS` entries consequently
  require a `key` value that the operator generates: with nothing readable stored, bootstrap
  cannot invent a key and hand it back, so an entry without one is skipped with a warning
  rather than silently creating a credential nobody can obtain. Re-declaring a different value
  for an existing key name rotates that key.
- **Fail-closed registration** — self-registration defaults to disabled and stays disabled
  across restarts; unauthenticated endpoints require an explicit opt-in.
- **stdio servers off by default**: the gateway refuses to register, import, proxy or start
  an MCP server that runs as a child process in its own container unless
  `ALLOW_STDIO_SERVERS=true`, which is meant for local development. Stored stdio servers are
  kept but not started. See `example.env`.
- **Dynamic Client Registration held for approval**: self-registration accepts only local
  (loopback) callbacks, and a new self-registered client cannot be authorized until an
  administrator approves it on the OAuth Clients page (`OAUTH_DCR_MODE`, see
  [README-oauth.md](README-oauth.md)). A deployment can optionally approve registrations that
  match an exact allowlist entry at creation (`OAUTH_DCR_AUTO_APPROVE_POLICY`). Also
  field/size caps, a scoped body limit, a sweep of unapproved registrations, and a dedicated
  rate-limit bucket.
- **Per-caller rate limiting on password sign-in** — the credential sign-in endpoint is capped
  per client IP, which also bounds how fast the append-only audit log can be filled with failed
  logins. SSO, callbacks, session reads and sign-out are deliberately not capped. See
  [Sign-in rate limiting](#sign-in-rate-limiting).
- **Hardened OAuth surface** — allowlisted redirect URIs at authorize time, authenticated token
  introspection, and consent protection on the authorize flow.
- **Bound M365 refresh-token envelopes, with safe rotation.** A user's stored Microsoft 365
  refresh token can be sealed so the ciphertext only opens in that user's own row
  (`M365_ENVELOPE_WRITE_VERSION=2` with strict off binds existing rows at boot; once the boot
  line reports `v1_remaining=0`, `M365_ENVELOPE_STRICT=1` refuses unbound ones. Strict never
  rewraps: a legacy row still unbound when strict is turned on is left as it is and its user
  re-enrolls. Nothing is bound until an operator sets a flag, and only an explicit `1` ever
  lowers a row).
  Rotation and the re-authorization mark are compare-and-swap writes, so a re-enrollment,
  disconnect or revoke that lands while a token is being refreshed wins instead of being
  overwritten. See `example.env` for the staged rollout and rollback.
- **Tamper-evident audit logging** of authentication and administrative events.
- **Optional NOSUPERUSER runtime database role** — the gateway can serve requests with a
  credential that is allowed to append to the audit tables and not to rewrite them. See below.

### Separating the runtime credential from the migration credential

By default the gateway connects with `DATABASE_URL`, which on the `postgres:16-alpine` image
is the cluster bootstrap **superuser**, and that same credential serves both `drizzle-kit
migrate` and the running application. A superuser bypasses `GRANT`s outright and can disable a
trigger for its own session or drop it, so the append-only triggers on `audit_log` are
bypassable by the credential the gateway is holding every second it is running. Migrations
genuinely need that privilege. Serving requests does not.

Setting **`METAMCP_RUNTIME_DB_PASSWORD`** splits the two. The container entrypoint runs
`scripts/ensure-runtime-role.sh` after migrations and before either server process starts; it
creates (or converges) a `NOSUPERUSER LOGIN` role, grants it ordinary DML on the application
tables, and revokes the verbs that define immutability. The backend then reports at boot which
role it authenticated as and whether that role is a superuser.

| Table | Runtime role keeps | Runtime role is refused | Why |
|---|---|---|---|
| Ordinary application tables | `SELECT, INSERT, UPDATE, DELETE` | `TRUNCATE`, DDL | The gateway's normal working set. |
| `audit_log` | `SELECT, INSERT` | `UPDATE, DELETE, TRUNCATE` | Append-only. Nothing prunes it in-app; its retention is a deliberate ops-level act performed as the owner. |
| `tool_call_audit` | `SELECT, INSERT, DELETE` | `UPDATE, TRUNCATE` | `DELETE` stays because the `TOOL_AUDIT_RETENTION_DAYS` pruner removes aged rows, and migration `0032` narrows that `DELETE` to rows older than the immutability window (30 days by default). See the note below. |
| `gateway_events` | `SELECT, INSERT, DELETE` | `UPDATE, TRUNCATE` | Same shape and same reason: the `GATEWAY_EVENTS_RETENTION_DAYS` sweeper needs `DELETE`, and migration `0031` narrows it to rows older than the immutability window. |
| `history_immutability` | `SELECT` | `INSERT, UPDATE, DELETE, TRUNCATE` | Holds the window length (migration `0049`). Written only by the owner at boot, so the credential that prunes cannot shorten the window it prunes against. |
| `drizzle` schema (migration journal) | nothing | everything | Never granted. A runtime role that can edit the journal can make a migration appear applied. |

| Variable | Default | Purpose |
|---|---|---|
| `METAMCP_RUNTIME_DB_PASSWORD` | unset | **The switch.** Password for the runtime role; setting it enables the split. |
| `METAMCP_RUNTIME_DB_ROLE` | `metamcp_runtime` | Runtime role name. |
| `RUNTIME_DATABASE_URL` | unset | Escape hatch: a full connection string used verbatim, for a separate host, a pooler, or a managed instance where the role is provisioned outside this repo. Wins over the two above, and does **not** run the entrypoint's ensure-role step. |

Cutover order:

1. Set `METAMCP_RUNTIME_DB_PASSWORD` in `.env` to a strong value.
2. `docker compose up -d` (a recreate, not a restart — the variable has to reach the entrypoint).
3. Confirm the boot log carries `Runtime DB role check (main pool): connected as "metamcp_runtime", rolsuper=false` and the same for the audit pool and the gateway-events pool (all three request-path pools are checked). The failure shape is the same line with `rolsuper=true` and the words `remain bypassable by this credential`, which means the split did not take. It is also written to `audit_log` as `db.runtime_split.ineffective`, so it can be alerted on rather than only watched for.

The dev stack (`docker-compose.dev.yml`) runs the same step from its own entrypoint, so it honours the switch too. Both compose files read the same `.env`.

**How far the grants go on their own.** `audit_log` is refused all three wipe verbs, so its grants alone make it append-only. `tool_call_audit` and `gateway_events` both have to keep `DELETE` for their retention sweepers, so grants alone could not stop that credential emptying either table rather than pruning its aged tail. Migrations `0032` and `0031` close the difference with database triggers, identical on both: `UPDATE` and `TRUNCATE` are refused outright at any row age, and `DELETE` is refused for any row inside the last 30 days. Neither sweeper is affected at its 90-day default, which is 60 days past that boundary, and neither can be configured into the window: both retention variables are floor-clamped to 30 at boot with a warning, so the application never issues a prune the database would refuse.

**What none of this covers.** A superuser can still disable a trigger or set `session_replication_role`, and the owner of a table can disable its triggers. That break-glass path is left open on purpose, for a legal hold or a corrupted row, and using it is worth recording because at the database level it is indistinguishable from tampering. Enabling the split is what puts it out of the gateway's own reach: the runtime role is `NOSUPERUSER` and does not own these tables, so it holds neither lever.

Leaving the variable unset is fully supported and changes nothing: the entrypoint step is
skipped and the gateway connects with `DATABASE_URL` exactly as before.

**Adding an audit table later:** the ensure-role script uses `ALTER DEFAULT PRIVILEGES`, so a
table created by a future migration starts out fully writable by the runtime role. Any new
append-only table must be added to the revoke list in `scripts/ensure-runtime-role.sh`; a test
asserts that every table a migration protects with an immutability trigger appears there.

See [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md) for the per-change record. Report a security weakness through
[`SECURITY.md`](SECURITY.md), and anything else through [GitHub Issues](https://github.com/Umbrella-IT-Group/metamcp/issues). Several of these items apply to upstream unchanged; we coordinate them privately
with the upstream maintainers before any public detail.

## Where we diverged from upstream

These are deliberate, documented differences from `metatool-ai/metamcp`.

- **Single-tenant posture.** This gateway serves a single organization and connects to each backend MCP server using shared, static, per-server service credentials configured on the gateway. We do not model per-caller identity flowing through to backends (with one scoped exception, below).
- **We declined the multi-tenant per-server header-forwarding path (upstream [#256](https://github.com/metatool-ai/metamcp/pull/256)).** That PR forwards per-client headers to backends to enable cross-tenant routing. It merged upstream, but it does not fit this fork's model: backends authenticate via shared service credentials, so per-client header forwarding adds attack surface and complexity for a capability the fork deliberately doesn't want. We do not carry it.
- **Default-public visibility, OAuth-on endpoints.** New namespaces/endpoints/servers default to "Everyone" ownership and new endpoints default OAuth-on — an Umbrella-specific policy stance, not upstream's default.
- **Per-user Microsoft 365 delegated-token broker** (Umbrella-specific extension). A scoped, opt-in exception to the single-tenant posture: for one designated backend, the gateway mints a per-user delegated Graph token request-scoped via `AsyncLocalStorage`, with encrypted token custody. A token is minted only for a tool call: the handshake, the tool listings, the standing stream and the session teardown go out with no user token, so a user who has not enrolled can still connect and list the tools, and a call from them is answered with an enrollment link. Upstream has no per-user backend-credential concept; this lives entirely in our line.
- **Branding.** MetaMCP wordmarks are replaced with the Umbrella IT Group brandmark on the sidebar and browser tab. Cosmetic and fork-specific.

## Branch model

| Branch | Role |
|---|---|
| `umbrella` | Our integration line. **Default branch.** All deployable work lives here; built into `ghcr.io/umbrella-it-group/metamcp:latest`. |
| `main` | Mirror of upstream `metatool-ai/metamcp:main`. We never push our changes here. |
| `feature/<name>` | Short-lived per-PR branches off `umbrella`, squash-merged and deleted. |

Note: after upstream's June 2026 revival on `ai-dev`, we made a deliberate decision to **stay on frozen `main`** rather than rebase onto `ai-dev`. Several of our patches converged upstream in that revival; we continue to carry them as deltas by choice, because our line has diverged (single-tenant posture, RBAC, M365 broker, zod v4 / MCP SDK 1.29) in ways a blanket rebase would fight. See [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md) for the convergence record and the reasoning.

## Relationship to upstream and attribution

This fork exists because of, and on top of, `metatool-ai/metamcp` by James Zhang. Credit and thanks to the upstream author and to every community contributor whose PRs we carry.

Some of our work merged back upstream during the June 2026 `ai-dev` revival — the OAuth/session-lifetime configurability, the session-recovery error detectors, and the 404 re-init fix among them. Where a patch we authored is generic (not Umbrella-specific), we file it upstream; the "Our own patches" table in [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md) doubles as that backlog.

Upstream community resources (Discord, docs, DeepWiki) live at [`metatool-ai/metamcp`](https://github.com/metatool-ai/metamcp) and [docs.metamcp.com](https://docs.metamcp.com).

## Quick start

**Upgrading an existing install?** Read [`UPGRADING.md`](UPGRADING.md) first. It lists, change by change and with dates, what stopped working and what to set, so you do not have to read the full patch ledger in [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md).

### Run the prebuilt image

```bash
docker pull ghcr.io/umbrella-it-group/metamcp:latest
```

Wire it into your own `docker-compose.yml` alongside a Postgres instance. The image is amd64, public (no registry login needed), and published when a push to `umbrella` changes a path watched by [the build workflow](.github/workflows/umbrella-build.yml). If the pull is denied, please [open an issue](https://github.com/Umbrella-IT-Group/metamcp/issues) with the exact error text, with secrets and internal hostnames redacted.

### Build from source with Docker Compose

`umbrella` is the default branch, so a plain clone lands you on the deployable line:

```bash
git clone https://github.com/Umbrella-IT-Group/metamcp.git
cd metamcp
cp example.env .env   # then edit .env
docker compose up -d
```

Edit `.env` before that first `docker compose up`. `POSTGRES_PASSWORD` has no default in any of the compose files: leave it unset and compose stops and names it, rather than falling back to a password published in this repository. `example.env` assigns it an obvious placeholder, which is enough to get past that check but is not a password. Replace it. `BETTER_AUTH_SECRET` is required the same way and for a sharper reason: it is the session signing key, so whoever holds it can mint a session cookie for any account without a password, and its old compose default was published here too. Generate one with `openssl rand -hex 32`. Unlike `POSTGRES_PASSWORD` it has no initdb coupling, so an existing deployment can change it at any time; doing so invalidates sessions signed with the old key and signs everyone out once. Upgrading an existing deployment: Postgres reads `POSTGRES_PASSWORD` only when the data volume is first initialized, so a volume created under the old published default keeps that password until you run `ALTER USER metamcp_user WITH PASSWORD '<new>'` in the running database; set `.env` to whatever the volume actually uses, or rotate with `ALTER USER` first, otherwise the app fails Postgres authentication on next start. The other thing to edit is the bootstrap account. This fork ships **registration closed** (`BOOTSTRAP_DISABLE_REGISTRATION_UI=true`, see [Registration controls](#registration-controls)), so nobody can self-register a first administrator through the UI: the account bootstrap creates is the only way in. Out of the box that is `example.env`'s placeholder `BOOTSTRAP_USER_EMAIL` / `BOOTSTRAP_USER_PASSWORD` pair (`test@user.example` / `REPLACE_ME__generate_a_strong_password`), which is a placeholder rather than credentials you want on a running gateway. The backend warns loudly at boot if that placeholder is still the configured password, and again if `BETTER_AUTH_SECRET` is still `example.env`'s. Set `BOOTSTRAP_USERS` (a JSON array, the recommended form) or those two single-user variables to real values first.

The compose files publish both ports on loopback (`127.0.0.1:12008` and `127.0.0.1:9433`) rather than every host interface, so a box with a public IP does not expose the unauthenticated app port or the raw Postgres port to the network by default. `localhost:12008` still works on the host. To reach the app from another machine, put a reverse proxy or an SSH tunnel in front of it rather than widening the bind. This matches the loopback posture the platform overlay enforces on the real deployment.

If you change `APP_URL`, access the app only from that URL. MetaMCP applies CORS per route: the OAuth discovery endpoints allow any origin, while the app and API routes (`/api/auth`, `/trpc`, `/mcp-proxy`, `/metamcp`) are restricted to an allowlist of `APP_URL` plus any origins you add to `EXTRA_TRUSTED_ORIGINS` (comma-separated). `/metamcp` also checks the `Origin` header itself, as the MCP transport spec requires (see [Origin policy](#origin-policy-on-the-mcp-endpoints)). The Postgres volume name is global and may collide with other Postgres containers; rename `metamcp_postgres_data` in `docker-compose.yml` if needed.

### Local development

```bash
pnpm install
pnpm dev
```

(Postgres via Docker is still the easy path for local dev.) Common gates: `pnpm check-types`, `pnpm lint`, `pnpm --filter @metamcp/backend test` (backend vitest), `pnpm build`.

#### Protocol conformance job

A separate, non-required GitHub Actions workflow (`.github/workflows/umbrella-conformance.yml`) runs the official [MCP conformance suite](https://github.com/modelcontextprotocol/conformance) against the built gateway, with a small fixture backend registered behind it. The known gaps are listed with a reason each in `.github/conformance/expected-failures.yml`, and the run goes red when a scenario starts failing, starts passing, or fails for a new reason. To run it locally against a throwaway Postgres (a loopback host and a database name ending in `_test`; the script refuses anything else), build the backend, install the runner with `npm ci --ignore-scripts --prefix .github/conformance` on Node 22 or newer, then:

```bash
DATABASE_URL=postgresql://user@127.0.0.1:5432/metamcp_test bash .github/conformance/run.sh
```

The harness lives in `apps/backend/src/conformance/` and is not reachable from the production bundle (a test and a build check both enforce that). Its environment variables are for the harness only and are never read by the gateway: `CONFORMANCE_FIXTURE_PORT`, `CONFORMANCE_PROXY_PORT`, `CONFORMANCE_UPSTREAM_URL`, `CONFORMANCE_TOOL_PREFIX` and `CONFORMANCE_API_KEY` (a per-run random key the script generates), plus `CONFORMANCE_OUT`, `CONFORMANCE_RUN_DIR`, `CONFORMANCE_ALLOW_DB` and `CONFORMANCE_UPDATE_SNAPSHOT`, which only `run.sh` reads.

## Configuration

Standard upstream configuration (Postgres, `APP_URL`, OIDC/SSO, rate limits) is unchanged; see [`example.env`](example.env). Three upstream DEFAULTS change in this fork: the registration controls, and `POSTGRES_PASSWORD` and `BETTER_AUTH_SECRET`, whose published compose defaults are removed rather than replaced (both variables are now required). Everything else below is additive. All are optional; defaults are shown.

What an upgrade can newly require (a variable that must now be set, a default that now refuses something) is collected in [`UPGRADING.md`](UPGRADING.md), newest last.

The database-credential variables (`METAMCP_RUNTIME_DB_PASSWORD`, `METAMCP_RUNTIME_DB_ROLE`, `RUNTIME_DATABASE_URL`) are documented with their grant matrix under [Security](#separating-the-runtime-credential-from-the-migration-credential) rather than repeated here.

### Registration controls

| Variable | Default | Purpose |
|---|---|---|
| `BOOTSTRAP_DISABLE_REGISTRATION_UI` | `true` (upstream: `false`) | Disable self-service signup in the web UI. |
| `BOOTSTRAP_DISABLE_REGISTRATION_SSO` | `true` (upstream: `false`) | Disable account creation on a first SSO/OIDC login. |

Both fail closed: an unset variable, or an unparseable one, reads as `true`, so a deploy that never mentions them does not silently run with open self-registration. Provision accounts through `BOOTSTRAP_USERS` instead, or flip a control off deliberately.

Bootstrap is exempt from its own lock, and it has to be. It creates a configured account that does not exist yet by signing it up through the same route `DISABLE_SIGNUP` closes, and it writes that flag to the `config` table on every run, so from the second boot onward the flag is already stored `true` when bootstrap starts. Bootstrap therefore opens a signup exemption around its user pass and closes it in a `finally` immediately after. The exemption is not reachable from outside the process: all of this runs before the HTTP server starts listening, so no request can arrive while it is open, and it covers only bootstrap's own accounts, never a request. The created account is still recorded in the audit log like any other.

The two controls are written first on every boot, before the configuration is validated and before any account is touched, so a boot that refuses its bootstrap account (a placeholder password in production, for example) still leaves registration as configured. If a write fails the boot logs which control was not applied and stops the bootstrap pass.

A missing `DISABLE_SIGNUP` or `DISABLE_SSO_SIGNUP` row reads as closed, and so does any value other than `false`. A deploy that runs bootstrap always has both rows. A `BOOTSTRAP_ENABLE=false` deploy writes none, so it now refuses self-service registration until the rows say otherwise; see [`UPGRADING.md`](UPGRADING.md) for how to open it deliberately.

### Bootstrap users and `BOOTSTRAP_RECREATE_USER`

A configured user that does not exist is created, marked email-verified, and given the configured password. A configured user that already exists is adopted as it is: its email-verification state is not changed. With `BOOTSTRAP_RECREATE_USER=true` (default `false`) the existing account's password is replaced with the configured one **in place**. The account id, its disabled state, its API keys (with their allowed CIDRs, IP policy mode and admin-plane scope) and everything else that belongs to it stay as they are; only the password changes, and the account's existing sessions are revoked when it does. Re-applying the same password changes and revokes nothing. While `DISABLE_BASIC_AUTH` is `true` the update is refused and the account is left untouched, because a password set then could not be used to sign in. `BOOTSTRAP_PRESERVE_API_KEYS` is no longer read: keys are never deleted.

### Administrators

| Variable | Default | Purpose |
|---|---|---|
| `METAMCP_ADMIN_EMAIL` | unset | Comma-separated email addresses of existing accounts to promote to `admin` on every boot. Matched case-insensitively. |

Accounts get the `member` role by default, and only an administrator can change admin-gated settings or curate servers, namespaces, endpoints and API keys. There is no UI path to grant the role, so the deployment names its administrators here and every boot converges the database toward that list. It runs after migrations and environment bootstrap, so an account `BOOTSTRAP_USERS` creates is promoted on the same boot, and before the server starts listening. It is independent of `BOOTSTRAP_ENABLE`.

- **Named accounts only.** Nothing is ever promoted by position (no "first user" or "only user" rule).
- **Verified or SSO-linked, and enabled.** A named account is promoted only when it is not disabled and either its email address is verified or a single-sign-on login is linked to it. Accounts that bootstrap creates are marked verified. Any other named account is left a member, and a warning says which rule applied; verify the address in the database or link a login, then restart.
- **Never demotes.** Removing an address from the list leaves that account an administrator; demote it deliberately in the database.
- **Never creates accounts.** An address with no account logs a warning and is promoted on the first boot after the account exists.
- **Ambiguous addresses are skipped.** If one address matches two accounts that differ only in letter case, neither is promoted and a warning says so.
- **Audited.** Each promotion writes a `user.role.set` row to `audit_log` (`actor_type` `system`, `detail.source` `admin_email_env`). A restart that changes nothing writes nothing.
- **Unset is a no-op.** With the variable unset or empty, nothing is written; the boot log records how many administrators exist.

If no administrator exists after the pass, the boot log carries a `NO ADMINISTRATOR` warning naming this variable and the SQL fallback: `UPDATE users SET role = 'admin' WHERE email = '<address>';`. **Upgrading an existing install past migration `0020`** turns every existing account into a `member`, so set `METAMCP_ADMIN_EMAIL` to your own address before (or right after) the upgrade and restart.

Admin identity is a deployment concern, not a committed one: name it through `METAMCP_ADMIN_EMAIL`, not a literal baked into a committed migration. Two early seed migrations (`0020_users_role.sql`, `0022_promote_ci_admin.sql`) predate this and promote specific addresses by literal; they are left in place because they have already run in production and this repository's history is public, so rewriting them would change nothing an attacker cannot already read while breaking every deployed migration checksum. The `migrations-no-email-literals` backend test fails any migration written after the current head that reintroduces an address literal, so the seed identities stay a bounded, historical residual.

### Token encryption key

| Variable | Default | Purpose |
|---|---|---|
| `M365_TOKEN_KEK` | unset | Key that encrypts a stored MCP server bearer token (AES-256-GCM). Base64 of exactly 32 bytes: `openssl rand -base64 32`. |

Required to save **any** server with a bearer token, not only Microsoft 365 ones. The name is historical: the Microsoft 365 delegated-token broker used the key first. Unset, creating or updating a server with a bearer token fails ("M365_TOKEN_KEK is not configured"), because the gateway will not store a credential in plaintext; servers without a bearer token are unaffected, and a plaintext token saved before this requirement keeps working until a key is set, then is encrypted at the next boot. Keep the value: after a lost or changed key the stored tokens cannot be decrypted, the gateway connects to those servers without an Authorization header, and each token has to be entered again. See [`example.env`](example.env).

### Origin policy on the MCP endpoints

| Variable | Default | Purpose |
|---|---|---|
| `MCP_ORIGIN_POLICY` | `audit` | What `/metamcp/*` does with a request whose `Origin` header is not `APP_URL`, an `EXTRA_TRUSTED_ORIGINS` entry, an `MCP_ALLOWED_ORIGINS` entry, or loopback while `APP_URL` is loopback. `audit` serves it as before and records it; `enforce` answers `403` before any endpoint lookup, credential check or session slot; `off` does nothing. Strict values: anything else (including an empty value) runs as `audit` and logs an ERROR at boot. |
| `MCP_ALLOWED_ORIGINS` | unset | Comma-separated http(s) origins that pass the check and are granted no CORS. For a server-side client that sends an `Origin` and must not also be trusted with the session relay, which is what `EXTRA_TRUSTED_ORIGINS` grants. |

The MCP Streamable HTTP transport spec says a server must validate `Origin` on every incoming connection and answer an invalid one with `403`. Nothing on these routes did. A request with no `Origin` always passes, because every server-side client (Node `fetch`, httpx, curl, n8n) sends none. `/health`, `/health/sessions` and `/` (GET and HEAD only) are never checked; `/oauth/*`, `/.well-known/*`, `/api/auth`, `/trpc`, `/mcp-proxy` and `/m365` are other mounts and are not affected.

`audit` records each would-be refusal as a `system` event (`origin-policy`) in the live logs, on stdout and in `gateway_events`, with the status the request was answered with (`served`, `denied` or `error`), the route family, the method, whether a credential was present (never its value) and the `Sec-Fetch-Site` value, so a decision to enforce rests on evidence. Events are bounded: one per origin, route, method, status class and credential presence per minute (the suppressed count rides on the next one), and at most 60 an hour per bucket. Non-OPTIONS `served` events on the MCP data plane have their own bucket, so preflight, liveness and failed-authentication floods cannot consume that reserve. Enforcing is a separate operator decision: the criteria are in [`example.env`](example.env). `enforce` also writes a throttled `mcp.auth.denied` audit row with `detail.reason` `origin_not_allowed`.

This does not close DNS rebinding for same-origin GETs: a browser omits `Origin` there, and an absent `Origin` passes. The headers CORS grants on `/metamcp` and `/mcp-proxy` were also corrected (`MCP-Protocol-Version` and `Last-Event-ID` are allowed; `Mcp-Session-Id`, `WWW-Authenticate` and `Mcp-Session-Reinitialize-Required` are exposed to trusted origins).

### Sign-in rate limiting

| Variable | Default | Purpose |
|---|---|---|
| `AUTH_SIGNIN_RATE_LIMIT_MAX` | `20` | Password sign-in attempts allowed per window, per client IP. Unparseable, zero and negative values fall back to the default with a boot warning rather than being honoured — a `0` would refuse every sign-in. Capped at `1000`, above which it is not a bound. |
| `AUTH_SIGNIN_RATE_LIMIT_WINDOW_SECONDS` | `600` (10m) | Length of the fixed window. Same fallback rule: `0` would expire the window on every request and silently remove the limit. Capped at `86400` (24h), so a refused caller is never locked out for longer than a day. |
| `AUTH_SIGNIN_RATE_LIMIT_DISABLED` | unset (limiter on) | Set to exactly `true` to turn the limiter off. Phrased negatively on purpose: unset, empty and misspelled all leave it on. |

`POST /api/auth/sign-in/email` is the only path this covers, and the exclusions are deliberate. SSO entry (`sign-in/social`, `sign-in/oauth2`) and its callbacks carry no credential and are the flows a lockout would break; `get-session` is read on nearly every page render; `sign-out` must never be answered with "try again later"; and dynamic client registration (`/api/auth/register`) already has its own bucket and is what the loopback OAuth pairing depends on.

The key is the edge-supplied client IP (`CF-Connecting-IP`), the same key the failed-auth, registration and `/trpc` limiters use — not `req.ip`, which is one shared in-container address for every caller behind the frontend rewrite and would make the limiter an organisation-wide lockout rather than a bound. **Requests arriving without that header are exempt rather than pooled into one bucket**, for the same reason: a shared bucket would be the lockout. The honest cost is that a caller reaching the origin directly, beside the tunnel, is not bounded by this.

Better-auth's own rate limiter stays pinned off and should not be enabled instead. Its address resolution reads `x-forwarded-for` only and accepts it solely when it carries exactly one entry, so behind a proxy chain every caller collapses into the literal bucket `no-trusted-ip` — at 3 sign-ins per 10 seconds, shared globally.

A refusal is a `429` with a `Retry-After` and writes no audit row (a row per refusal would amplify the writes being bounded); it is reported to the log instead, at most one line a minute, carrying a running total since startup.

#### Per-credential session ceiling

`MCP_MAX_SESSIONS_PER_CREDENTIAL` (default `100`, `0` disables) limits new-session admissions per credential; a credential at the limit gets a `429` on its next `initialize` unless one of its idle sessions can be evicted to make room (see below). Past 80% the gateway logs `Concurrent-session usage high for <method> credential "<name>": N/M live sessions`, and at the limit `Concurrent-session ceiling reached ...`, plus a throttled `client` gateway event.

Those lines now end with a short clause saying what is filling the credential, for example `live: autotask=21, itglue=21, ninja=21 (top 5 of 14 endpoints); in-flight 187, idle 113, oldest idle 1710s`: sessions per endpoint (highest first, at most five names), how many hold a request in flight (an open stream counts) versus idle, and how long the quietest idle one has been silent. Sessions the idle sweeper does not track (SSE) are counted as `untracked`. A mostly-idle, old set means abandoned sessions from a client that never closes them; a mostly in-flight set means open streams. The clause carries counts and endpoint names only, never a session id or a token, is bounded to about 180 characters, is built only when a credential is approaching or at the ceiling, and cannot affect the admission decision (a fault building it just leaves the line without the clause).

At the ceiling, a new session is admitted by evicting the credential's longest-idle StreamableHTTP session instead of being refused, provided that session has nothing in flight (no running request and no open standalone GET stream, which is how a live Claude Code process looks) and has been idle for at least the configured floor. Only the credential's own sessions are considered; an SSE stream is never evicted. The eviction keeps the session's `mcp_sessions` row, so a client that comes back with the id lazily recovers it under the same id, exactly as after an idle-sweeper reap; a request that arrives while the evicted session is still being torn down waits for the teardown, for at most 5 seconds, then recovers (past that bound it gets the reinitialize `404` with a WARN, `Lazy recovery: a ceiling eviction teardown has not finished after 5000 ms; ...`, and the client opens a new session), and two requests that arrive together on one id that is not resident (after an eviction, a sweep or a restart) share a single recovery instead of colliding. The admitting request waits for the evicted session to release its backend connections before taking its own, but for at most 5 seconds: past that it is admitted anyway with a warning (`Session ceiling eviction: the evicted session's teardown on <endpoint> has not finished after 5000 ms; ...`) and the teardown finishes in the background, so a slow backend cannot stall a new session. Each eviction logs `Concurrent-session ceiling: evicted idle session on <endpoint> (idle Ns) for <method> credential "<name>" to admit a new session (N/M)` at INFO, followed by the same live clause, and records a throttled `client` event at `info` level; the `/health/sessions` admin body counts them under `ceilingEvictions`. When nothing qualifies, the `429`, its body and the `Concurrent-session ceiling reached ...` WARN are unchanged, so a log rule on that line fires only for a real refusal.

With eviction enabled, every allowed initialize or SSE stream-open reserves its slot before awaiting the pool, including admissions below the ceiling. Registration replaces that reservation synchronously; failures and client disconnections release it, and a late pool result is cleaned up rather than registered. Initial connects are marked in flight before the first await, so a slow connect cannot become an eviction candidate. A failed eviction transport close still releases the pools before its recovery gate opens. Eviction cleanup and recovery-wait logs omit victim ids and exception values.

Lazy recovery takes part in the ceiling under the rule "evict, never refuse" (ruled 2026-10-06). A returning client whose session is not resident (after an eviction, a sweep or a restart) and whose credential is at its ceiling first evicts one of that credential's idle StreamableHTTP sessions, chosen, reserved and awaited exactly as for an `initialize`, with the same `Concurrent-session ceiling: evicted idle session on ...` INFO line and a `client` event that says it admitted a recovered session rather than a new one. When nothing qualifies it is recovered anyway, over the ceiling, and logs one INFO line, `Session recovery over the concurrent-session ceiling for <method> credential "<name>": N/M live sessions and none idle long enough to evict; recovering it anyway, since a reconnect is never refused.`, followed by the live clause; that line matches none of the ceiling patterns above and records no event, because nothing was refused. A recovery is never refused or failed because of the ceiling, so the ceiling bounds the sessions a credential opens, not every resident one: returning clients can hold a credential above it until the idle sweeper reaps sessions or clients close them. Evictions do not bring it back down, since each one frees a slot for exactly one session. Below the ceiling a recovery reserves its slot like an admission but evicts nothing and logs nothing about the ceiling; with `MCP_SESSION_CEILING_EVICT_IDLE` off it has no ceiling interaction at all. Unlike an admission, a recovery keeps its slot when its client disconnects and still registers the session, as recovery always has; releasing the slot early would let that registration exceed the ceiling without first trying to evict. The hold lasts at most the 5-second eviction wait plus the instance build and connect, which do not wait on a backend.

| Variable | Default | Purpose |
|---|---|---|
| `MCP_SESSION_CEILING_EVICT_IDLE` | on | Kill switch for eviction at the ceiling. `false`, `0`, `off`, `no`, `disable` or `disabled` (any case) restores the plain refusal; any other non-empty value that is not `true`, `1`, `on`, `yes`, `enable` or `enabled` keeps it ON and logs a warning, so check the spelling when using it to roll back. Takes effect when the gateway restarts with the new value (a compose recreate); a running process keeps the environment it started with. |
| `MCP_SESSION_CEILING_EVICT_MIN_IDLE_SECONDS` | `120` | How long a session must have been idle before the ceiling may evict it. Accepts a whole non-negative decimal integer with safe millisecond arithmetic. A malformed, negative or unsafe value falls back to the default; a value below `10` (including `0`) is raised to `10`, each with a warning. The floor keeps newly negotiated sessions out of the eviction set while their clients prepare the next call. |

### OAuth and session lifetimes

| Variable | Default | Purpose |
|---|---|---|
| `OAUTH_ACCESS_TOKEN_TTL_SECONDS` | `86400` (24h) | MCP OAuth access-token lifetime (was hardcoded 1h upstream). |
| `OAUTH_REFRESH_TOKEN_TTL_SECONDS` | `31536000` (365d) | MCP OAuth refresh-token lifetime. Refresh tokens rotate on use, atomically; presenting a rotated-out token again revokes its family. |
| `OAUTH_REFRESH_CLIENT_AUTH` | `log` | Client authentication on the refresh_token grant for a confidential client (`client_secret_post` or `client_secret_basic`; public `none` clients are never affected). `log` checks the secret the way the authorization_code grant does, records the outcome (`verified`, `missing` or `invalid`, never the value) as `client_auth=` on the `[oauth] token issued` line and in the `oauth.token.refresh` audit row, warns on anything but `verified`, and still issues. `enforce` refuses anything but `verified` with 401 `invalid_client` (RFC 6749 section 6) and leaves the refresh token unrotated. Any other value falls back to `log` with a warning; the value in effect is logged at boot. |
| `OAUTH_CIMD_ALLOWED_CLIENTS` | empty (off) | Client ID Metadata Document (CIMD) clients the OAuth server will resolve: comma-separated exact `https://` client metadata URLs (canonical, with a path) and `https://` origins. Empty means off: no URL client id is ever fetched, the authorization server metadata does not advertise `client_id_metadata_document_supported`, and an `https` client id gets the unknown-client answer it gets today. An entry that is not understood (no scheme, `http`, a query, a non-canonical spelling) is dropped with a boot warning and admits nothing. A listed URL is fetched at authorize through the guarded fetch (public addresses only, pinned, no redirects, 5 KiB, 10 s) into an approved `cimd` client row; an unlisted one is refused before any network call, with one fixed answer. A document that names a loopback or private-use callback, a client secret, or a shared-secret method is refused; hosted callbacks must also be on `DCR_REDIRECT_URI_ALLOWED_HOSTS`. Removing an entry stops new authorizations and refreshes (access tokens already issued live until they expire). Advertising the flag steers every CIMD-capable client to a URL client id with no fall back to registration, so read `README-oauth.md` before setting it. |
| `OAUTH_CODE_REPLAY` | `log` | What the token endpoint does when an authorization code is presented a second time (RFC 6749 section 4.1.2). Every redeemed code leaves a short-lived record (about 15 minutes) of the token family it produced, written in the same transaction as the pair. A second presentation that proves possession of the original exchange (same client, same redirect URI, a `code_verifier` matching the stored challenge, and the client secret for a confidential client) writes one `oauth.token.reuse` audit row with `detail.reason` `authorization_code_reuse`, how many tokens of the family were live (`tokens_live`) and whether this request revoked them (`family_revoked`). `log` audits only and revokes nothing. `revoke` also revokes the whole token family, so the first caller's session ends. `off` reads and writes nothing and writes no row. The caller's answer is the unchanged `invalid_grant` in every mode, and a presentation that does not prove possession (a code seen in a redirect URL) changes nothing. Any other value falls back to `log` with a warning; the value in effect is logged at boot. Switch to `revoke` only after the `log` baseline shows no replay from a known client with `tokens_live` above zero. |
| `BETTER_AUTH_SESSION_EXPIRES_IN_SECONDS` | `2592000` (30d) | Better-auth session lifetime. |
| `BETTER_AUTH_SESSION_UPDATE_AGE_SECONDS` | `604800` (7d) | Better-auth session refresh age. |
| `SESSION_LIFETIME` | unset (persistent) | Backend MCP session lifetime; unset = never expire. |

### Connection pool and recovery

| Variable | Default | Purpose |
|---|---|---|
| `MAX_TOTAL_CONNECTIONS` | `100` | Global backend-connection cap (soft LRU bound). |
| `MAX_CONNECTIONS_PER_SERVER` | `5` | Per-backend connection cap. |
| `MCP_SESSION_TTL_DAYS` | `7` | Age after which persisted `mcp_sessions` rows are pruned. |
| `MCP_SESSION_PRUNER_INTERVAL_MS` | `86400000` (24h) | Pruner interval. |
| `MCP_AUTO_NUKE_ON_CAPABILITY_CHANGE` | `true` | Delete capability-stale sessions on first boot after a capability change. |
| `MCP_ACTIVE_HEALTH_CHECK` | on | Health-check active pooled connections, not just idle ones. |
| `MCP_ERROR_PROBE_INTERVAL_MS` | `300000` (5m) | Half-open probe interval for error-gated backends. |
| `MCP_TOOLS_LIST_RENOTIFY` | on | Re-send `notifications/tools/list_changed` to a session whose `tools/list` left out a backend it could not reach, once that backend answers `tools/list` again (one shared probe per backend: 2 s, 4 s, 8 s, 15 s, 30 s, then every 60 s, and at once after any successful connect to it). `off`, `false` or `0` disables it; the error answer for a listing with no tools while a backend was unreachable stays either way. |
| `MCP_TOOLS_LIST_RENOTIFY_MAX_ROUNDS` | 5 | How many times in a row one session is re-notified for one backend whose answer it then failed to re-list (a positive integer; anything else uses the default). At the bound the session keeps its reduced listing, with one WARN, until it reconnects or a listing reaches the backend, which resets the count. |
| `MCP_TOOL_CALL_PROGRESS` | on | Relays a backend's progress notifications to a consumer that sent a `progressToken`, and registers a progress handler on every backend `tools/call` so the stored "reset timeout on progress" setting takes effect. `off`, `false` or `0` restores the previous request exactly (no relay, no handler). See [Tool-call progress, cancellation and timeouts](#tool-call-progress-cancellation-and-timeouts). Read per call, but a changed value needs a container restart, which also ends in-flight calls. |
| `MCP_TOOL_CALL_CANCEL` | on | Passes a consumer's explicit `notifications/cancelled` through to the backend request, and sends the backend a cancel when a progressing call is ended by the total timeout. `off`, `false` or `0` disables both. Closing a consumer's connection never cancels a backend call, with or without this. Same restart rule as above. |
| `MCP_ENDPOINT_PRESENTATION` | on | Per-endpoint presentation (title, instructions, output-schema trim; see [Endpoint presentation](#endpoint-presentation)). `off`, `false` or `0` makes every session, new or recovered, be served exactly as if no endpoint had settings, whatever is stored and whatever a persisted session pinned. It is read at call time but the environment only changes with a restart, and a client already holding a trimmed tool list keeps it until it reconnects. |
| `MCP_LEAN_LISTING` | on | The lean tool listing (see [Lean tool listing](#lean-tool-listing)). `off`, `false` or `0` makes every session, new or recovered, that would have been lean be served the full tool list instead, with its title, instructions and output-schema setting unchanged; it is narrower than `MCP_ENDPOINT_PRESENTATION`, which turns the whole of presentation off. Read at call time but the environment only changes with a restart. A client that is still holding the lean tool list gets `Invalid tool name format` for the four meta tools until it reconnects, and a client that does not honour re-initialization needs a manual reconnect. |
| `MCP_RECONNECT_BACKOFF_INITIAL_MS` / `_MAX_MS` / `_MULTIPLIER` | `1000` / `30000` / `2` | Exponential reconnect backoff schedule (with jitter). |
| `MCP_RECOVERY_RESET_THRESHOLD_MS` | `300000` (5m) | Recent-success window within which a transport drop resets the circuit breaker. |

### Observability and sweeps

| Variable | Default | Purpose |
|---|---|---|
| `LOG_MAX_SIZE_MB` | `50` | In-container log-file rotation threshold. |
| `TOOL_AUDIT_RETENTION_DAYS` | `90` | `tool_call_audit` retention. `0` or negative keeps rows forever (pruning is skipped entirely). Values below `HISTORY_IMMUTABILITY_DAYS` (default `30`) are raised to it at boot with a warning, because migration `0032` makes rows undeletable inside that window. |
| `TOOL_AUDIT_ARGS_SHAPE` | on | Records `tool_call_audit.args_shape` (migration `0039`): only the top-level argument key names this proxy's own final tools/list inputSchema declares (other keys are counted, never named). Snapshots are isolated per proxy (on the OpenAPI bridge, per bridge session, which is one per namespace), replaced after listing and invalidated on list_changed. When a call names a tool its proxy or bridge holds no schema for (a caller that never lists, such as n8n on the bridge, a lazily recovered session, or a snapshot a list_changed cleared), that proxy runs its own listing after the call, through the same chain its tools/list serves, and the row is written once that settles (at most 15 s; the row keeps the call's time). The call itself is not delayed or changed. Such listings attach no list_changed subscriber and change no routing, start at most once a minute per proxy and four at a time per process, and their snapshot is trusted for ten minutes; past a bound, on a failure, or for a name two servers expose, the row stores counts only (`unverified_keys`). Six allowlisted selector keys store their value only when the schema declares an enum or const and the value is a member (and at most 32 identifier characters); a non-member or an unsupported reference or composition stores `?`, and a selector with no enum or const stores `*` (sent, value not from a closed set, so not recorded). Schemas over 256 properties and listings over 5,000 tools store counts only; selector value collections over 256 entries store a marker. No other argument value is recorded. `off`, `false` or `0` stores NULL instead. Rows are write-once, so a wrong shape cannot be corrected afterwards; this is the kill switch. |
| `TOOL_AUDIT_INBAND_CLASSIFY` | on | Classifies a tool's in-band refusal as a failure in `tool_call_audit` (`success=false`, `error_code='inband_error'`, the tool's code in `error_detail`). `off`, `false` or `0` disables that step only; `isError`, unknown-tool and retired-name handling keep working. Rows are write-once, so this is the kill switch for a misclassification. |
| `RETIRED_TOOLS_FILE` | unset | Path of the retired-tool map (JSON). Unset means the redirect is inert and the filesystem is never touched. See [Retired-tool redirect](#retired-tool-redirect). |
| `RETIRED_TOOLS_RELOAD_SECONDS` | `30` | How often the map file is re-checked, on the failure path only (clamped to 5-3600; an invalid value falls back to 30 with a warning). |
| `GATEWAY_EVENTS_RETENTION_DAYS` | `90` | `gateway_events` retention. Floor-clamped to `HISTORY_IMMUTABILITY_DAYS` (default 30) with a boot warning: rows are immutable inside that window at the database level, so a lower value cannot take effect. There is no "keep forever" value. Reclaiming in-window space is a deliberate break-glass act, not a config change — see below. |
| `HISTORY_IMMUTABILITY_DAYS` | `30` | Immutability window of `gateway_events` and `tool_call_audit`, and the floor of both retention knobs. Integer `1`-`36500`; invalid means `30` with a warning. `scripts/ensure-history-window.sh` writes it to the one-row `history_immutability` table (migration `0049`) as the owner connection on every container start, so recreate the container to change it (a sweeper that finds the database enforcing a longer window than its retention prunes at the enforced window and logs a warning). To keep 7 days set this and both retention knobs to `7`. With the runtime role split (`METAMCP_RUNTIME_DB_PASSWORD`) the gateway role is read-only on that table and cannot change the window; with a single database role the window is only as strong as that role, like the triggers themselves. Lowering it weakens the tamper-evidence guarantee for rows older than the new window, by design. |
| `AUDIT_STORAGE_CHECK_INTERVAL_SWEEPS` | `12` | How many 5-minute cleanup sweeps between audit-table storage checks, so the default is hourly. Values below `1` fall back to the default and anything above `288` (24h) is capped, both with a boot warning: there is deliberately no value that turns the check off. The per-check reading is logged at INFO, so it only reaches stdout (and therefore a log shipper) when `LOG_LEVEL` is `info` or `all`; see the note below. |
| `AUDIT_STORAGE_WARN_MB` | `2048` | Per-table size at which the storage check escalates from an INFO line to a WARN plus a `system` event in the gateway history. At most one warning per table per 24h while the condition lasts; a table falling below 90% of the threshold re-arms it. Capped at `1048576` (1 TiB) with a boot warning, so a threshold nothing can reach cannot be used as an off switch. |
| `TOOLS_SWEEP_INTERVAL_SECONDS` | `60` | Periodic tool-definition drift sweep (`0` disables). |
| `PUBLIC_SESSION_TTL_SECONDS` | `86400` (24h) | Idle-time TTL for public StreamableHTTP sessions before reap. |
| `SESSION_SWEEP_INTERVAL_SECONDS` | `300` | Public-session sweeper interval (`0` disables). |

#### Tool-call progress, cancellation and timeouts

- **Progress.** A consumer that sends `_meta.progressToken` on `tools/call` gets the backend's progress notifications back under its own token, in order, before the result (MCP spec, `basic/utilities/progress`). The backend is given the SDK's own token, never the consumer's. The relay belongs to one call: it holds a bounded queue (256 notifications, the oldest dropped beyond that), stops after its first failed send and never fails the call. Progress is flushed before the result for up to five seconds; after that, queued progress is dropped and at most one send already in flight can arrive after the result, which clients ignore for a completed request. A consumer that sent no token gets no progress.
- **Timeouts.** Three settings apply to every backend call: `MCP_TIMEOUT` (per request, 60 s by default), "reset timeout on progress" (on by default; a stored `false` is now honoured, where before the setting was stored and ignored) and `MCP_MAX_TOTAL_TIMEOUT` (now 600000 ms, about ten minutes, by default; an explicitly stored value still wins, so a deployment that saved 60000 on the settings page keeps 60000 until it saves a new value). The SDK checks the total cap only when a progress notification resets the timer, so there is no independent deadline: a call that reports progress can run until the total cap (600 s) plus at most one per-request timeout, and a silent call times out at the per-request timeout. A call that is ended by the total cap also sends the backend a cancel, which the SDK does not do on its own.
- **Cancellation.** A consumer's explicit `notifications/cancelled` aborts the backend request, and the SDK tells the backend to stop. Closing a consumer's connection does not cancel anything: a dropped connection is not a decision to stop, and the gateway lets such a call finish, as it always has. A cancelled call is never recovered or replayed, is logged at INFO ("cancelled by the caller; outcome unknown"), and is audited as `success=false`, `error_code='cancelled'`, `error_detail='outcome_unknown'`. The cancel and the backend's own answer race, so the backend may have finished the work: read a `cancelled` row as possibly executed (a security review must treat it that way), and read the target's state before retrying a write. A caller can label any call it chooses to cancel this way. Known SDK limitation (SDK 1.32.0): the SDK ignores a `notifications/cancelled` whose request id is 0, because it tests the id for falsiness. A client's first request (`initialize`) takes id 0 in the TypeScript and Python SDKs, so a `tools/call` never carries id 0 from them and their cancels work; a client that numbers requests differently and calls a tool as its id 0 cannot cancel it. Recheck this on the next SDK bump.
- **Tool listing pagination.** Every `tools/list` the gateway runs against a backend (the MCP listing, the dynamic tool lookup, the OpenAPI listing and the periodic sweep) uses one guarded loop. A cursor the backend hands out a second time, or more than 50 pages, ends the listing with the pages gathered so far; the listing is served as gathered (de-duplicated by name), one WARN and one persisted `server` event say so (once per server per 10 minutes), a truncated listing is never written to the tool catalog, and a tool lookup that cannot see the whole list answers `backend_unavailable` rather than `Unknown tool`. The OpenAPI listing now follows every page, where it used to read the first.
- **Backend 401 and 403.** A backend that answers the connection handshake with HTTP 401 or 403 is named as rejecting the gateway's credentials in Live Logs, the connect stops after that one attempt (retrying the same credentials cannot help), and the admin `/health/upstream` detail for that server gains `auth_rejected`, `auth_rejected_http_status` and `auth_rejected_at` until the next successful connect. A 401 or 403 answer to one request over a live connection is an answer to that request: it no longer drops the pooled connection for every session, and is named neutrally, because a backend can refuse one caller. A refusal body that quotes connection-loss text never triggers listing or lookup recovery. These events and log lines carry the fixed classification and the status, never the backend's response body.
- **What a caller reads when a backend call fails.** A transport failure (a refused or reset connection, a failed STDIO launch) and an upstream HTTP 401, 403 or 5xx answer reach the caller as one fixed sentence and the status class (`401`, `403`, `5xx` or `transport`), on the MCP path as a JSON-RPC internal error (`-32603`, with `data.statusClass`) and on the OpenAPI bridge as HTTP 500 with the same text in `message`. The raw text stays in the gateway log and the audit row keeps its real class. A backend's own JSON-RPC answer (a validation refusal, a not-found), its `isError` result and the gateway's own errors (an unknown tool, an unavailable backend, an enrollment refusal) are the caller's to read and pass through unchanged, because agents use that text to correct the next call.

#### Audit outcome classes

`tool_call_audit.success` and `error_code` describe the outcome of a proxied `tools/call`. The classifier only reads the result; it never changes what the client receives (the middleware returns the same object).

The Inspector's direct-to-one-server page (`/mcp-proxy/server/*`) relays JSON-RPC between the admin's browser and one server without going through that middleware. It writes one row per `tools/call` all the same, from the answer that crosses the relay (paired with its call by JSON-RPC id within the session), with the same classifier and row shape: `server_name` is the server the page is connected to (its registered name, or `url:<origin>` for a URL no server row matches), `tool_name` is the tool's own name with no `<server>__` prefix, and the caller binding is the signed-in admin (`auth_method='session'`, `user_id`, the request's address and id), as for the namespace Inspector. Arguments are never stored: the row holds their sha256 and the count-only `args_shape`. A caller's `notifications/cancelled` records `cancelled`; a call still open when the session ends records `connection_closed`. If forwarding the call fails without a JSON-RPC answer, the relay records its own error code (`-32001`) and adds `error_detail='outcome_unknown'` when the backend may have run the tool.

| `error_code` | Meaning |
|---|---|
| `NULL` (`success=true`) | The call returned a result with no failure signal. |
| `tool_error` | The result has `isError: true`. `error_detail` carries the tool's code token when the body is an envelope, or `validation` for an argument-validation refusal. |
| `inband_error` | `isError` is unset but the top level of the result's envelope reports a refusal: `error` is `true`, a non-blank string or a non-empty object, or `status` is `failed` or `partial`, or `partial` is `true`. `error_detail` is the tool's code token (a lowercase snake_case code under 48 characters with no id in it), or a fixed marker (`status_failed`, `partial`), or NULL. |
| `unknown_tool` | The call named a tool nobody serves: the gateway's own `Unknown tool` error, a backend's not-found answer, or the filter's unresolved-server denial. |
| `tool_retired` | The retired-tool redirect answered (see [Retired-tool redirect](#retired-tool-redirect)). |
| `backend_unavailable` | The call named a tool on a server mounted in the namespace, but the gateway could not use that server for it: error-gated, no session after the bounded warm-up, no answer to its tool lookup, or the namespace's servers could not be read (including a read that came back without a server that is mounted under the prefix, active and not gated). The tool was not run, and the caller can retry. Over the OpenAPI bridge it answers HTTP 404 (the status a routing miss has always had) with `error: "Backend unavailable"` and `retryable: true`. |
| `cancelled` | The consumer cancelled the call (`notifications/cancelled`). `error_detail` is `outcome_unknown`: the backend may have finished before the cancel landed, so a security review treats the row as possibly executed. `success=false`. Failure-rate queries must exclude this class. |
| `connection_closed` | A call made through the Inspector's direct-to-one-server page (`/mcp-proxy/server/*`) had no answer when its session ended. With `error_detail='outcome_unknown'` the call was sent and the server may have run it, so a security review treats the row as possibly executed; without it the call arrived after the server side had closed and was never sent. `success=false`. Failure-rate queries must exclude this class, as they exclude `cancelled`. |
| anything else | A thrown protocol error: its numeric code (for example `-32001` for a timeout) or its class name. |

The in-band rule inspects the TOP LEVEL only. `error` absent, `null`, `false`, an empty string, a number or an empty collection is a success (a tool may return `error: null` on every success). Nested keys are never read, so a section that degraded inside a good result, a write's failed read-back object and per-item failures inside a list do not mark the call failed. A refusal carried only by `ok: false`, `warning` or `note` is a known false negative.

`success` changed meaning at the deploy that introduced `inband_error`: earlier rows recorded such refusals as `success=true` and cannot be reclassified (rows are write-once). Compare failure rates across that date with care.

`error_detail` is the tool's own code token (or a fixed marker) for a result, and the gateway's own `outcome_unknown` on a `cancelled` row. `cancelled` rows begin at the deploy that introduced explicit-cancel passthrough: they are a step change in the failure count, a failure-rate query must exclude `error_code='cancelled'` (a consumer's own decision is not a tool failure), and they stay in the table after any rollback.

The Live Logs line for an in-band refusal is `<tool> refused in-band: <detail> (<ms>ms)` at level `warn`, deliberately worded without the words that log-based error panels count.

A failed `tool_call_audit` insert loses the row and leaves the tool response alone. The gateway counts every lost row since startup and logs at most one WARN a minute. The line reads `[tool-call-audit] write failed, <n> audit row(s) lost since startup (tool call unaffected): server=<server> tool=<tool> cause=<database error summary>`. The summary includes the error class, safe database identifiers such as SQLSTATE, and any exact allowlisted driver diagnostic. Call arguments, row values and SQL stay out of the line. Each warning names the call that opened the window and gives the cumulative count at that point. Further losses may raise the count before another warning is written. The call itself is still in Live Logs and stdout.

#### Retired-tool redirect

A client that cached an old tool list, or an automation node that still names a removed tool, calls a name nobody serves and gets a bare `Unknown tool`. When `RETIRED_TOOLS_FILE` points at a map file, the gateway answers such a call with what replaced the tool instead:

```json
{ "error": true, "code": "tool_retired",
  "message": "<server>__<tool> was retired on 2026-09-02 and is no longer served. Use <server>__<replacement>(mode=\"x\"). Refresh your tool list (tools/list) if your client cached an older one.",
  "context": { "retired": "...", "since": "...", "replacement": "...", "replacement_call": "...", "also": [], "skill": "...", "hint": "..." } }
```

It is returned as an `isError` result with no `structuredContent` (a client validating that against a cached output schema would otherwise turn the message into a validation failure). Over the OpenAPI bridge it surfaces as the bridge's usual `403` body. One status change to know about: a name in the map that the bridge handler itself throws as `Unknown tool` (no server with that prefix any more) used to answer `404 "Tool not found"` and now answers this `403` redirect, because the redirect is an `isError` result. A name outside the map keeps the `404`, and a backend's own not-found answer was already a `403`.

Properties that make it safe to run in front of live automation:

- **Failure-gated.** The map is consulted only AFTER a call has already failed as an unknown tool: the gateway's own `Unknown tool` throw, a backend's not-found answer for a name the gateway still routes to it, or the filter's fail-closed denial for a server prefix that no longer resolves. A call that succeeds, and every other failure (timeouts, broker errors, validation refusals), passes through untouched with zero lookups. A map entry therefore cannot shadow a live tool; a wrong or stale entry degrades to the old bare error.
- **Executes nothing.** The redirect forwards nothing and is not an alias: the old name still does not answer.
- **Data only, fail open.** The file never influences routing or access. A missing, unreadable or invalid file keeps the last good map (or none) and logs one warning per five minutes. An entry that fails validation is dropped alone with a warning naming it; a wrong version, a non-object root, a file over 262144 bytes or more than 500 entries rejects the file.
- **Recorded.** The audit row is `error_code='tool_retired'` (`success=false`), so retired-name traffic by consumer is one SQL query even when the caller swallows the failure.

File format (version 1): `{"version": 1, "retired": {"<server>__<tool>": {"since": "YYYY-MM-DD", "replacement": "<server>__<tool>" | null, "args": {"mode": "..."}, "call": "...", "also": ["<server>__<tool>"], "skill": "...", "hint": "..."}}}`. `since` is required and must be a real, non-future date; at least one of `replacement`, `also`, `skill` or `hint` is required. Limits: `args` up to 4 keys (`[a-z_]{1,24}` to `[A-Za-z0-9_|.-]{1,80}`), `call` 160 characters, `also` 4 names, `skill` 80, `hint` 280, no control characters. Mount the file's DIRECTORY read-only rather than the file itself: replacing a checked-out file replaces its inode, and a single-file bind mount would keep serving the old content.

#### Timeout adjudication hint

When a `tools/call` times out (`-32001`), the client now receives the same error with added text: the outcome is unknown (the tool may have applied the change, partly applied it, or still be finishing), and for a tool that changes anything the caller should read the target's current state before retrying. The text names no actor and no duration, because a backend can raise the same `-32001` with the same data shape (Sol review, 2026-10-02). The MCP SDK client does send `notifications/cancelled` on a timeout and a Python SDK backend acts on it, but whether the cancel landed before, during or after the work cannot be known at the gateway, so the text claims neither "cancelled" nor "not cancelled" (an earlier wording said the call was not cancelled, which was false). Errors with either SDK timeout message and its numeric `data.timeout` or `data.maxTotalTimeout` shape are annotated, including backend-raised errors with that shape; an unknown-session `-32001` remains unchanged. The call is still never re-sent by the gateway.

**Break-glass on `gateway_events` and `tool_call_audit`.** Both carry the same 30-day window (migrations `0031` and `0032`), so the same rules apply to each. Nothing in the application can delete a row inside that window, and that includes the retention sweepers: a `DELETE` that touches even one in-window row raises, and the raise rolls back the entire statement, so a mixed-range prune reclaims nothing rather than partially succeeding. That rollback is why both retention variables are floor-clamped rather than trusted: an under-range setting would stop pruning altogether instead of shortening it. Reclaiming space early therefore requires a superuser at the database — `ALTER TABLE <table> DISABLE TRIGGER <table>_no_recent_delete`, or `SET session_replication_role = 'replica'` for the session — and re-enabling afterwards. Treat that as an audit-worthy act: it is the one operation that can remove evidence these tables exist to preserve, it leaves no trace in the table itself, and the ordinary answer to a full disk is to lower the retention variable toward its floor and wait for the window to pass.

**Audit storage tripwire.** Because that answer takes up to 30 days to have any effect, the useful defence against unbounded growth is noticing early rather than reacting late. The cleanup sweep therefore measures all three audit tables every `AUDIT_STORAGE_CHECK_INTERVAL_SWEEPS` ticks (hourly by default) and logs one line per table:

```
[audit-storage] table=gateway_events est_rows=1284310 total_bytes=612368384 total_mb=584.0 threshold_mb=2048
```

The figures come from `pg_class.reltuples` and `pg_total_relation_size`, never from `count(*)`: a count would be a sequential scan of exactly the table that got too big, so the monitor's cost would grow with the problem it is watching for. `est_rows` reads `unknown` until a table has been analyzed, which is honest rather than a zero. When a table reaches `AUDIT_STORAGE_WARN_MB` the same line escalates to a WARN and a `system` event is written to `gateway_events`, so the warning shows up in the Live Logs **History** view alongside everything else the operator already reads, not only in whatever collects container logs. That warning repeats at most once per table per 24 hours, and a table that falls back below 90% of the threshold re-arms for an immediate warning on its next crossing. There is no write-side rate limit on these tables by design: capping the writes would mean choosing at write time which security records to drop, and a dropped record is unrecoverable in exactly the tables that exist to be complete.

**Set `LOG_LEVEL=info` if you want the per-check reading in your log stack.** The hourly line is logged at INFO, and the console mirror only carries INFO when `LOG_LEVEL` is `info` or `all`; the default when `LOG_LEVEL` is unset is `errors-only`, whose floor is WARN. On a default-configured deployment the reading therefore lands in the in-container application log but never on stdout, so nothing shipping container logs will see it. The threshold warning is a WARN and clears that floor at every setting except `none`, and its `gateway_events` row is written regardless of `LOG_LEVEL` at all: the escalation is deliberately not dependent on logging configuration, which is why it is the layer that carries the signal that must not be missed.

## Concepts

The core model is unchanged from upstream.

- **MCP Server** — a configuration telling MetaMCP how to start or connect to an MCP server (STDIO via `uvx`/`npx`, or remote SSE/StreamableHTTP). This fork refuses STDIO servers unless `ALLOW_STDIO_SERVERS=true`, which is meant for local development (see `example.env`). STDIO servers support raw env values, `${ENV_VAR}` references resolved from the container, and auto-matching of same-named env vars.
- **Namespace** — a group of MCP servers. Enable/disable servers or individual tools, apply middleware, and override tool names/titles/descriptions or attach annotations per namespace.
- **Endpoint** — a public surface bound to a namespace, hosted over **SSE**, **Streamable HTTP**, or **OpenAPI**, with **API-key** or **OAuth** auth. Multiple servers in the namespace are aggregated into one endpoint.
- **Middleware** — intercepts and transforms MCP requests/responses at the namespace level (e.g. "filter inactive tools"). This fork adds a tool-call **auditing** middleware.
- **Inspector** — the MCP inspector with saved server configs, for debugging your endpoints in place. Administrators can also point it at a namespace, or at an endpoint, which previews that endpoint's namespace through the admin session: the endpoint's own presentation, authentication, access groups and rate limits are not applied, and tool calls are real and audited as admin session calls. A JSON-RPC traffic panel shows the messages on the current connection. It lives in the browser tab only (the server does not save it), and its download leaves params and results out unless you turn that off.

### Endpoint presentation

What a client is told when it connects to an endpoint, and how its tool list is shaped, can be set per endpoint, from a **Presentation** panel on the endpoint's edit dialog:

- **Title**: one line, up to 80 characters, sent as `serverInfo.title`. It is display text only; the server `name` the gateway's own routing checks compare never changes.
- **Instructions**: up to 1500 characters, TAB and line breaks allowed, sent as the `initialize` result's `instructions`. Models read it, so treat it as guidance you are publishing: no secrets, no client data.
- **Leave output schemas out of the tool list**: `tools/list` omits each tool's `outputSchema`. On the largest namespaces most of the listing's bytes are output schemas, so a client that loads every tool up front gets a much smaller list. Tool results are not changed, and a client that validates results against an output schema it was shown has none to validate against.

- **Tool list**: the full list (the default) or the lean list, described under [Lean tool listing](#lean-tool-listing). A lean endpoint's instructions always begin with a short paragraph that describes the search, describe and call workflow, followed by the administrator's own text after a blank line.

Control characters, text-direction overrides, zero-width characters and other invisible format characters are refused in both texts, and an empty text means none.

Properties worth stating plainly:

- **Only a human administrator can read or write these settings**, from a browser session. They are deliberately in neither admin-plane procedure set, so an admin-plane API key of either scope is refused (the same posture as tool overrides), and a member cannot open the panel.
- **No settings means today's behaviour.** The settings live in their own table (`endpoint_presentation`, migration `0044`, one row per endpoint and only while something is non-default), so an endpoint that has none is served byte for byte as before, and clearing every setting deletes the row. Deleting an endpoint deletes its settings; a `BOOTSTRAP_RECREATE_USER` recreate removes the endpoints it owns and so resets them to the defaults along with them.
- **A session keeps what it started with.** The settings are read once, when a session is created, and the part that changes behaviour (the trim and the tool list mode) is stored with the session row, so a client that returns after a gateway restart recovers its session as it was created, whatever has been edited since. A save therefore reaches only sessions that start afterwards. Title and instructions are sent only at `initialize`, which a recovered session skips.
- **Everything is audited, including the text.** Each save writes an `endpoint.presentation.set` row to the audit log with the previous and the new values, the instructions' length and a hash of them. The log is immutable, so the text stays there; that is why the panel says not to put anything secret in it. The text never goes to an ordinary log line.
- **Reading the settings can never block a connection.** If the database read fails, the session is created with the defaults and one warning is logged.
- **Two ways to turn it off.** Clearing or unticking in the panel stops new sessions from getting the setting and leaves running ones alone. `MCP_ENDPOINT_PRESENTATION=off` (then a restart) is the emergency lever: every session, recovered ones included, is served as if no endpoint had settings. A client that was already holding a trimmed tool list keeps it until it reconnects.
- **MCP connections only.** The settings apply to the Streamable HTTP and SSE transports. The OpenAPI view of an endpoint and the admin Inspector are not affected.
- **Capabilities do not change**, so the capability hash that gates lazy session recovery is untouched and no persisted session is invalidated by this feature.

Rate limits are a property of the endpoint, not of presentation. An endpoint created through the admin UI (or `endpoints.create` with no explicit setting) gets a per-credential limiter by default, 600 requests per 60 seconds per credential, which counts HTTP requests of every kind, `tools/list` included; an endpoint whose limiter is switched off has none.

### Lean tool listing

A client that loads every tool definition before it does anything pays for the whole catalog on every task, and the largest namespaces list hundreds of kilobytes. A lean endpoint lists four tools instead, and the model finds the one it needs:

- `search_tools`: describe the task in a few words. It ranks the endpoint's tools by their names, server prefix, parameter names and enum values, and descriptions (BM25 over those four fields), so "reset user password" finds a tool whose words sit in its description and its `mode` values. It returns up to 10 matches by default and 25 at most. Every match says whether it is `read_only` and `destructive` and which meta tool runs it (`runs_with`); `detail` chooses names, short descriptions (the default) or input schemas, and schemas are given only for five matches or fewer and only while the answer stays small. The answer also says how many tools and servers the endpoint has, and how many servers could not be reached (a count, never names).
- `describe_tool`: the full definition of up to 10 tools by exact name, with its annotations and `runs_with`. A name the policy hides from this caller (inactive, curated off, retired, or not on an allowlist) is simply not found, and its suggestions come only from tools the caller can see. Output schemas are returned only when `include_output_schema` is true, because one tool's output schema can be most of its listing entry.
- `call_tool` runs one tool by its exact full name, but only a tool whose effective `readOnlyHint` (after the namespace's annotation overrides) is true, and it is itself annotated read-only. Asked for any other tool, it answers with a tool error that names `call_write_tool`. That is a routing answer, not an access refusal: the same session reaches the tool through the other meta tool, where the namespace policy decides. If the name leads to a different tool by the time the call runs (an override was rebound after the verdict), it answers with a tool error that says the tool changed and to search or describe again, and nothing runs.
- `call_write_tool` runs any tool by its exact full name and carries the MCP default annotations (not read-only, destructive, not idempotent, open world), so a client that asks before running a write tool asks here.

The reason for two call tools: a client that gates on hints treats a read-only tool as safe to run without asking. One call tool that could run anything would either have to claim read-only, and let one approval cover every write tool on the endpoint, or claim the defaults and make every read prompt.

How it relates to the rest of the gateway:

- **A call is the real call.** `call_tool` and `call_write_tool` are rewritten into an ordinary `tools/call` for the real tool name and enter the middleware chain at its top, so the audit row, the retired-tool redirect, override alias resolution, the namespace policy and mount filter and the timeout hint all see the real tool, exactly as for a direct call, and the request's `_meta` (a progress token included) is kept. A call with no arguments stays a call with none, so its audit `params_hash` is null as a direct call's is. A meta call can never name another meta tool. The backend sees the original tool name and arguments. A direct call by a real tool name keeps working in a lean session.
- **Search is not authorization.** Search, describe and the read-only check of `call_tool` read a snapshot of the policy-filtered listing. It lives at most one second (the same lifetime as the policy filter's own caches), is shared by concurrent calls so a session costs at most one real backend listing per second, and is dropped on every backend list-changed and mount event and whenever the namespace's tool overrides change (a name, an alias or an annotation override), so a search or describe after that change shows it. It can lag a change to the policy for that long and it never grants anything: execution is decided by the chain's live filter at call time, which has its own one-second caches and the setter's cache clear, exactly as for a direct call. `call_write_tool` does not read the snapshot at all. Because `call_tool` needs the hints, a call made more than a second after the last search lists once first.
- **A read-only verdict is about one tool.** When `call_tool` decides a name is read-only, it records the snapshot's original tool name, backend UUID and validity check on the call's own context. The chain checks the resolved name immediately after alias resolution, then checks again with the selected backend UUID immediately before every backend send, including a recovery retry. An alias rebinding or a replacement backend reusing the same prefix refuses the call with a tool error saying to search or describe again. A snapshot invalidation after classification (a backend reconnect, a mount change, an override change) revokes the verdict too, because a same-target annotation change cannot be seen by identity. Revocation alone does not mean the tool changed, though, so a revoked verdict is not refused blind: the call reads a fresh listing once at each of those two check points, and the verdict is given again only if the same requested name still stands for the same full tool on the same backend UUID, read-only by the FRESH hints, in a listing nothing has invalidated since it loaded. Anything else is refused as changed, and a catalog that cannot be read in time is refused with the catalog-unavailable answer. An identity difference or missing proof is refused at once, whether or not the verdict was also revoked. The wait is bounded by `MCP_MAX_TOTAL_TIMEOUT` (ten minutes by default, counted from when the wait starts and not restarted), ends at once on the consumer's explicit cancel (not with `MCP_TOOL_CALL_CANCEL=off`, and never for a closed transport), and never aborts the shared catalog load another caller may be waiting on. The router checks once more, in the same step as the send, after any wait. Late database reads cannot refill the cleared override cache. A failed override lookup supplies no read-only identity. Nothing is sent by a refused attempt, and the audit row records the refusal; a call that passes writes its usual row for the real tool. The record travels with the call, never in state shared by concurrent calls or sessions. `call_write_tool` needs no such check: it may run any tool the session may run, and no verdict is spent on it.
- **Audit and logs.** Each real call writes its usual audit row under the real tool name. Search and describe write no audit row (they run nothing and store no arguments); each logs one `system` event from server `gateway` with counts and a duration only, never the query or a name.
- **List changes.** A lean session's advertised list never changes, so it is never sent `notifications/tools/list_changed` (it still advertises that capability, so the capability hash that gates session recovery does not move). The next search sees the change instead. A degraded listing arms no re-notify watch for a lean session.
- **Not affected:** the OpenAPI view of an endpoint and the admin Inspector.

Properties and costs to weigh before turning it on:

- **Per-tool client controls do not see the real tool.** Approval prompts, deny rules and hooks in a client that are keyed on real tool names see only `call_tool` or `call_write_tool`. The per-tool hints are available through `describe_tool` and the search results only.
- **Rate limits.** If the endpoint has rate limits enabled, one task costs about three requests (search, describe, call).
- **Search is lexical.** It matches words, not meaning; parameter names, enum values and descriptions are indexed, and a query with no match says so and lists the servers.

**Rollout: a lean twin, never an existing endpoint.** Lean is meant for clients that load every tool, and is offered as a separate endpoint (a twin) on the same namespace. Sharing a namespace does not copy an endpoint's access settings or credential grants, and an endpoint created at defaults is public and unrestricted, so a twin created without them is a wider door than the one it copies. Before any consumer is pointed at a twin:

1. Reproduce the source endpoint's authentication modes, its scoped-key requirement, its access-group links and its rate settings on the twin.
2. Grant only the intended credentials access to the twin.
3. Read both endpoints back and compare them row by row.
4. Check that an intended consumer succeeds on the twin and an unauthorized one is refused on both endpoints.

Creating an unrestricted twin is not an acceptable shortcut, and no existing endpoint changes its listing mode. Before enabling it for a consumer class, take a connection census, confirm none of the consumers uses deny rules, approval allowlists or hooks keyed on real tool names, and run a representative set of queries on a canary to see that the right tool is among the first three matches.

**Turning it off.** Choosing the full list in the panel (or clearing the endpoint's settings) stops new sessions from being lean and leaves running lean sessions alone. `MCP_LEAN_LISTING=off` (then a restart) is the emergency lever: recovered lean sessions also present the full list, and a client still holding the lean tools needs to reconnect (a connector that does not honour re-initialization needs a manual reconnect). The switch leaves title, instructions and the output-schema setting alone; `MCP_ENDPOINT_PRESENTATION=off` turns off all of presentation, lean included.

## Connect a client

Endpoints are remote (SSE / Streamable HTTP / OpenAPI). Example Cursor `mcp.json`:

```json
{
  "mcpServers": {
    "MetaMCP": {
      "url": "http://localhost:12008/metamcp/<YOUR_ENDPOINT_NAME>/sse"
    }
  }
}
```

STDIO-only clients (e.g. Claude Desktop) need a local proxy. `mcp-proxy` works with MetaMCP's API-key auth (`mcp-remote` does not):

```json
{
  "mcpServers": {
    "MetaMCP": {
      "command": "uvx",
      "args": [
        "mcp-proxy",
        "--transport", "streamablehttp",
        "http://localhost:12008/metamcp/<YOUR_ENDPOINT_NAME>/mcp"
      ],
      "env": { "API_ACCESS_TOKEN": "<YOUR_API_KEY>" }
    }
  }
}
```

Notes: use the API key in an `Authorization: Bearer <API_KEY>` header (the `?api_key=` query param works for Streamable HTTP and OpenAPI, not SSE). Replace `<YOUR_ENDPOINT_NAME>` and the key (format `sk_mt_...`).

## Authentication

- **Better Auth** for frontend and backend (tRPC), with session cookies enforcing secure internal proxy connections.
- **API-key auth** for external access via `Authorization: Bearer <api-key>`.
- **MCP OAuth** on exposed endpoints (MCP Spec 2025-06-18), with this fork's refresh-token grant and configurable TTLs.
- **RBAC** — `admin` vs `member` roles; destructive and config mutations are admin-gated (see [What we added](#what-we-added-over-upstream)).
- **OIDC / SSO** — Auth0, Keycloak, Azure AD, Google, Okta, etc., with PKCE and separate UI/SSO registration controls. See [`CONTRIBUTING.md`](CONTRIBUTING.md#openid-connect-oidc-provider-setup).

### Access groups

By default an OAuth-authenticated user reaches every public endpoint on the gateway: endpoint access is gated on ownership only, so a public endpoint admits anyone who has completed an authorization flow, and an API key reaches every public endpoint its scope allows. On an estate that publishes one connector per business system, that means one login, or one key, reaches all of them.

Access groups narrow it. A group is a named, reusable set of people; endpoints are mapped to groups; and an individual endpoint opts in with a **Restrict to access groups** switch. Once an endpoint is restricted, a caller reaches it only if they are an administrator or belong to at least one group mapped to it. Anyone else gets `403` with a single fixed message that names no endpoint and no group.

Who "the caller" is depends on the credential:

| credential | judged as |
| --- | --- |
| OAuth sign-in | the signed-in user |
| API key, gateway-wide or scoped to one endpoint | the key's **owner**: an administrator, or a member of a group mapped to the endpoint |
| API key with no owner (a public key) | nobody, so it is refused on a restricted endpoint |

A key is a person's credential, so it reaches what its owner reaches and no more. One key per person keeps working across every endpoint that person may use, because restricting an endpoint does **not** turn on the endpoint's separate *require scoped API key* switch (which only decides whether gateway-wide keys are accepted at all, and stays an independent choice). A key aimed at an endpoint outside its scope still gets its own scope message before any group question is asked, and a disabled owner gets the account refusal. The gate is inert only on an endpoint that accepts neither OAuth nor API keys, and the admin UI labels that case rather than reporting a bare "restricted".

Administered from **Access Groups** in the sidebar (administrators only), plus an **Access** panel on each endpoint's edit dialog showing the switch and the groups currently mapped to it. Group create/update/delete, membership changes, endpoint mappings and the restriction switch each write an `audit_log` row; so does a refused request, with the key and its owner named for a key. An `operator`-scope admin-plane key can make the same changes without a browser (see [Admin-plane API keys](#admin-plane-api-keys)); its audit row is written in the change's own transaction.

Five properties worth stating plainly, because each is a deliberate boundary rather than an omission:

- **A namespace with a restricted endpoint refuses new open routes, for every writer.** The rule is one-sided and covers one question only: once any endpoint over a namespace is restricted, no write may add an unrestricted route over that same namespace. Every writer is held to it (an administrator's session, an admin-plane key and `BOOTSTRAP_ENDPOINTS`), in one transaction under a per-namespace lock with the endpoint re-read under its row lock. Creating an unrestricted endpoint (public or private) there is refused. Moving any endpoint onto such a namespace is refused, because a restricted endpoint's group mappings would move with it. Opening an endpoint while another over its namespace stays restricted is refused; to open the last one, open or delete the others first. For an admin-plane key, moving a restricted endpoint out of its namespace is judged as opening that namespace, since the namespace loses a guard: it is refused unless another restricted endpoint stays over the source namespace or the key's own 24-hour rollback applies (see [Admin-plane API keys](#admin-plane-api-keys)); a person keeps the right to move any endpoint. A move built on a stale read is refused as a retryable conflict. Each refusal is a coded `409` (or `403` for the admin-plane opening rule) with a fixed sentence, never `success: false` inside a `200`. Restricting is always allowed. Mappings are never copied: a new restricted endpoint admits administrators only until a group is mapped to it, which is the sequence the operator's group tooling uses.

  What the rule does not do: it does not repair an unrestricted endpoint that already serves a restricted endpoint's namespace, and it does not cover a different namespace that mounts the same server, so a writer, an admin-plane key included, can still create a second namespace over that server and an unrestricted endpoint over it. It stops a mistake and a one-call opening, not a caller determined to expose a server. Census the namespaces and endpoints over a server before relying on a restriction as its only protection.

- **It is opt-in per endpoint.** With no endpoint restricted, upgrading changes nothing for existing callers. An endpoint that is already restricted starts applying its groups to API keys on upgrade, including endpoint-scoped keys: review those keys' owners before deploying, because ownerless keys and keys owned by non-members who are not administrators will stop working there. On an unrestricted endpoint the gate costs one boolean read and no query.
- **A key is only as wide as its owner.** Where a key's owner is an administrator, the key passes every restricted endpoint, as the administrator would; that is how service accounts that run automation keep working. Where a key is owned by a shared account, the groups cannot tell the people who share it apart. Give each person their own key and keep shared accounts for machines. Before restricting an endpoint, list its active keys and check each owner: a key whose owner is neither an administrator nor in a mapped group, and every key with no owner, stops working there.
- **Groups gate whole endpoints, not individual tools.** There is no per-tool grant, and adding one is not planned. The supported way to give an audience a narrower tool set is the one this platform already has: curate a second namespace containing only the tools they should see, publish a second endpoint over it, and map the group to that endpoint.
- **Rolling back needs a step first.** An image from before this change exempts API keys from groups. Before running one, set *require scoped API key* on every restricted endpoint and deactivate any scoped key whose owner would not be entitled, or disable API-key authentication while keeping OAuth enabled on those endpoints; scoped-only alone does not protect a restricted endpoint from an already-issued scoped key whose owner is not entitled. Pause agent mints and changes to owner roles while preparing and rolling back.

Membership decisions are cached in-process for 60 seconds, per owner and endpoint whether the owner arrives by OAuth or by key, and dropped immediately when any group or endpoint mapping changes, so a revocation of membership takes effect on the caller's next request. A role change is not wired to that invalidation: a demoted administrator's token or key keeps passing a restricted endpoint for up to 60 seconds in each backend process. Across multiple backend replicas the cache is per-process, and 60 seconds is the worst-case convergence. A disabled account is checked on every request and is not affected by the cache.

One limit worth knowing: the gate runs per request, so restricting an endpoint does not disconnect a notification stream that is already open. No tool call can land through it, because every call is a fresh request that re-runs the gate, but `list_changed` and log notifications keep flowing on that connection until the client disconnects.

### API-key IP allowlists

An API key normally works from any address, so a key that leaks works for whoever holds it. An IP allowlist binds a key to the networks its real caller uses. It applies to API keys only: OAuth sign-ins (MCP connectors, browser and SSO sessions) are never evaluated against it.

Each key either has its own list (`api_keys.allowed_cidrs`) with its own mode, or has none and follows the **global** list and mode. A mode is one of:

| mode | effect on a request from an address outside the list |
| --- | --- |
| `off` (default) | nothing is checked |
| `audit` | the request is served and a throttled `apikey.ip.would_deny` audit row is written |
| `enforce` | the request is refused with `403` and the same generic message other credential refusals use, and a throttled `apikey.ip.denied` audit row is written |

Both rows carry `detail.reason = "api_key_ip_not_allowed"`, the surface (`data_plane`, `oauth_introspect` or `admin_plane`), the policy source (`key` or `global`) and why the address failed (`not_in_list`, `missing`, `unparsable`). Rows are throttled to one per key and address per ten minutes, plus a per-key budget per window, with the suppressed counts carried on the next row, so a refused caller cannot flood the append-only audit table.

Where it is checked: inside both key validators, so it covers the data plane (`/metamcp/*`, both API-key branches), `POST /oauth/introspect` and the admin-plane bearer on `/trpc`. The admin UI's `apiKeys.validate` helper deliberately does not check it. The client address is `CF-Connecting-IP` (see the trust note in `middleware/audit-context.middleware.ts`); `X-Forwarded-For` and the socket address are never used. Under `enforce`, a request with no readable address is refused.

The one exemption is explicit: a list holding both `0.0.0.0/0` and `::/0` admits any address and also a request with no address, for callers with no stable address such as CI runners.

On the data plane, an IP refusal is evaluated before the plane, account and endpoint-scope checks, so a holder from the wrong address learns nothing about the key; on `/trpc` the check runs after the plane check, so a data-plane key presented there gets the usual 401. An IP refusal is not counted by the failed-credential rate limiter, because the credential itself is valid.

It ships inert: every existing key follows the global policy, whose mode is unset (`off`). Administrators manage policies on the **API Keys** page (an **IP policy** column and editor in the admin table, and a **Global IP policy** panel above it) or through the admin-only tRPC procedures `apiKeys.setIpPolicy`, `apiKeys.getGlobalIpPolicy` and `apiKeys.setGlobalIpPolicy`; each write emits an `apikey.ip_policy.set` or `config.api_key_ip_policy.set` audit row with the old and new value. `apiKeys.listAll` shows each key's list, mode and `last_used_ip` (the address of its last request, updated with `last_used_at`). The server refuses `enforce` with an empty list, a per-key mode without a per-key list, and any entry that is not a valid CIDR (including one with host bits set). `API_KEY_IP_POLICY_DISABLED=true` turns all IP evaluation off process-wide (see `example.env`).

### Admin-plane API keys

An admin-plane key (a "control-plane" key) authenticates on `/trpc` with `Authorization: Bearer` as its owning administrator, for automation that has no browser. It is refused on the data plane, and a data-plane key is refused on `/trpc`. Only an administrator can create one, in the admin UI, and the key's **scope** is chosen then and can never be changed:

| scope | what it may call |
| --- | --- |
| `sync` (the default, and what a CI credential should hold) | exactly 10 procedures: the config reads (`config.getMcpTimeout`, `config.getMcpMaxTotalTimeout`), `endpoints.list`, `mcpServers.list`, `.create` and `.update`, `namespaces.list`, `.get` and `.getTools`, and `tools.getByMcpServerUuid` |
| `operator` | those 10, plus 34 more: the key and policy tooling (`apiKeys.listAll`, `.deactivate`, `.create` under the rules below, `.setIpPolicy`, `.getGlobalIpPolicy`, `.setGlobalIpPolicy`), the narrow lifecycle of a data-plane key (`apiKeys.reactivate`, `.rename`, `.remove`, with `.removalImpact` as the read a removal is prepared from), the server error reset (`mcpServers.resetErrors`), provisioning (`endpoints.create` and `.update`, `namespaces.create`, `.update`, `.refreshTools` and `.updateToolStatus`), access groups and who they admit (`accessGroups.create`, `.update`, `.delete`, `.addMember`, `.removeMember`, `.addEndpoint`, `.removeEndpoint`, `.setEndpointRestricted`, with `.getEndpointAccess` as the read-back), a namespace's tool policy (`namespaces.setToolPolicy`), four read-only lists (`users.list`, `oauthClients.list`, `accessGroups.list` and `.get`), two reads for verifying its own work (`audit.list` and `apiKeys.operatorCapabilities`) and the bounded diagnostic history (`logs.history`) |

Both sets are pinned in `packages/trpc/src/trpc.ts` (`ADMIN_PLANE_SYNC_PROCEDURES`, `ADMIN_PLANE_OPERATOR_PROCEDURES`) and in the tests, and the sync tooling that calls them pins a copy that must change in the same step. A third list there, `ADMIN_PLANE_HUMAN_ONLY_PROCEDURES`, names every other procedure, and a test fails when a procedure is added to the router without being placed in exactly one of sync, operator-only or human-only. Every other procedure answers `FORBIDDEN` ("This procedure is not available to an admin-plane API key.") for either scope, including the broad key `update` and `delete`, re-activating, renaming or deleting an admin-plane key, disabling, deleting or changing the role of a user, OAuth client decisions and auth settings: those stay a human administrator's act in the UI. A key whose scope is missing or unrecognised is treated as `sync`. Migration 0043 adds the column with every existing key set to `sync`, so a deploy only removes reach.

**Servers: what an admin-plane key reads, and what an operator key may write.** A stored server carries its connection (command, arguments, environment, URL, headers) and a gateway credential, and a URL's path, query or fragment can carry a credential as well as its user info. An admin-plane key of either scope never receives any of it. Every server object it reads or receives back (`mcpServers.list`, the `create` and `update` replies, and the servers embedded in `namespaces.get`; `listAll` and `get` are human-only and stay refused to a key) keeps its `env` and `headers` names with every value an empty string, and carries no command (`null`), no arguments (`[]`) and no URL (`null`); the stored bearer token is `null` in every reply, for everyone. What the tooling works from is the name and the uuid. The level is decided by the router from the verified caller (the admin-plane origin the backend sets only from a key row it has verified, never the owner's role and never anything in the request) and handed to the implementation and both server serializers as a required argument: an unrecognised value reads as no connection at all. A person signed in as an administrator sees the stored connection as before, and a member sees none, as before.

An **operator-scope** key cannot create a server (`mcpServers.create` is refused `403` with the rule `operator_server_create`) and cannot send the full `mcpServers.update`, the request that carries a type and a URL or command (refused `403`, `operator_server_connection_change`); each refusal writes a `denied` audit row before anything is read or written. A server's address and connection are declared in the reviewed servers file and applied by the configuration sync, which holds the **sync scope** and keeps both procedures. The operator scope keeps rename and description through a strict request variant of the same procedure, `{uuid, metadata_only: true, name?, description?, reason?, run_id?}` with at least one of `name` or `description`: any other key (a connection field, an owner, an unknown name) rejects the whole request with `400`, it is never dropped, and a request that carries `metadata_only` is never read as the full variant. The write locks the row, judges the owner rule on the locked row, and sets only the name and the description. The sync scope may send either variant, and a person's full update is unchanged. `apiKeys.operatorCapabilities` reports the two behaviours as `markers` (`server-reads-redacted-v1` and `server-update-metadata-only-v1`), so a consumer that depends on one can refuse to send its request to a gateway that lacks it; an older gateway has no `markers` field, which a consumer reads as none. Neither the procedure sets nor the contract version changes.

**Server names are unique within an owner scope, for every caller.** `mcpServers.create`, the full `mcpServers.update` and the metadata-only update refuse a write that would give a second server the name another server holds in the same owner scope: a coded `409` (`CONFLICT`) with one fixed sentence that names no server and no owner, and, for an admin-plane key, a `denied` audit row naming the rule `server_name_taken`. A server with no owner (a public server) is one scope; the database's unique rule on name and owner treats a NULL owner as distinct, so it does not cover it. The check runs under a lock on the name, taken before the server's row lock, so two writers of one name are judged one after the other and exactly one of them wins. Only a write that puts a server under a name or an owner scope it was not under is judged: a duplicate that already exists is not repaired, and either row can still be re-saved or described.

**What an operator key may create.** `apiKeys.create` from an operator key creates one narrow kind of key and refuses everything else, on the server, whatever the request says. The new key is a data-plane key (never an admin-plane key of either scope, never an acts-as key, never a public key); its owner is named explicitly and must be an existing, enabled user; it is scoped to exactly one public endpoint, which may be a restricted one only when the key's owner is an explicit member of a group mapped to it (an administrator's role alone does not count when the key is minted), or it is gateway-wide, which is refused for an administrator owner because it would reach every restricted endpoint (for any other owner, what it reaches is decided on each request by the owner's groups); it is created already locked with an `enforce` IP list of one to eight entries, each IPv4 `/24` or narrower and IPv6 `/48` or narrower (IPv4-mapped IPv6 is counted at its IPv4 width), and is refused while `API_KEY_IP_POLICY_DISABLED=true`; and its name is unused by any key of that owner, inactive keys included, and by any admin-plane key, whoever owns it. The key, its policy and one `apikey.create` audit row are written in one transaction, and the value is returned once and appears in no log or audit row. Refusals are one fixed sentence per rule, including a request the input schema refuses (the caller gets the rule's sentence, not the schema's issue list), and each one is recorded as a `denied` `apikey.create` audit row that names the rule and nothing of the request. A human administrator's create is unchanged except that it also accepts the optional `ip_policy` and, for an admin-plane key, the scope.

**Containment and rails.** `apiKeys.deactivate` takes a uuid, refuses the calling key, and cannot re-activate, rename or delete (see the key lifecycle below, data-plane keys only). `apiKeys.setIpPolicy` and `setGlobalIpPolicy` refuse an admin-plane key leaving itself an `enforce` policy its own request address is not inside (also when it follows the global policy). `endpoints.create` refuses `createMcpServer: true` from an admin-plane key, because the companion server mints a key.

**The IP rail.** An admin-plane key may only narrow an admin-plane key's IP policy, its own included: the new policy must be `enforce`, with a list of its own that is not the any-IP exemption and admits no address the current effective policy does not. The comparison is between address sets (IPv4 and IPv6 in one space, IPv4-mapped IPv6 counted as the IPv4 it admits, the way the request-time check reads it), against the target row locked in the transaction and, for a key that follows the global policy, the global policy read under its locks. A wider list, `off`, `audit`, following the global policy and the any-IP exemption are refused with `403` and a `denied` row. The global policy may not be weakened by an admin-plane key either, whether or not the key follows it: its mode may not fall and, under `enforce` (or `audit`), it may admit no address it does not admit now. A human administrator's change in the UI is not held to the rail.

**Key and account actions.** What an admin-plane key may do to keys and accounts:

| action | data-plane key | another admin-plane key | the calling key | account |
| --- | --- | --- | --- | --- |
| deactivate | yes | yes (containment) | no | |
| narrow the IP policy | yes, narrow and enforce, within the creation bound | yes, narrowing only | yes, narrowing only, and never locking itself out | |
| re-activate | yes, when the agent mint could create it today (below) | no | no | |
| rename | yes, a valid name unused by its owner | no | no | |
| remove | yes, leaf-only: an inactive key, confirmed by name and impact fingerprint | no | no | |
| widen the IP policy within the creation bound | yes, charged as `loosen` against the effective policy read under lock | no | no | |
| turn off the IP policy, follow the global policy, re-scope | no (the broad `apiKeys.update` and `.delete` stay human, and refuse a key even if a future scope reached them) | no | no | |
| disable, revoke access, delete | | | | never an administrator's account or the account owning an active admin-plane key; these procedures are human-only today and carry the rail for when that changes |

Every caller, a person's session included, is refused disabling or deleting the last enabled administrator; the enabled administrators' rows are locked in id order before the target, so two concurrent disables of the last two cannot both pass. A human administrator's mint of an admin-plane key locks and re-checks its owner (an enabled administrator) in the insert's transaction.

**Key lifecycle.** Three narrow procedures act on one DATA-plane key by uuid, and refuse an admin-plane key of either scope (the calling key included) with `403`, whoever calls; the same rules hold for an administrator's session, which keeps the broad `update` and `delete` for anything else. Each change and its audit row are one transaction, judged against rows locked in it, and each refusal of a rule is coded with a fixed sentence and a `denied` row naming the rule.

- `apiKeys.reactivate` takes back into use a key the agent mint could create today: no acts-as identity (`target_acts_as`); an owner who is an existing, enabled user (`owner_ineligible`, a public key included); a public endpoint, restricted only when the owner is an explicit member of a group mapped to it, or gateway-wide reach only for an owner who is not an administrator (`endpoint_not_eligible`, `gateway_wide_admin_owner`); and the key's own policy already an `enforce` list of one to eight entries, each IPv4 `/24` or IPv6 `/48` or narrower (`ip_policy_not_narrow`), with `API_KEY_IP_POLICY_DISABLED` off (`ip_policy_disabled`). The policy is never changed by it: narrow it first with `apiKeys.setIpPolicy`. The owner's row and the endpoint's row are locked (`FOR SHARE`, as the mint takes them) before the key's, so a person disabling the owner at the same moment is ordered against it. An already-active key answers `changed: false` and writes nothing. Audit: `apikey.reactivate`, `detail.via = "reactivate"`, budget class `loosen`. Known property, by design: the procedure cannot tell why a key is inactive, so it can re-enable a key a person deactivated. What bounds it is the eligibility rules above (a narrow `enforce` list the key already holds, an enabled owner, an endpoint the mint allows), the `loosen` limit of the change budget and the audit row; a key that must stay dead is removed instead (`apiKeys.remove`).
- `apiKeys.rename` sets a name of 1 to 100 characters from letters, numbers, spaces (the space character only, so no newline, tab or other whitespace), underscores and hyphens (`name_invalid`), unused by any other key of the same owner, inactive keys included (`name_taken`), and not the name of any admin-plane key whoever owns either (`name_admin_plane`), so a data-plane key cannot be made to look like the key a person would contain. Two renames to one name are judged one after the other under a lock on the owner and name (public keys, which the database's per-owner unique rule does not cover, included). Audit: `apikey.update`, `detail.via = "rename"` with `previous_name` and `name`, budget class `change`.
- `apiKeys.remove` is leaf-only: the key must already be inactive (`409`, `key_active`), so every removal follows a reversible, audited deactivation, and nothing references a key row, so it cascades to nothing. It must carry `confirm_name`, the key's current name (`confirm_name_mismatch`), and `impact_fingerprint`, read from `apiKeys.removalImpact` (a read that also says whether the key is removable now, and returns its snapshot). The fingerprint is a sha256 of the key's current state; any change after the read (a rename, a policy change) refuses the removal as a retryable `409` (`impact_changed`). A key that is presented after it was deactivated is refused before its last use is stamped, so it does not keep moving the fingerprint; the one residue is a last-use stamp that was already in flight when the key was deactivated, which can land after the read and refuses it once, so read the impact again. Audit: `apikey.delete`, `detail.via = "remove"` with the fingerprint and a snapshot of identifying metadata (name, display prefix, owner, endpoint, acts-as, flags, policy, timestamps; never the key or its hash), budget class `destroy`.

**Server error reset.** `mcpServers.resetErrors` clears the ERROR status of one server (`serverUuid`) or of every server in ERROR. It is the tRPC twin of the cookie-only REST route `POST /metamcp/:endpoint_name/admin/reset-errors`, and both call one implementation: the status change and its one `mcpserver.errors.reset` audit row (the servers' uuids and names, budget class `change`) commit together; an unknown server is `404` on both; a database or audit failure fails the call. Only after the commit are the reset servers' in-memory crash counters cleared and their connections rebuilt (an idle session for each, then the idle aggregate of each namespace that mounts one); no other server is touched. The answer reports the committed `reset` and the `recovery` separately: recovery is waited for up to five seconds and is reported per server as `connected` (the pool holds an idle connection for it), `failed`, `pending` (still connecting, or a count that does not include an idle connection) or `skipped` (nothing to connect: the row is gone, or a stdio server is disabled). The call's own `recovery.status` is `failed` if any server failed, else `pending` if any is pending, else `skipped` when no server connected at all, else `succeeded` (at least one connected; the skipped ones are listed per server), and `not_needed` when nothing was reset. Recovery is never retried by the call and never undoes the reset (read the status back with `mcpServers.list`). A call that resets nothing writes no row. The REST route stays session-only, so an admin-plane key reaches the action through tRPC alone, with its scope, reason and budget.

**Diagnostic history.** `logs.history` is on the operator scope as the bounded diagnostic read: at most 200 rows a page, a pinned window to page. Its rows carry text this gateway did not write (upstream errors, backend output), so for an admin-plane key URLs lose their user info and query string, and gateway keys, the value of an `Authorization` header (any scheme, in any letter case), `Cookie` and `Set-Cookie` lines, `Bearer` and `Basic` values, JSON web tokens, AWS access key ids, PEM blocks, the values of secret-named pairs (`key=value`, `key: value` and the JSON form `"key": "value"`), hex runs of 32 or more characters and long opaque runs are replaced by `[redacted]`; metadata keeps only the error text, and the session id is left out. Redaction is pattern-based and cannot recognise every secret. A key may not pass `search` (`400`), because the search matches the text as stored and would show, by which rows come back, what the response redacts; it filters by category, level, server and client instead. A person's session reads the rows as stored and searches as before. The in-memory tail (`logs.get`) stays human-only.

**Group delete.** For an admin-plane key a group delete is leaf-only: it is refused (`409`, a `denied` row) while the group has any member or mapped endpoint, so every grant it carries is removed first by its own audited change. A human administrator's delete keeps its cascade.

**Reason.** Every change an operator-scope key makes carries a `reason` field (1 to 500 printable characters, no control or direction-override characters) and may carry a `run_id` (letters, numbers, `.`, `:`, `_`, `-`, up to 100). A change without a reason is refused with `400` before it runs, per call within a batch. Both are recorded in the change's audit row (and in a refusal's `denied` row); they are the caller's account of the change, never its identity. A sync-scope key and a browser session may omit them.

**Change budget.** Each admin-plane key may make a bounded number of changes in a sliding window, counted from its own audit rows (`detail.budget_class`), so the count survives a restart and is shared by every replica. Each audit row is stamped at insertion time, so a transaction waiting on a lock cannot commit an already-expired budget charge. The count, the decision, the change and its audit row run in one transaction holding the key's budget lock, so two requests cannot both take the last slot. Reads, no-ops, refusals and authentication cost nothing; one change is one slot. Over budget is a `429` (`TOO_MANY_REQUESTS`) before anything is committed, with an `admin_plane.budget.exceeded` `denied` row. Each change is counted in one class: `tighten` (deactivate, remove a member or mapping, restrict, set a tool allowlist, switch a tool off), `change` (a server update or error reset, a namespace update that mounts no server, a tool refresh that wrote no ACTIVE row, the create of a restricted endpoint, an endpoint update that opened nothing (a rename, a rate-limit edit, a re-save of the same values), a group create or update, IP policy writes that admit no new address, a key rename), `loosen` (create or re-activate a key, widen a key's IP policy within its creation bound, add a member or mapping, allow all tools, and the topology writes that can put tools in front of callers with no status write to say so, because a tool row is born ACTIVE under `allow_all`: create a server, create a namespace, add a mount to a namespace, switch a tool on, a tool refresh that inserted an ACTIVE row, create an endpoint that is not restricted, an endpoint update that opened the endpoint: a move to another namespace, the scoped-key requirement dropped, OAuth turned on for an API-key-only endpoint, API keys turned on for an OAuth-only endpoint, or both modes left off) or `destroy` (group delete, key removal; an action nobody classified is counted here). A write that reports no evidence of what it did is counted in the stricter class: the namespace update records `mounts_added` and the refresh `active_rows_written` in their audit rows (both readable through `audit.list`) for that reason. The endpoint update is the one exception, and it errs the other way: it records `access_loosened`, computed from the endpoint row as locked and the row written, and is counted `loosen` only when that is `true`, so an update that opened nothing preserves the operator scope's `loosen` allowance. Every class counts toward the total; `loosen` and `destroy` have their own limits too, and `grant` is a sub-limit inside `loosen`: a change that grants access (create or re-activate a key, widen a key's IP policy, add a group member or an endpoint mapping, un-restrict an endpoint, switch a namespace's tool policy to `allow_all`) counts against both, so the larger `loosen` pool that the topology writes need does not enlarge the number of grants a key can make. A `429` names the grant limit when that is the limit that refused, and the audit row of the refusal carries `budget_class: grant`. The defaults are set from observed usage, at three times the per-class peak for each key:

| | window | total | loosen | grant (inside loosen) | destroy |
| --- | --- | --- | --- | --- | --- |
| operator scope | 3600 s | 318 (a bulk access-group rollout is many changes in one run) | 102 (the grants, namespace creations, mounts and tool activations of such a rollout) | 33 (the access grants of such a rollout) | 3 (deletions are rare and leaf-only; the limit has a floor of 1 so a leaf deletion stays possible) |
| sync scope | 3600 s | 1089 (the configuration sync re-saves every registered server on each run) | 48 (a server the sync creates spends `loosen`; an ordinary run creates none, and a declaration that grows by many servers still registers in one run) | 0 (the sync scope grants no access) | 0 |

How the defaults are set: they are set from observed usage, each at three times the per-key, per-class peak over any sliding window of 3600 seconds, counting each change in the class table above. The destroy limit has a floor of 1 so it stays usable: a limit of 0 would make a leaf deletion impossible for an agent. The operator's loosen limit is higher than the access grants alone need because creating namespaces, mounting servers and switching tools on count as the loosening changes they are, and the sync scope has a loosen allowance of its own because creating a declared server spends it.

They are set by `ADMIN_PLANE_BUDGET_WINDOW_SECONDS`, `ADMIN_PLANE_BUDGET_OPERATOR_TOTAL`, `_OPERATOR_LOOSEN`, `_OPERATOR_GRANT`, `_OPERATOR_DESTROY`, `ADMIN_PLANE_BUDGET_SYNC_TOTAL`, `_SYNC_LOOSEN`, `_SYNC_GRANT` and `_SYNC_DESTROY` (see `example.env`); a value outside its bounds keeps the default. Nothing a caller sends changes them.

**Refusals.** A rule's refusal of an admin-plane change is a coded error (`400`, `403`, `409` or `429`) with a fixed sentence, written as a `denied` audit row after the change's transaction has rolled back, so the record of the refusal is not lost with the change. Implementations never turn a coded refusal into `success: false` inside a `200`.

**Verification reads.** `audit.list` returns the audit trail newest first, at most 200 rows a page, with an `(occurred_at, uuid)` cursor and exact-match filters (actor id and type, action, target type and id, outcome, a time range). Each row carries fixed columns and a `detail` reduced to a whitelist of keys (`detail_omitted` counts what was dropped), so no credential-bearing field can be read back through it. `apiKeys.operatorCapabilities` reports the operator contract version (3 since the key lifecycle procedures), the procedures and mutations of the operator scope, the reason rules, the confirmation fields a change needs beyond its reason (`confirmations`: `apiKeys.remove` needs `confirm_name` and `impact_fingerprint`), the `markers` (behaviours a consumer can detect by name, beyond the version) and the budget in force, from the gateway's own sets. The tooling refuses to send a change the reported contract does not list.

**Lock order.** These writes share one lock order (budget lock, config locks, namespace locks, the OAuth user lock, user rows, endpoint rows, group rows, key name locks, key rows, server rows, then the audit insert), documented in `apps/backend/src/db/repositories/admin-plane-locks.ts`.

The created key stays locked and narrow after it is created. On a data-plane key, an admin-plane key's `apiKeys.setIpPolicy` may leave only an `enforce` list of its own, one to eight entries, each IPv4 `/24` or narrower and IPv6 `/48` or narrower (the same bound as at creation), and refuses anything else with a fixed sentence and a `denied` `apikey.ip_policy.set` row: turning the policy off, to audit, to the global policy or to an empty list, the any-IP exemption, and a list wider than those prefix bounds are an administrator's change in the UI. A change within the bound that admits any new address is charged as `loosen`, compared as address sets against the locked current effective policy (the global policy when followed). On a public key, an acts-as key or a key an administrator owns the bound is tighter: the new list may admit no address the current effective policy does not (rule `ip_policy_change_wider`, `403`, a `denied` row), judged under the same locks. The policy of an admin-plane key is not held to this bound but to the IP rail above (narrowing only). Likewise an admin-plane key may not make a namespace public that a restricted or private endpoint already serves: `endpoints.create` and `endpoints.update` refuse a public, unrestricted endpoint (the kind it may create a key for without a membership) over such a namespace, so a key created for a new endpoint cannot reach through it what the restricted one keeps from the key's owner; this is judged under the namespace lock with the gate for every writer (see [Access groups](#access-groups)), and is a coded `409`. An admin-plane key may open (un-restrict) an endpoint only to roll back a restriction it made itself in the last 24 hours, while that is still the endpoint's current restriction and no other endpoint over the namespace is restricted; the same test applies to moving a restricted endpoint out of its namespace, which is also allowed while another restricted endpoint stays over the source; the marker is `endpoints.restricted_by_api_key_uuid` and `restricted_at` (migration 0047), which a repeated restriction by anyone else, a later restriction and a move clear. Every other opening is a human administrator's act. Endpoint publication and namespace membership are separate configuration controls. Operators manage namespace membership through `namespaces.create` and `namespaces.update`.

**Topology rules for admin-plane keys.** Three rules govern an admin-plane key's namespace and endpoint writes:

- *Unmount keeps the tool rows.* `namespaces.update` from an admin-plane key (either scope) that drops a server from a namespace removes the mount and keeps that server's tool rows in the namespace, with their statuses and overrides. A later mount of the server by a key leaves every kept row as it is, so each tool keeps the status it had. A tool the server gained meanwhile gets a row by the namespace's policy as usual. A person's unmount deletes the rows exactly as it did. The kept rows of an unmounted server are listed by `namespaces.getTools`.
- *Refresh never changes an existing row.* `namespaces.refreshTools` names each tool's server by name and looks the name up among the servers the namespace mounts only (a name two of them share resolves to none); from an admin-plane key it inserts the rows that do not exist, with the status the namespace policy gives a new row (ACTIVE under `allow_all`, INACTIVE under `allowlist`), and never touches a row that exists, under either policy: every existing row keeps its status however the refresh was asked. Its `mappingsCreated` counts exactly the rows it inserted. A person's refresh is unchanged (under `allow_all` it still switches an INACTIVE row back on).
- *Authentication stays on.* `endpoints.create` and `endpoints.update` from an admin-plane key are refused (`403`, rule `admin_plane_auth_off`, a `denied` row) when the endpoint would be left with both `enable_api_key_auth` and `enable_oauth` off, judged on the values the write leaves (a flag the request leaves out keeps the stored value, so an update that leaves both stored off is refused too). One mode on is enough, and a person's create or update is not held to the rule.

**Access groups and tool policy.** An operator key manages groups, memberships, endpoint mappings, the `restricted` switch and a namespace's tool policy, and reads an endpoint's gate back with `accessGroups.getEndpointAccess` (which answers for an endpoint with no mapping, unlike the list and group-detail reads). None of this depends on an MCP endpoint: the admin-plane routes are on `/trpc`, so restricting an endpoint, or removing the key owner from every group, cannot cut an operator key off from recovering. Group changes drop the in-process decision cache after they commit.

**Audit.** Every mutation an admin-plane key can call writes its audit row in the same transaction as the change, awaited: if the row cannot be written the change is rolled back. The row names the key as the actor, with its owner and scope under `detail.admin_plane`. A human session keeps the best-effort record it always had. Accepted and refused requests carry the scope too. An update of an endpoint, namespace (its server list included), access group, MCP server or tool status also records its before-state, read under the row's lock in the write's own transaction: `detail.changed_fields` names every field the write changed, and `detail.old_value` and `detail.new_value` carry the previous and new value of each changed field that cannot hold a credential. A server's connection fields (`command`, `args`, `url`, `env`, the bearer token and `headers`) are named in `changed_fields` when they change and are never recorded by value, old or new; a test compares each field list with its table's columns, so a column added later is not recorded until it is classified. `audit.list` returns these keys.

For reverse-proxy (nginx) setups with SSE long connections, see [`nginx.conf.example`](nginx.conf.example). A 2–4GB instance is the practical minimum for a hosted deployment.

## Architecture

- **Frontend**: Next.js
- **Backend**: Express.js + tRPC, hosting MCPs through the TS SDK and an internal proxy
- **Auth**: Better Auth
- **Structure**: Turborepo monorepo (`apps/backend`, `apps/frontend`, `packages/zod-types`), Drizzle migrations, Docker publishing
- **Stack notes for this fork**: zod v4, `@modelcontextprotocol/sdk` 1.29

```mermaid
sequenceDiagram
    participant MCPClient as MCP Client
    participant MetaMCP as MetaMCP Gateway
    participant MCPServers as Backend MCP Servers

    MCPClient ->> MetaMCP: Request list tools
    loop For each backend
        MetaMCP ->> MCPServers: list_tools
        MCPServers ->> MetaMCP: tools
    end
    MetaMCP ->> MetaMCP: Aggregate + apply middleware
    MetaMCP ->> MCPClient: Aggregated tools
    MCPClient ->> MetaMCP: Call tool
    MetaMCP ->> MCPServers: call_tool (with recovery + audit)
    MCPServers ->> MetaMCP: Response
    MetaMCP ->> MCPClient: Response
```

## Contributing and upstreaming

Contributions welcome. Bugs and feature requests go to [GitHub Issues](https://github.com/Umbrella-IT-Group/metamcp/issues), questions to [Discussions](https://github.com/Umbrella-IT-Group/metamcp/discussions), and security reports through [`SECURITY.md`](SECURITY.md). [`CONTRIBUTING.md`](CONTRIBUTING.md) covers the development setup and the pull request flow: PRs target `umbrella` and are squash-merged after review and gates.

When a patch is generic (a bug fix or config option that isn't Umbrella-specific), branch off `main`, open it against `metatool-ai/metamcp`, and once merged upstream we drop our private carry. [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md) tracks the full cherry-pick log, which of our patches converged upstream, and the upstreaming backlog.

## License

**MIT.** The [`LICENSE`](LICENSE) file is unchanged from upstream:

> Copyright 2024 MetaMCP, James Zhang

Our fork-specific changes are marked in commit messages and in [`UMBRELLA_FORK.md`](UMBRELLA_FORK.md). If your project uses this code, a back-link is appreciated.

## Credits

- **[`metatool-ai/metamcp`](https://github.com/metatool-ai/metamcp)** by James Zhang — the upstream project this fork is built on.
- The MetaMCP community, whose PRs this line carries and reconciles.
- Ideas from [MCP Inspector](https://github.com/modelcontextprotocol/inspector), [MCP Proxy Server](https://github.com/adamwattis/mcp-proxy-server), [open-webui/openapi-servers](https://github.com/open-webui/openapi-servers), and [open-webui/mcpo](https://github.com/open-webui/mcpo).
