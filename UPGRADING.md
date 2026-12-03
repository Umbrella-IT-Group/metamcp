# Upgrading the Umbrella fork of MetaMCP

What stopped working, and what to set, for someone who runs the published image
(`ghcr.io/umbrella-it-group/metamcp:latest`) or builds from this repository. It
lists only changes an existing install can notice. The full record of every
change, including the internal ones, is the patch table in
[`UMBRELLA_FORK.md`](UMBRELLA_FORK.md); it is too large to read as an upgrade
guide, which is why this file exists.

There are no tagged releases: the image is `latest`, built after a change merges
to `umbrella` (see "Build + deploy" in `UMBRELLA_FORK.md`). To use this file, find
when the image you are running was built (`docker image inspect --format '{{.Created}}' <image>`)
and read every row dated from a day before that. Rows are by the date the change
merged and run oldest first, so the newest break is at the bottom.

When a change in this repository stops an existing install working, or makes it
need a setting it did not need before, add a row here in the same pull request
and a row to the patch table in `UMBRELLA_FORK.md`. A test fails if a row here
has no dated fork PR in that table, or tells you to set a variable that
`example.env` does not document.

## Settings to have in place

Always: `POSTGRES_PASSWORD`, `BETTER_AUTH_SECRET` and `APP_URL`, and an
administrator account (the `BOOTSTRAP_USERS` JSON array, or `BOOTSTRAP_USER_EMAIL`
and `BOOTSTRAP_USER_PASSWORD`), because registration is closed by default. Name
your administrators in `METAMCP_ADMIN_EMAIL`. Each is described in
[`example.env`](example.env).

Only when you use the feature:

- A bearer token on any MCP server needs `M365_TOKEN_KEK`. It is not only for the
  Microsoft 365 broker.
- A stdio MCP server needs `ALLOW_STDIO_SERVERS=true`, which lets administrators
  run commands inside the gateway container.

Every other variable is optional and documented in `example.env` (and in the
README's Configuration section) with its default.

## Changes that stop something working

| Since | What stops working | Action needed |
|---|---|---|
| [#68](https://github.com/Umbrella-IT-Group/metamcp/pull/68) (2026-07-14) | Every existing account becomes a `member` when migration `0020` runs. Only an administrator can change admin-gated settings or curate servers, namespaces, endpoints and API keys. | Before or right after the upgrade, set `METAMCP_ADMIN_EMAIL=you@example.com` (comma-separated for several) and restart. It promotes the named existing accounts on every boot and never demotes. |
| [#84](https://github.com/Umbrella-IT-Group/metamcp/pull/84) (2026-07-28) | Minting an API key without a scope. The create request must carry either `endpoint_uuid` or `all_endpoints: true`, and only an administrator can choose, so a member can no longer mint keys. Keys that existed before keep reaching every endpoint. | Make scripts that mint keys send one of the two and run as an administrator. To narrow an old key, delete it and mint a scoped one. |
| [#99](https://github.com/Umbrella-IT-Group/metamcp/pull/99) (2026-08-13) | A `member` account using the Inspector or anything else under `/mcp-proxy`. The whole surface needs an administrator. | Use an administrator account (see #68 above). |
| [#112](https://github.com/Umbrella-IT-Group/metamcp/pull/112) (2026-08-15) | Self-service sign-up in the UI, and account creation on a first SSO login. Upstream allowed both; this fork closes both, and a typo in either variable also reads as closed. | Create accounts with `BOOTSTRAP_USERS`. To reopen deliberately, set `BOOTSTRAP_DISABLE_REGISTRATION_UI=false` or `BOOTSTRAP_DISABLE_REGISTRATION_SSO=false`. These are applied when bootstrap runs, which is the default. |
| [#116](https://github.com/Umbrella-IT-Group/metamcp/pull/116) (2026-08-15) | An endpoint with both API-key auth and OAuth switched off no longer serves its tools to anyone. It answers 401. | Switch on API-key auth or OAuth for the endpoint. Only if you mean to publish it with no authentication, set `ALLOW_UNAUTHENTICATED_ENDPOINTS=true` (that exact string) and restart. |
| [#121](https://github.com/Umbrella-IT-Group/metamcp/pull/121) (2026-08-17) | `docker compose` with this repository's compose files refuses to render without `POSTGRES_PASSWORD`; the default is gone. A database volume created under the old default keeps that old password. | Set `POSTGRES_PASSWORD=<the password your existing volume uses>` in `.env`. To change it, first run `ALTER USER metamcp_user WITH PASSWORD '<new>'` in the running database, then set the new value. Setting a new value alone fails Postgres authentication at the next start. |
| [#127](https://github.com/Umbrella-IT-Group/metamcp/pull/127) (2026-08-17) | `docker compose` refuses to render without `BETTER_AUTH_SECRET`; the default is gone. It is the session signing key. | Set `BETTER_AUTH_SECRET=<output of openssl rand -hex 32>`. Changing it later needs no database work and signs everyone out once. |
| [#137](https://github.com/Umbrella-IT-Group/metamcp/pull/137) (2026-08-19) | Reading an API key's value back. Keys are stored only as a hash, so a key can be read exactly once, when it is minted. Keys that existed before keep working. A `BOOTSTRAP_API_KEYS` entry without a `key` is skipped with a warning. | Save a key when you mint it; mint a new one if it is lost. Give every `BOOTSTRAP_API_KEYS` entry a `key` you generate (`sk_mt_` followed by `openssl rand -hex 32`, as `example.env` shows). |
| [#143](https://github.com/Umbrella-IT-Group/metamcp/pull/143) (2026-09-03) | An OAuth client that uses the PKCE method `plain`. The gateway accepts `S256` only, at authorize and at token. | Configure the client for `S256`; current clients already use it. |
| [#145](https://github.com/Umbrella-IT-Group/metamcp/pull/145) (2026-09-03) | With `NODE_ENV=production` (the value `example.env` sets), the gateway does not boot while `BETTER_AUTH_SECRET` is the placeholder from `example.env`, and bootstrap does not create an administrator whose password is a placeholder or is shorter than 14 characters. Only the exact value `production` counts; elsewhere these only warn. | Set `BETTER_AUTH_SECRET=<output of openssl rand -hex 32>` and a real administrator password (`BOOTSTRAP_USER_PASSWORD=<14 or more characters>`, or the password inside `BOOTSTRAP_USERS`). If bootstrap refuses an account, the account is not created; `BOOTSTRAP_FAIL_HARD` decides whether the process then exits. |
| [#146](https://github.com/Umbrella-IT-Group/metamcp/pull/146) (2026-09-03) | Reaching the app (12008) or Postgres (9433) from another machine through this repository's compose files. They publish both ports on `127.0.0.1` only. An install that wires the image into its own compose file is not affected. | Put a reverse proxy or an SSH tunnel in front of `127.0.0.1:12008`. Do not widen the bind to every interface: the app port is the unauthenticated side of the gateway and Postgres is the raw database. |
| [#153](https://github.com/Umbrella-IT-Group/metamcp/pull/153) (2026-09-03) | Saving a server with a bearer token fails with "M365_TOKEN_KEK is not configured". The token is now encrypted at rest and the gateway will not store one in plaintext. This applies to every server, not only Microsoft 365. Servers without a bearer token are unaffected, and a plaintext token saved before this change keeps working until a key is set, then is encrypted at the next boot. | Before saving a server with a bearer token, set `M365_TOKEN_KEK=<output of openssl rand -base64 32>` (base64 of exactly 32 bytes) and restart. Keep the value: with a lost or changed key the stored tokens cannot be decrypted and each has to be entered again. |
| [#160](https://github.com/Umbrella-IT-Group/metamcp/pull/160) (2026-09-03) | Password sign-in, if the Settings toggle that disables it was on. The toggle did nothing before this change; now sign-in, sign-up and password reset by email answer 403 and only SSO works. | Check that SSO works before relying on the toggle. To restore password sign-in, switch the toggle off in Settings; it takes effect on the next request. |
| [#208](https://github.com/Umbrella-IT-Group/metamcp/pull/208) (2026-10-14) | An endpoint created through the API no longer gets a companion `<name>-endpoint` MCP server unless asked. The UI form already worked this way. | Send `createMcpServer: true` when you create an endpoint if you relied on the companion server. |
| [#228](https://github.com/Umbrella-IT-Group/metamcp/pull/228) (2026-10-28) | OIDC sign-in, until the redirect URI is updated. The callback moved to `${APP_URL}/api/auth/callback/oidc` (the provider id, `oidc` unless you set `OIDC_PROVIDER_ID`). It was `${APP_URL}/api/auth/oauth2/callback/oidc` and no longer exists. | At your identity provider, add the new URI as an allowed redirect URI. The old one can stay until you have confirmed sign-in works. |
| [#247](https://github.com/Umbrella-IT-Group/metamcp/pull/247) (2026-11-10) | The "Explore MCP Servers" page, which browsed a catalogue hosted by the upstream project. The gateway lists only servers you register. | None. Register servers yourself. |
| [#249](https://github.com/Umbrella-IT-Group/metamcp/pull/249) (2026-11-10) | A request that declares a body over 10 MiB is answered 413 on any route, without being read. JSON bodies on the plain routes outside MCP, OAuth, auth and tRPC (such as `/health` and `/m365/*`) are limited to 64 KiB, down from 50 MB. | None for normal traffic. Split or shrink a payload that large. |
| [#251](https://github.com/Umbrella-IT-Group/metamcp/pull/251) (2026-11-11) | Every stdio MCP server (a command the gateway runs inside its own container, such as `npx` or `uvx` servers like Fetch or Context7). Creating or updating one answers 400, and stored ones stay in the database but are never started, so they list no tools. HTTP and SSE servers are unaffected. | Preferably move the server to Streamable HTTP or SSE. To keep running stdio servers, set `ALLOW_STDIO_SERVERS=true` (that exact string) and recreate the container. That lets administrators run commands inside the gateway container, next to its database credentials and signing keys, so use it for local development only. |
| [#253](https://github.com/Umbrella-IT-Group/metamcp/pull/253) (2026-11-11) | Self-registered OAuth clients. `POST /oauth/register` accepts only local callbacks (`http://localhost`, `http://127.0.0.1`, `http://[::1]`), and a new self-registered client cannot be authorized until an administrator approves it. Clients already in use were approved by the migration; unused self-registrations became pending. | Approve a waiting client on the OAuth Clients page. Hosted clients such as claude.ai need a client an administrator creates there. `OAUTH_DCR_MODE=off` refuses self-registration outright; the default is `pending`. |
| [#272](https://github.com/Umbrella-IT-Group/metamcp/pull/272) (2026-11-13) | A stored server header named `X-Umbrella-User-Id` or `X-Umbrella-Caller`. Only the gateway sets these two; they are dropped from stored headers on every server, and server create, update and bulk import refuse them. | Delete the two headers from your stored server headers. To have the gateway send a verified caller identity to a backend, list that server's name in `VERIFIED_CALLER_SERVER_NAMES=<server name>` (see `example.env`). |
| [#302](https://github.com/Umbrella-IT-Group/metamcp/pull/302) (2026-12-03) | Two things. First, an endpoint marked `restricted` is never served without authentication: with both API-key auth and OAuth switched off it answers 401 even when `ALLOW_UNAUTHENTICATED_ENDPOINTS=true`. Endpoints that are not `restricted` behave as before. Second, at most 100 self-registered OAuth clients can wait for approval at once. A new registration that would be stored pending is refused with `400 registration_limit_reached` (nothing is stored), while registrations the auto-approval policy approves are never refused. | For a `restricted` endpoint, switch on API-key auth or OAuth; the flag no longer opens it. For the cap: approve or reject waiting clients on the OAuth Clients page (each frees its slot at once; the retention sweep frees the rest after `DCR_CLIENT_RETENTION_DAYS`), or raise the limit with `DCR_MAX_PENDING_CLIENTS=500` (any whole number; `0` turns the cap off) and restart. |
| [#305](https://github.com/Umbrella-IT-Group/metamcp/pull/305) (2026-12-03) | A script or tool that calls `POST /m365/disconnect` with a session cookie. The route now requires an `Origin` header equal to `APP_URL` and refuses the request otherwise; the gateway's own web page already sends it. | Send `Origin: <APP_URL>` with the request, or disconnect from the web page. |
