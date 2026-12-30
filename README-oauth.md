## OAuth

```mermaid
sequenceDiagram
    participant Client as MCP Client
    participant Auth as MetaMCP OAuth Server
    participant User as User/Browser
    participant Admin as Administrator
    participant API as MetaMCP API

    Note over Client,API: OAuth 2.1 Dynamic Registration & Authorization Flow

    Client->>Auth: POST /oauth/register<br/>{redirect_uris: [http://127.0.0.1:port/callback], client_name, ...}
    Auth-->>Client: {client_id, approval_status: "pending", endpoints, security_note}

    Note over Client,Auth: PKCE Authorization Code Flow

    Client->>Client: Generate code_verifier & code_challenge
    Client->>User: Open /oauth/authorize<br/>?client_id=...&code_challenge=...
    User->>Auth: GET /oauth/authorize (with PKCE)

    alt Client not approved yet
        Auth-->>User: Waiting page (client ID to quote, no code)
        User->>Admin: Ask for approval, quoting the client ID
        Admin->>Auth: Approve on the OAuth Clients page
        User->>Auth: Reload the same /oauth/authorize URL
    end

    alt User Not Authenticated
        Auth-->>User: Redirect to /login
        User->>Auth: Login credentials
        Auth-->>User: Redirect back to authorize
    end

    Auth-->>User: Consent screen
    User->>Auth: Approve
    Auth-->>User: Redirect to client<br/>?code=...&state=... (or the loopback code page)
    User->>Client: Authorization code received

    Client->>Auth: POST /oauth/token<br/>{code, code_verifier, client_id}
    Auth->>Auth: Verify PKCE (S256)
    Auth-->>Client: {access_token, token_type, expires_in, refresh_token}

    Client->>API: API Request<br/>Authorization: Bearer {access_token}
    API-->>Client: Protected resource response
```

### Client registration and approval (Umbrella fork)

There are two ways a client comes to exist, and they follow different rules.

**Administrator-created clients.** An administrator creates a client on the OAuth
Clients page (the "Use Claude callbacks" preset fills in the claude.ai and claude.com
callbacks). It is approved from the start. This is how hosted applications, such as a
claude.ai or Claude Desktop organization connector, get a client. Their callbacks must
pass the shared redirect validator, whose non-loopback hosts are set by
`DCR_REDIRECT_URI_ALLOWED_HOSTS` (default `claude.ai, claude.com, anthropic.com`); the
same validator runs again on every authorize request.

**Self-registered clients** (`POST /oauth/register`, RFC 7591, anonymous):

- Accept only plain-http loopback callbacks: `http://localhost`, `http://127.0.0.1` or
  `http://[::1]`, on any port except 12009. Anything else,
  including `https://localhost`, any hosted callback and a list with one such entry, is
  refused with `400 {"error": "invalid_redirect_uri"}` and nothing is stored. This is a
  rule of the registration endpoint only; it does not change the shared validator above.
- Are stored with `approval_status: "pending"`. The registration body cannot choose its
  status or approver.
- Cannot be authorized until approved. `GET /oauth/authorize` for a pending client shows a
  waiting page (no consent request, cookie or redirect) that tells the person to send the
  client ID to an administrator and reload the same page after approval; the client's
  `state`, callback and PKCE challenge are unchanged by the reload. A rejected client gets a
  page saying it was rejected.
- Consent info, the consent decision and both token grants (authorization code and refresh)
  also check the stored client and answer `unauthorized_client` unless its status is exactly
  `approved`.
- Have the redirect URIs checked for control and whitespace characters (any in the string
  refuses the registration with `invalid_redirect_uri`), and have control, bidi and
  zero-width characters removed from `client_name`, which is then trimmed, before it is
  stored and shown on the consent screen. Policy approval below still compares the name
  exactly as it was sent.

Administrators approve or reject pending self-registered clients on the OAuth Clients page,
which shows each client's status, how it was created, and the network address its
registration came from (an observed address, not an identity). Approving lets people sign in
through the client; it grants nothing by itself, and each person still approves their own
access on the consent screen. These decisions are available only to an administrator's own
browser session, never to an admin-plane (CI) key. Each decision is audited
(`oauthclient.approve`, `oauthclient.reject`); refused registrations are audited as
`oauth.dcr.register` with outcome `denied`, and blocked authorize attempts as
`oauth.authorize.client_not_approved`.

For a self-registered client the consent screen says how long ago it registered, from which
address, and whether an administrator or the gateway itself approved it. A registration under
an hour old, or one approved automatically, is highlighted. The address comes from the
registration's audit row: it shows as unknown when there is none, and an ingress that does not
overwrite `CF-Connecting-IP` lets the caller choose it unless `CLIENT_IP_TRUSTED_PROXIES` is set
(see `example.env`). For a loopback callback the consent
screen and the code page also say never to send the address of an error page that follows to
anyone, and to paste it only into a sign-in the person started.

`OAUTH_DCR_MODE` controls the registration endpoint (see `example.env`):

| Value             | Effect                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pending` (unset) | Loopback registrations are stored pending and wait for an administrator.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `off`             | Registration answers `400 {"error": "registration_disabled", "error_description": "This gateway does not accept automatic client registration. Ask an administrator for a client."}`. `registration_endpoint` is left out of the authorization server metadata (cached for up to an hour, so clients may hold the old document that long), `GET /oauth/register` says registration is off, and an unknown client at `/oauth/authorize` is told to ask an administrator. Existing clients, approvals and grants are unchanged, and administrators can still create clients. |
| `open`            | Loopback registrations are approved automatically. Development and test only: the backend refuses to start with it unless `NODE_ENV` is `development` or `test`.                                                                                                                                                                                                                                                                                                                                                                                                           |

Any other value, including an empty one, behaves as `off` and logs a warning at startup.
`registration_disabled` is this gateway's own error code, not an RFC 7591 one.

Self-registered clients still pending after `DCR_CLIENT_RETENTION_DAYS` (default 7) are
deleted by the 5-minute cleanup, and rejected ones a day after rejection. Approved,
administrator-created and older clients are never deleted by that sweep.

At most `DCR_MAX_PENDING_CLIENTS` (default 100) self-registered clients can be waiting for
approval at once. Past that, a registration that would be stored pending answers
`400 {"error": "registration_limit_reached", "error_description": "This gateway has reached its limit of client registrations waiting for approval. Ask an administrator for a client, or try again later."}`
and stores nothing, and the refusal is audited as `oauth.dcr.register` with outcome `denied`
(throttled, like the other anonymous refusals). A registration the policy below approves, and
any registration in `open` mode, is never refused. Approving or rejecting a pending client, or
the retention sweep deleting it, frees its slot. `0` or a negative value turns the cap off.
`registration_limit_reached` is this gateway's own error code, not an RFC 7591 one.

#### Policy approval of matching registrations (optional)

A deployment can let the gateway approve some self-registrations itself, at the moment they
are stored, so that a known installed client used from a known network does not wait for an
administrator. It is off unless `OAUTH_DCR_AUTO_APPROVE_POLICY` is set, and it is consulted
only in `pending` mode: `off` still refuses first, and `open` keeps its own behaviour (it
records no policy provenance and spends no policy budget). The registration response's
`approval_status` says whether an administrator is still needed; `GET /oauth/register` says
so without naming any policy entry, name or network.

The value is one JSON document:

```json
{
  "version": 1,
  "entries": [
    {
      "id": "desktop",
      "client_name": "Example Desktop Client",
      "redirect": {
        "host": "localhost",
        "path": "/callback",
        "port_min": 1024,
        "port_max": 65535
      },
      "allowed_cidrs": ["203.0.113.0/24", "2001:db8:1234::/48"],
      "max_per_hour": 20
    }
  ]
}
```

A registration is approved by an entry only when all of these hold, compared exactly:

- `client_name`, after Unicode NFC normalisation, equals the entry's name (no trimming or case
  folding; an omitted name, stored as "Unnamed MCP Client", never matches);
- it has exactly one callback, and that callback's raw text is exactly
  `http://<host>:<port><path>` with the entry's host (`localhost`, `127.0.0.1` or `[::1]`),
  the entry's path, and a port written in plain decimal inside `port_min`..`port_max`. The
  raw text is compared, not only the parsed URL, because a URL parser maps `LOCALHOST`,
  numeric IPv4 forms, escaped hostnames, embedded tabs and dot segments onto the same parts,
  and gives a bare `?` or `#` an empty query or fragment. Every rule of the ordinary
  registration check (including the refusal of the gateway's internal port) still runs first;
- it is a public PKCE client: `token_endpoint_auth_method` `none` and no secret, grant types a
  non-empty, duplicate-free subset of `authorization_code` and `refresh_token` that includes
  `authorization_code`, and response types exactly `["code"]` (the defaults for omitted
  fields count);
- the caller address, `CF-Connecting-IP` as the API-key IP policy reads it, is inside one of
  the entry's networks. A missing or unparseable address never matches, and `X-Forwarded-For`,
  `Forwarded`, `X-Real-IP` and anything in the body are never read. The address of the connection
  is read only for a request from outside `CLIENT_IP_TRUSTED_PROXIES`, when that is set.

The first matching entry in document order wins. A match is stored `approved`, with
`approved_at` and no approving person, in the same insert that creates the client; nothing
else changes, and existing pending or rejected clients are never promoted.

Each entry has an hourly budget (`max_per_hour`, 1 to 1000). When a matching entry's budget
is spent, the registration is stored pending as usual (it does not fall through to a later
entry). The budget is counted in the backend process: it resets when the process restarts,
and each backend process keeps its own, so run one backend process when this is enabled. It
is a brake on volume, not a durable quota.

The document is validated as a whole, without coercion, and refused as a whole on any fault:
more than 64 KiB, malformed JSON, a number written with a fraction or exponent, a key repeated
in one object, a `version` other than the integer 1, an unknown or missing field at any
level, more than 20 entries, an id not matching `[a-z0-9][a-z0-9_-]{0,63}` or repeated, a
name of 0 or more than 255 UTF-16 units after NFC (or whitespace only, the default name, or
not well-formed Unicode), a host other than the three above, a path that is not a plain
canonical path (letters, digits and `-._~!$&'()*+,;=:@` in non-empty segments; no `%`, `?`,
`#`, `\`, spaces, controls or `.`/`..` segments), a port outside 1024-65535 or `port_min` above
`port_max`, a callback that would exceed 512 characters, 0 or more than 20 networks, or a
network that is malformed, has host bits set, carries a zone id, is repeated, or is wider
than an IPv4 /16 or an IPv6 /32. An IPv6 network that admits IPv4 callers through the
IPv4-mapped range counts by the IPv4 it admits, so `::/32`, `::/48` and `::ffff:0:0/96` are
refused and `::ffff:203.0.0.0/112` is the widest mapped network allowed. A refused document
turns policy approval off and logs one warning naming only the reason and the field position
(never a value from the document); registration keeps working as `pending`.

The policy is read once at startup. The boot log says whether it is active, how many entries
it has, and its `policy_version`: the SHA-256 (64 lowercase hex characters) of the canonical
policy, which is the effective entries in document order with names in NFC and networks in
canonical form and sorted, serialised as compact JSON with keys in the order shown above.
Reordering keys, respelling a network or reordering networks does not change it; reordering
entries does, because order decides which entry wins. Changing the policy means recreating
the backend process.

A policy approval is recorded on the existing `oauth.dcr.register` audit row as
`auto_approval: {entry_id, policy_version}`; a match held by its budget is recorded as
`auto_approval_skipped: "cap"`. The entry id is the only policy text recorded. The OAuth
Clients page labels a client "Approved by policy" only when that client's own successful
registration row carries the marker and the client is still an approved self-registration
with no approving person; anything else that is approved reads "Approved", which does not say
who approved it. The label is display only and never decides access; a lost audit row only
loses the label.

What a policy approval does and does not mean: the gateway recognised a network and the name
and callback a caller claimed. It did not authenticate a program, and anyone able to send
requests from an allowed network can register a client with an allowed name and callback.
Approval mints no code or token; each person still signs in, consents, and proves PKCE S256.
The address is only as trustworthy as the ingress: it relies on the edge overwriting
`CF-Connecting-IP`, and on `CLIENT_IP_TRUSTED_PROXIES` or on no other path reaching the backend.

Rollback and limits: unsetting the variable or removing an entry, then recreating the process,
stops future policy approvals only. It revokes nothing: clients already approved, their
authorizations and their tokens stay until an administrator deletes the client. Approved
clients are never removed by the retention sweep, used or not. An image older than this
change ignores the variable.

The fork ships neutral conformance vectors for these rules in
`apps/backend/src/routers/oauth/dcr-auto-approval.vectors.json`, so a deployment-side validator
can check a policy the same way before it is deployed.

What this does not cover: approval applies to a client record, not to each use of it. A
public client has no credential of its own and its ID appears in authorization URLs, so
approval does not establish which program is using an approved client. Each person's consent
still decides every grant, and the consent screen and the code page say who supplied the
application details and that the organization never asks anyone for a code.

### Client ID Metadata Documents (Umbrella fork)

A client can use an `https` URL as its `client_id`; the JSON document published at that URL
is its registration ([OAuth Client ID Metadata Document](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document),
referenced by the MCP authorization spec). It ships **off**. `OAUTH_CIMD_ALLOWED_CLIENTS`
is empty, so nothing below applies, the authorization server metadata omits
`client_id_metadata_document_supported`, and an `https` client id is answered exactly as
before (unknown client, with the registration hint).

**What happens when it is on.** The list holds exact client metadata URLs and `https`
origins (`https://host`, optionally with a port). On `GET /oauth/authorize`, a client id that
is an https URL goes through these steps in order:

1. The id must be canonical (exactly as the URL parser prints it: lower-case host, no
   default port, no dot segments, no query, no fragment, no userinfo, a path other than
   `/`, a DNS name rather than an IP address, at most 512 characters).
2. The id must be on the list. **An unlisted URL is refused here, before any DNS lookup,
   connection or database write.** There is no approval queue for unlisted URLs.
3. A row stored in the last hour is used as it is. Otherwise the document is fetched
   through the gateway's guarded fetch: public addresses only (private, loopback,
   link-local and metadata ranges are refused, whatever `MCP_PROXY_URL_ALLOWED_HOSTS` says),
   the socket pinned to the checked addresses, no redirects followed, at most 5 KiB, at most
   10 seconds in total. At most 16 fetches run at once and 60 start a minute; one failed
   id is not fetched again for a minute; at most 500 client metadata rows exist.
4. The document is validated: its `client_id` must equal its URL exactly; it must be a public
   client (no `client_secret`, no shared-secret `token_endpoint_auth_method`); grant types
   limited to `authorization_code` and `refresh_token`; and **every `redirect_uris` entry must
   be a hosted `https` callback**. A document that lists a loopback address or a private-use
   scheme is refused, so a command-line client that listens on localhost keeps using dynamic
   registration. Hosted callbacks go through the same host rule as every other client
   (`DCR_REDIRECT_URI_ALLOWED_HOSTS`, default `claude.ai, claude.com, anthropic.com`): a
   callback host outside it needs that list widened, which also widens anonymous registration.
5. The result is stored as an approved client of source `cimd`. The allowlist entry is the
   approval; no administrator decision applies and the OAuth Clients page offers none.

Every authorize-time refusal of a URL client id answers with the same
`400 {"error": "invalid_client", "error_description": "The client could not be verified."}`,
whatever the reason (not listed, fetch failed, document invalid, address refused), so the
response is not an oracle for the list or for which addresses this host can reach. The reason is
in the audit log (`oauth.cimd.resolve`, one refusal row per client id and reason per hour and at
most 50 an hour; success rows only when a document is first stored or changes) and the gateway
log. The document body is never stored in the audit log.

**What the screens say.** The consent screen shows the host the document was published from
("Client details published by ..."), beside the unchanged name note, callback and warning. That
is a statement about where the details came from, not a verification of the client: the
warning still says to approve only if you started the connection. Document names are cleaned of
control and bidirectional characters. A `cimd` client appears on the OAuth Clients page as
"Client metadata document".

**Removing an entry.** The authorize, consent info, consent decision and token endpoints (both
grants) refuse a `cimd` row whose id is no longer listed, before any code is consumed or refresh
token claimed, so nothing is burnt and the same request works again if the entry returns. Access
tokens already issued live until they expire; to end them sooner delete the client (OAuth Clients
page), which revokes its tokens, after removing the entry (a deleted client is recreated by the
next authorize while the entry exists). The authorization server metadata is served with a
one-hour `Cache-Control`, so a client or intermediary may keep the old flag for up to an hour;
a URL client id that is no longer listed is refused regardless. Rows of any other source are never
affected by the list, and `cimd` rows unused for 30 days with no token, code or rotated marker are
deleted by the 5-minute cleanup.

**Before turning it on.** Advertising the flag makes every CIMD-capable client that needs a
new registration use a URL client id, and the MCP SDK client does not fall back to registration
when that id is refused. A client that already holds stored client information keeps using it,
so an existing connection working is not evidence that a new one would. So:

1. Confirm the 0046 migration took effect (`oauth_clients_registration_source_valid` names
   `cimd`).
2. Probe each intended client's metadata URL from the gateway's own egress and read the
   response (some CDNs challenge automated requests): it must be HTTP 200 JSON with `client_id`
   equal to the URL, hosted callbacks only and no secret.
3. Census the clients in use. A client that registers with a loopback callback and sends a
   metadata URL is refused after the flag is on; it blocks activation.
4. Canary a fresh registration for every intended client class on a non-production instance
   first, and read the `oauth.cimd.resolve` rows (a `denied` row with `not_allowlisted` shows
   the URL a client actually sent).
5. Prefer exact URLs. Use an origin entry only where every path under that origin is controlled
   by the client's operator: an origin entry admits every canonical id under it, limited only by
   the callback host rule and the 500-row cap. Before listing a hosted product, record whether
   its current administrator-created client is confidential; a client that is already working
   can stay as it is.

To switch off: clear the variable and restart. To roll the image back below the version that
introduced this, clear it, delete the `cimd` clients (this revokes their tokens and forces
those connections to start again), and then roll back: an older image's OAuth Clients list
rejects the `cimd` value.

A backend named in `VERIFIED_CALLER_SERVER_NAMES` receives, for a URL client, the credential
`oauth:cimd.<first 32 hex of sha256(client id)>.<first 16 hex of the token family id>` in
`X-Umbrella-Caller`. The family half is per connection (constant across refreshes), so two
installs of one product are two credentials, as two registered clients would be; a backend
cannot recover the URL from it.
### Authorization-code replay (Umbrella fork)

RFC 6749 section 4.1.2 says an authorization code used more than once must be denied and
the tokens issued from it should be revoked. Redeeming a code deletes it, so a second
redemption was always denied with `invalid_grant`, but nothing recorded which tokens the
code had produced and nothing was logged, so whoever redeemed it first stayed signed in.

Every redeemed code now leaves a record for about 15 minutes (the code's lifetime plus five
minutes): the token family it started, the client, the redirect URI and the PKCE challenge,
keyed on the same hash the live code uses and never on the code. It is written in the same
database transaction as the token pair, so the two exist together or not at all. A failed
write fails the grant and the code stays redeemable.

A later presentation of that code is acted on only when it proves possession of the
original exchange: the same client and redirect URI, a `code_verifier` whose S256 digest is
the stored challenge, and for a confidential client its secret. Anything less changes
nothing and writes nothing. Codes travel in redirect URLs, so a code alone is something an
observer can hold; without this check, detection would be a way to end someone else's
session. This narrows the RFC's "should revoke" on purpose.

A presentation that passes writes one `oauth.token.reuse` audit row (`detail.reason` is
`authorization_code_reuse`, as distinct from `refresh_token_reuse`) and uses up the record,
so one compromised code produces one row however often it is replayed. The row says how
many tokens of the family were live (`tokens_live`) and whether this request revoked them
(`family_revoked`). The caller always gets the same `invalid_grant` it got before, in every
mode.

`OAUTH_CODE_REPLAY` chooses what happens next (see `example.env`):

| Value         | Effect                                                                                                                               |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `log` (unset) | Audit only. `tokens_live` above zero is a replay that `revoke` would have turned into a sign-out. Nothing is revoked.                |
| `revoke`      | The same validated replay also revokes the whole token family (the refresh-token family revoke), so the first caller's session ends. |
| `off`         | No record is written, read or removed and no row is written. The full rollback.                                                      |

Any other value behaves as `log` and logs a warning naming it. The value in effect is logged
once at startup.

Moving from `log` to `revoke` is a deliberate step. Whether a real client ever submits the
same code twice after receiving its tokens is not known, and under `revoke` that client
would lose its session. Run `log` for at least a week and read the `authorization_code_reuse`
rows first; the flip is safe when none has `tokens_live` above zero from a client you know.
After the flip, a replay row with `family_revoked: true` followed within minutes by a new
grant for the same user and client means a legitimate client double-submits: set `log` and
investigate.

After deploying migration 0045, confirm it took effect before relying on any of this:
`SELECT to_regclass('oauth_spent_authorization_codes')` returns the table name. If it is
null, logins fail loudly (the record write is part of the grant); set `OAUTH_CODE_REPLAY=off`
to restore them while the migration is investigated.
