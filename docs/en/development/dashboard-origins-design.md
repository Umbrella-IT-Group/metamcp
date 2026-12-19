# Multiple dashboard origins with one OIDC provider

The gateway can accept additional browser origins through `EXTRA_TRUSTED_ORIGINS`. The dashboard warning and browser auth client still read one `NEXT_PUBLIC_APP_URL`. The server uses one `APP_URL` to build the dashboard OIDC callback. An installation serving the dashboard on two HTTPS hostnames can therefore serve both pages while a fresh OIDC login on the second hostname fails.

## Design question

Alex, would you prefer a separate opt-in dashboard origin allowlist or an explicit dashboard mode for the existing trusted origin list? A separate list would keep existing CORS grants from implicitly enabling dashboard sign-in on those origins.

Proposed flow for an approved dashboard origin:

1. The browser sends dashboard auth requests to the origin it loaded and shows no domain warning.
2. The relay resolves the dashboard host against an exact HTTPS allowlist. The generated callback uses the matched origin, and the browser keeps its state and session cookies on that host.
3. The existing OIDC provider and identity store serve both hostnames. The operator registers each exact callback with the identity provider.

The main implementation choice is whether to configure Better Auth's allowlisted dynamic base URL for the dashboard relay or use a static handler per configured origin. Dynamic resolution would reuse Better Auth's host validation. Static handlers would let the existing canonical Auth instance and MCP OAuth routes keep their current configuration. Both choices need to preserve the canonical behavior for single-host deployments and validate how the reverse proxy supplies the public hostname.

## Acceptance

- A fresh login from each configured hostname completes the exact callback and opens an authenticated dashboard on that same hostname.
- An unlisted hostname still shows the domain warning and cannot select a new callback origin.
- Existing single-origin dashboard sign-in, browser session cookies, and the MCP OAuth issuer keep their established behavior.
- Proxy and application tests cover hostname selection and the two callback URLs. A browser test covers the full OIDC flow with host-only cookies.
