/**
 * The security headers of the web app's pages and files.
 *
 * Scripts are the strict part, because the signed-in app holds tool server
 * OAuth tokens in sessionStorage and an injected script is how they would be
 * read out. Every script of the static build is a file of this origin, so
 * `script-src` is `'self'` alone: no nonce, no inline script, no eval.
 * `style-src` keeps `'unsafe-inline'` because the component libraries set style
 * attributes at run time.
 */
import type { ServerResponse } from "node:http";

export interface CspOptions {
  /** Extra `form-action` sources; only the consent document has any. */
  formActionSources?: readonly string[];
  /** Extra `connect-src` sources; only the OAuth callback document has any. */
  connectSources?: readonly string[];
}

export function buildCsp({
  formActionSources = [],
  connectSources = [],
}: CspOptions = {}): string {
  return [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    `form-action ${["'self'", ...formActionSources].join(" ")}`,
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    `connect-src ${["'self'", ...connectSources].join(" ")}`,
  ].join("; ");
}

/**
 * The headers every page, redirect and file of the web app carries. HSTS in
 * production only, so development over http is not forced to https.
 */
export function setBaseHeaders(res: ServerResponse, production: boolean): void {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=()",
  );
  if (production) {
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=63072000; includeSubDomains",
    );
  }
}
