/**
 * The short reason shown beside "last connect failed" on the servers page.
 *
 * WHY a scrub. The text comes from a failed connection: an undici error, a
 * backend's own message, a transport error that can quote the URL it dialled.
 * A remote MCP server's URL routinely carries a credential (a token in the
 * path, an `api_key` in the query, user info), and a backend can echo a header
 * back. None of that may reach the browser, so the stored reason is reduced
 * before it is kept:
 *
 *  - every URL becomes `scheme://host[:port]`: user info, path, query string
 *    and fragment are dropped (a path can hold a token too, which the shared
 *    redaction keeps, so this goes further than it);
 *  - the rest goes through `redactDiagnosticText` (Authorization and cookie
 *    values, bearer tokens, secret-named `key=value` pairs, JWTs, hex and
 *    other long opaque runs, gateway API keys);
 *  - line breaks and control characters become single spaces, and the text is
 *    capped at CONNECT_FAILURE_REASON_MAX_LENGTH, after redaction so a cut can
 *    never leave half a secret behind.
 *
 * Best effort by construction, like the redaction it builds on: the first line
 * of defence is that the callers pass fixed text or a syscall and address
 * (client.ts), not a response body. Pure.
 */
import { redactDiagnosticText } from "../diagnostic-redaction";

export const CONNECT_FAILURE_REASON_MAX_LENGTH = 200;

const FALLBACK = "Connect failed";

// scheme://[userinfo@]host[:port][path][?query][#fragment]; user info ends at
// the last at sign of the authority, since a password can contain one.
const URL_PATTERN =
  /\b([a-z][a-z0-9+.-]*:\/\/)(?:[^\s/?#"'<>]*@)?([^\s/?#"'<>]*)[^\s"'<>]*/gi;

// C0 controls (including CR, LF, tab, NUL) and DEL.
// eslint-disable-next-line no-control-regex
const CONTROL_PATTERN = /[\u0000-\u001f\u007f]+/g;

export function scrubConnectFailureReason(text: string): string {
  const origins = text.replace(
    URL_PATTERN,
    (_match, scheme: string, host: string) => `${scheme}${host}`,
  );
  const flat = redactDiagnosticText(origins)
    .replace(CONTROL_PATTERN, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!flat) return FALLBACK;
  return flat.length > CONNECT_FAILURE_REASON_MAX_LENGTH
    ? `${flat.slice(0, CONNECT_FAILURE_REASON_MAX_LENGTH - 3)}...`
    : flat;
}

const SDK_HTTP_PREFIXES = ["Streamable HTTP error: ", "SSE error: "];
const SSE_POST_PATTERN = /^Error POSTing to endpoint \(HTTP (\d{3})\): /;
const MAX_CAUSE_DEPTH = 8;

/**
 * The reason for one failed connect attempt. An SDK transport error that
 * quotes the backend's response (a 5xx page, an error JSON) is reduced to its
 * HTTP status: the body is the backend's text, so it is not shown, in the same
 * way the connect log keeps a 401/403 body out of its event. Anything else
 * keeps `detail`, the caller's own one-line description (the unwrapped
 * network error, `connect ECONNREFUSED host:port`). The match is on the SDK's
 * own message prefixes plus a numeric HTTP status, never a substring, like
 * `classifyBackendAuthRejection`.
 */
export function connectFailureReasonOf(error: unknown, detail: string): string {
  const seen = new Set<unknown>();
  let current: unknown = error;
  for (let depth = 0; depth < MAX_CAUSE_DEPTH; depth += 1) {
    if (!(current instanceof Error) || seen.has(current)) break;
    seen.add(current);
    const { message } = current;
    const code = (current as { code?: unknown }).code;
    if (
      typeof code === "number" &&
      code >= 100 &&
      code <= 599 &&
      SDK_HTTP_PREFIXES.some((prefix) => message.startsWith(prefix))
    ) {
      return `the backend answered the connect with HTTP ${code}`;
    }
    if (code === undefined) {
      const match = SSE_POST_PATTERN.exec(message);
      if (match) {
        return `the backend answered the connect with HTTP ${match[1]}`;
      }
    }
    current = (current as { cause?: unknown }).cause;
  }
  return detail;
}
