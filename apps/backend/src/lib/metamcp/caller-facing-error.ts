import { ErrorCode } from "@modelcontextprotocol/sdk/types.js";

import { classifyBackendAuthRejection } from "./backend-auth-rejection";
import { isMcpErrorShape } from "./session-error";

/**
 * What a caller is told when a backend call fails at the HTTP or network
 * layer.
 *
 * WHY. The text of a transport failure belongs to something that is not the
 * caller's business: a connect error names the address the gateway dialled, a
 * spawn error names the command, and an upstream 401, 403 or 5xx answer carries
 * whatever body the server (or a proxy in front of it) chose to write. The
 * caller gets a fixed sentence and the status class; the raw text stays in the
 * gateway log, which redacts it (`backendErrorForLogging`).
 *
 * WHAT IS NOT REPLACED. A backend's own answer to the tool call is the
 * caller's to read: a JSON-RPC error (an `McpError`: a validation refusal, a
 * "not found", the SDK's timeout and connection-closed rejections) and an
 * `isError` result both pass through unchanged, because agents read that text
 * to correct their next call. Only the failures below are replaced, and each
 * is matched by the SDK transports' own error shapes (a numeric status plus
 * the message prefix the SDK writes, or a Node system error code), never by a
 * substring of free text, the same discipline as `backend-auth-rejection.ts`.
 * The gateway's own errors (an unknown tool, an unavailable backend, a typed
 * enrollment refusal) are not transport failures and pass through too.
 *
 * PURE and DB-free, so the audit middleware's static graph stays so.
 */

/** The class a replaced failure is reported under. */
export type BackendFailureClass = "401" | "403" | "5xx" | "transport";

export interface CallerFacingFailure {
  failureClass: BackendFailureClass;
  /** Fixed text for the caller. Never contains any part of the raw error. */
  message: string;
}

const MAX_CHAIN_DEPTH = 8;

const STREAMABLE_PREFIX = "Streamable HTTP error: ";
const SSE_ERROR_PREFIX = "SSE error: ";
const SSE_POST_PATTERN = /^Error POSTing to endpoint \(HTTP (\d{3})\): /;

// Node system error codes that mean "the connection to the backend could not
// be made or was lost", as undici and the net stack report them.
const NETWORK_ERRNO = new Set([
  "ECONNREFUSED",
  "ECONNRESET",
  "ECONNABORTED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "EPIPE",
  "EADDRNOTAVAIL",
]);

/** Every error of a `.cause` chain, following an AggregateError's members. */
function chainOf(error: unknown): Error[] {
  const links: Error[] = [];
  const seen = new Set<unknown>();
  const visit = (value: unknown, depth: number): void => {
    if (depth >= MAX_CHAIN_DEPTH || !(value instanceof Error)) return;
    if (seen.has(value)) return;
    seen.add(value);
    links.push(value);
    if (value instanceof AggregateError) {
      for (const member of value.errors) visit(member, depth + 1);
    }
    visit((value as { cause?: unknown }).cause, depth + 1);
  };
  visit(error, 0);
  return links;
}

/**
 * The HTTP status the SDK transport recorded for a failed request, taken only
 * from the transport's own shapes: a numeric `.code` beside the Streamable
 * prefix or the SSE prefix, or the SSE POST failure's message prefix.
 */
function transportHttpStatus(link: Error): number | undefined {
  const code = (link as { code?: unknown }).code;
  if (typeof code === "number") {
    return link.message.startsWith(STREAMABLE_PREFIX) ||
      link.message.startsWith(SSE_ERROR_PREFIX)
      ? code
      : undefined;
  }
  if (code === undefined) {
    const match = SSE_POST_PATTERN.exec(link.message);
    if (match) return Number(match[1]);
  }
  return undefined;
}

function isNetworkFailure(link: Error): boolean {
  const { code, syscall } = link as { code?: unknown; syscall?: unknown };
  if (typeof code === "string") {
    if (NETWORK_ERRNO.has(code) || code.startsWith("UND_ERR_")) return true;
  }
  // `spawn <command> ENOENT` and its kin: a STDIO command that cannot start.
  if (typeof syscall === "string" && syscall.startsWith("spawn")) return true;
  // undici's wrapper, whose own message says nothing but whose cause names
  // the address.
  if (link.name === "TypeError" && link.message === "fetch failed") return true;
  // An SSE stream that failed with no HTTP status (a connect or read error).
  if (link.message.startsWith(SSE_ERROR_PREFIX) && typeof code !== "number") {
    return true;
  }
  return false;
}

function failureText(failureClass: BackendFailureClass): string {
  switch (failureClass) {
    case "401":
    case "403":
      return `The backend refused the request (HTTP ${failureClass}). Details are in the gateway log.`;
    case "5xx":
      return "The backend failed the request (HTTP 5xx). Details are in the gateway log.";
    case "transport":
      return "The backend could not be reached, or the connection to it failed. Details are in the gateway log.";
  }
}

/**
 * The replacement for `error`, or undefined when the caller may see it as it
 * is (a JSON-RPC answer, a result, or any failure of the gateway's own).
 */
export function classifyBackendFailureForCaller(
  error: unknown,
): CallerFacingFailure | undefined {
  if (!(error instanceof Error)) return undefined;
  // A JSON-RPC answer (or the SDK's own timeout and connection-closed
  // rejection) is never a transport failure, and a gateway-typed error such as
  // an unavailable backend carries fixed text and its own code.
  if (isMcpErrorShape(error)) return undefined;

  const make = (failureClass: BackendFailureClass): CallerFacingFailure => ({
    failureClass,
    message: failureText(failureClass),
  });

  const refusal = classifyBackendAuthRejection(error);
  if (refusal) return make(refusal.status === 401 ? "401" : "403");

  const links = chainOf(error).filter((link) => !isMcpErrorShape(link));
  for (const link of links) {
    const status = transportHttpStatus(link);
    if (status !== undefined && status >= 500 && status <= 599) {
      return make("5xx");
    }
  }
  if (links.some(isNetworkFailure)) return make("transport");
  return undefined;
}

/** The fixed caller text for `error`, or undefined when it passes unchanged. */
export function callerFacingBackendMessage(error: unknown): string | undefined {
  return classifyBackendFailureForCaller(error)?.message;
}

/**
 * The error `toCallerFacingError` throws: a plain `Error` carrying the JSON-RPC
 * internal-error code and the status class as `data`. The SDK server turns an
 * error's integer `code`, `message` and `data` into the JSON-RPC answer as
 * they are, so the consumer reads one "MCP error -32603: <fixed text>". An
 * `McpError` here would add its own "MCP error -32603: " prefix to a message
 * the SDK then prefixes again on the consumer side.
 */
export class CallerFacingBackendError extends Error {
  readonly code = ErrorCode.InternalError;
  readonly data: { statusClass: BackendFailureClass };

  constructor(failure: CallerFacingFailure) {
    super(failure.message);
    this.name = "CallerFacingBackendError";
    this.data = { statusClass: failure.failureClass };
  }
}

/**
 * The error to throw to an MCP caller: the fixed replacement (JSON-RPC
 * internal error) when `error` is a replaced failure, else `error` itself so
 * every other failure keeps its answer.
 */
export function toCallerFacingError(error: unknown): unknown {
  const failure = classifyBackendFailureForCaller(error);
  return failure ? new CallerFacingBackendError(failure) : error;
}
