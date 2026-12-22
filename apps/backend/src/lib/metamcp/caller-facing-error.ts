import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";

import { classifyBackendAuthRejection } from "./backend-auth-rejection";
import { gatewayTimeoutHint } from "./metamcp-middleware/timeout-hint.functional";
import { isMcpErrorShape } from "./session-error";

/**
 * What a caller is told when a backend call fails at the HTTP or network
 * layer.
 *
 * WHY. The text of a transport failure belongs to something that is not the
 * caller's business: a connect error names the address the gateway dialled, and
 * an upstream 401, 403 or 5xx answer carries whatever body the server (or a
 * proxy in front of it) chose to write. The caller gets a fixed sentence and
 * the status class; the raw text stays in the gateway log, which redacts it
 * (`backendErrorForLogging`).
 *
 * WHAT IS NOT REPLACED. A backend's own answer to the tool call is the
 * caller's to read: a JSON-RPC error (an `McpError`: a validation refusal, a
 * "not found", the SDK's timeout rejections) and an `isError` result both pass
 * through unchanged, because agents read that text to correct their next call.
 * The SDK's connection-closed rejection of a sent call only gains a sentence
 * (below). Only the failures below are replaced, and each is matched by the
 * SDK transport's own error shapes (a numeric status plus the message prefix
 * the SDK writes, or a Node system error code), never by a substring of free
 * text, the same discipline as `backend-auth-rejection.ts`. The gateway's own
 * errors (an unknown tool, an unavailable backend, a typed
 * enrollment refusal) are not transport failures and pass through too.
 *
 * AFTER A tools/call WAS SENT. A lost connection or a 5xx answer does not say
 * whether the tool ran, so the text says the outcome is unknown, in the words
 * of the timeout answer: "could not be reached" reads as "nothing happened",
 * and an agent then repeats a write. Only an error noted at the send
 * (`noteToolCallSendFailure`) says so, because a failed listing or reconnect
 * never sent a call, and neither did a call that met a refused connection.
 * Calls that were still waiting when another call's refused connection closed
 * the session get the sentence too: the SDK rejects them all with the same
 * error, and "check first" is the safe side of not knowing.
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

// The failures thrown by the send of a tools/call itself. Held by identity, so
// the error stays as it was for the replay check, the audit and the logs.
const toolCallSendFailures = new WeakSet<object>();

/** Record that `error` came out of sending a tools/call to a backend. */
export function noteToolCallSendFailure(error: unknown): void {
  if (error instanceof Error) toolCallSendFailures.add(error);
}

// A certificate is checked during the handshake, before any request is sent.
const CERTIFICATE_ERRNO =
  /^(ERR_TLS_CERT_|CERT_|SELF_SIGNED_CERT|DEPTH_ZERO_SELF_SIGNED|UNABLE_TO_)/;

/** The failure shows that no request reached the backend. */
function failedBeforeSending(link: Error): boolean {
  const { code, syscall } = link as { code?: unknown; syscall?: unknown };
  // Node names the step that failed: the name lookup or the connect.
  if (syscall === "connect" || syscall === "getaddrinfo") return true;
  return (
    typeof code === "string" &&
    (code === "UND_ERR_CONNECT_TIMEOUT" || CERTIFICATE_ERRNO.test(code))
  );
}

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
 * from the transport's own shape: a numeric `.code` beside its message prefix.
 */
function transportHttpStatus(link: Error): number | undefined {
  const code = (link as { code?: unknown }).code;
  return typeof code === "number" && link.message.startsWith(STREAMABLE_PREFIX)
    ? code
    : undefined;
}

function isNetworkFailure(link: Error): boolean {
  const { code } = link as { code?: unknown };
  if (typeof code === "string") {
    if (NETWORK_ERRNO.has(code) || code.startsWith("UND_ERR_")) return true;
  }
  // undici's wrapper, whose own message says nothing but whose cause names
  // the address.
  return link.name === "TypeError" && link.message === "fetch failed";
}

function failureText(
  failureClass: BackendFailureClass,
  mayHaveRun: boolean,
): string {
  const outcome = mayHaveRun ? ` ${gatewayTimeoutHint()}` : "";
  switch (failureClass) {
    case "401":
    case "403":
      return `The backend refused the request (HTTP ${failureClass}). Details are in the gateway log.`;
    case "5xx":
      return `The backend failed the request (HTTP 5xx).${outcome} Details are in the gateway log.`;
    case "transport":
      return mayHaveRun
        ? `The connection to the backend failed during the call.${outcome} Details are in the gateway log.`
        : "The backend could not be reached, or the connection to it failed. Details are in the gateway log.";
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

  const sent = toolCallSendFailures.has(error);
  const make = (
    failureClass: BackendFailureClass,
    mayHaveRun = false,
  ): CallerFacingFailure => ({
    failureClass,
    message: failureText(failureClass, mayHaveRun),
  });

  const refusal = classifyBackendAuthRejection(error);
  if (refusal) return make(refusal.status === 401 ? "401" : "403");

  const links = chainOf(error).filter((link) => !isMcpErrorShape(link));
  for (const link of links) {
    const status = transportHttpStatus(link);
    if (status !== undefined && status >= 500 && status <= 599) {
      return make("5xx", sent);
    }
  }
  if (links.some(isNetworkFailure)) {
    return make("transport", sent && !links.some(failedBeforeSending));
  }
  return undefined;
}

const CLOSED_MESSAGE = /^(?:MCP error -32000: )?Connection closed$/;

/**
 * The SDK's rejection of a sent tools/call whose connection closed while it
 * waited (a cut answer stream): the same code, `data` and first sentence, with
 * the unknown outcome added. Undefined for anything else.
 */
function closedUnderCall(error: unknown): McpError | undefined {
  if (!(error instanceof Error) || !toolCallSendFailures.has(error)) {
    return undefined;
  }
  const { code, data } = error as { code?: unknown; data?: unknown };
  if (code !== ErrorCode.ConnectionClosed) return undefined;
  if (!CLOSED_MESSAGE.test(error.message)) return undefined;
  return new McpError(
    ErrorCode.ConnectionClosed,
    `Connection closed. ${gatewayTimeoutHint()}`,
    data,
  );
}

/** The fixed caller text for `error`, or undefined when it passes unchanged. */
export function callerFacingBackendMessage(error: unknown): string | undefined {
  return (
    closedUnderCall(error)?.message ??
    classifyBackendFailureForCaller(error)?.message
  );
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
  const closed = closedUnderCall(error);
  if (closed) return closed;
  const failure = classifyBackendFailureForCaller(error);
  return failure ? new CallerFacingBackendError(failure) : error;
}
