/**
 * What a public request goes through before anything routes on it. Each step
 * keeps a behaviour of the web server that used to stand in front of this
 * process, so that no client notices it is gone.
 */
import type express from "express";

/** The port the gateway serves everything on. */
export const GATEWAY_PORT = 12008;

/**
 * Base for the request URLs built in this process to ask better-auth about a
 * request. Never built from the caller's Host header: one that is not a valid
 * authority makes `new URL` throw, and the caller reads that as a failure.
 */
export const INTERNAL_REQUEST_BASE = "http://localhost:12009";

const INTERNAL_HOST = new URL(INTERNAL_REQUEST_BASE).host;

/**
 * Give every request the Host that handlers have always been given. Nothing
 * here decides anything on the caller's Host, and the MCP SDK answers 400 to
 * one that is missing or does not make a URL (HTTP/1.0 without the header, an
 * IPv6 literal not in its shortest form), which callers were served with.
 */
export function replaceHost(
  req: express.Request,
  _res: express.Response,
  next: express.NextFunction,
): void {
  req.headers.host = INTERNAL_HOST;
  next();
}

/**
 * An HTTP/1.0 caller that did not ask to keep the connection may read its
 * answer until the close. The MCP SDK says keep-alive on its own answers and
 * Node obeys that over the request, so close the connection here.
 */
export function closeAfterHttp10(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
): void {
  if (
    req.httpVersion === "1.0" &&
    !/keep-alive/i.test(req.headers.connection ?? "")
  ) {
    res.once("finish", () => req.socket.end());
  }
  next();
}

/** Where to listen. Only the development setup moves it, never `PORT`. */
export function listenPort(env: NodeJS.ProcessEnv): number {
  return Number(env.GATEWAY_DEV_PORT) || GATEWAY_PORT;
}

/**
 * Answer a path holding a backslash, a repeated slash or a trailing slash with
 * a 308 to its plain form. Without this the router accepts some of these and
 * answers 404 to others. The query string is left as sent.
 */
export function normalisePath(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
): void {
  // An absolute-form target (`GET http://host/path`) is left to the router.
  if (!req.url.startsWith("/")) return next();

  const q = req.url.indexOf("?");
  const path = q === -1 ? req.url : req.url.slice(0, q);
  const query = q === -1 ? "" : req.url.slice(q);
  // Backslashes first: a browser reads `/\host` in a Location as `//host`,
  // which leaves this origin.
  let clean = path.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  if (clean.length > 1 && clean.endsWith("/")) clean = clean.slice(0, -1);
  if (clean === path) return next();

  // 308 keeps the method and the body.
  res.redirect(308, clean + query);
}

/**
 * The callback for `app.listen`. Express hands it a listen error (a taken
 * port) instead of throwing, and a process that ignores the argument stays up
 * and serves nothing.
 */
export function exitOnListenError(onListening: () => void | Promise<void>) {
  return (error?: Error): void => {
    if (error) {
      console.error("Fatal startup error: cannot listen:", error.message);
      // eslint-disable-next-line no-process-exit -- the point of this function
      process.exit(1);
    } else {
      void onListening();
    }
  };
}
