/**
 * What the web server in front of this process does to a public request, done
 * here too, so that a caller gets the same answer with or without it.
 */
import type express from "express";

/**
 * Base for the request URLs built in this process to ask better-auth about a
 * request. Never built from the caller's Host header: one that is not a valid
 * authority makes `new URL` throw, and the caller reads that as a failure.
 */
export const INTERNAL_REQUEST_BASE = "http://localhost:12009";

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
