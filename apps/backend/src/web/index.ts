/**
 * The web app, served by this process from its static build: the pages with
 * their redirects and security headers, and the files they load. A request
 * that is neither passes through untouched.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import express from "express";

import { documentHandler, renderDocument } from "./document";
import { serveStaticFiles } from "./static";

export { createSessionCheck } from "./session";

export interface WebRouterOptions {
  /** `apps/frontend`: it holds the build (dist/) and public/. */
  frontendDir: string;
  /** Whether a request's cookie belongs to a session. */
  hasSession: (cookie: string | undefined) => Promise<boolean>;
  env?: NodeJS.ProcessEnv;
}

/** Throws when the app has not been built. */
export function createWebRouter({
  frontendDir,
  hasSession,
  env = process.env,
}: WebRouterOptions): express.Router {
  const production = env.NODE_ENV === "production";
  const template = readFileSync(
    path.join(frontendDir, "dist", "index.html"),
    "utf8",
  );
  // Its own router, so it needs the setting itself: page and file paths answer
  // only as they are written.
  const router = express.Router({ caseSensitive: true });
  router.use(
    documentHandler({
      html: renderDocument(template, env),
      hasSession,
      production,
    }),
  );
  serveStaticFiles(router, frontendDir, production);
  return router;
}
