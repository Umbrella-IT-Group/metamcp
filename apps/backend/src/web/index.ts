/**
 * The web app, served by this process from its static build: the pages with
 * their redirects and security headers, and the files they load. A request
 * that is neither passes through untouched.
 */
import { readFileSync } from "node:fs";
import path from "node:path";

import express from "express";

import logger from "@/utils/logger";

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

/**
 * In production a missing build throws: the gateway would otherwise run with
 * no way to sign in. Elsewhere the development server serves the app, so the
 * router is left empty.
 */
export function createWebRouter({
  frontendDir,
  hasSession,
  env = process.env,
}: WebRouterOptions): express.Router {
  const production = env.NODE_ENV === "production";
  // Its own router, so it needs the setting itself: page and file paths answer
  // only as they are written.
  const router = express.Router({ caseSensitive: true });
  const index = path.join(frontendDir, "dist", "index.html");
  let template: string;
  try {
    template = readFileSync(index, "utf8");
  } catch (error) {
    if (production || (error as NodeJS.ErrnoException).code !== "ENOENT") {
      throw error;
    }
    logger.warn(
      `The web app is not built (${index} is missing), so this process serves no pages.`,
    );
    return router;
  }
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
