/**
 * The files of the web app: the build's assets, and the logos, icons and
 * translations that are served as they are.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

import express from "express";

import { setBaseHeaders } from "./csp";

/** Served by name from the top of public/. */
const ROOT_FILES = [
  "favicon.ico",
  "icon.png",
  "umbrella-bug.png",
  "umbrella-logo-full.png",
  "umbrella-wordmark.png",
];

/** Directories of public/. `branding` is where an install mounts its logo. */
const DIRECTORIES = ["locales", "branding"];

/**
 * Every built asset, compressed once at start. An asset's name carries a hash
 * of its content, so these never change while the process runs.
 */
function loadAssets(directory: string) {
  return new Map(
    readdirSync(directory, { withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => {
        const identity = readFileSync(path.join(directory, entry.name));
        return [
          // Typed as string, so any request path can be looked up.
          `/assets/${entry.name}` as string,
          {
            type: path.extname(entry.name),
            identity,
            // Quality 9: the default, 11, adds seconds to the start of the
            // gateway to save a few percent.
            br: brotliCompressSync(identity, {
              params: { [constants.BROTLI_PARAM_QUALITY]: 9 },
            }),
            gzip: gzipSync(identity),
          },
        ] as const;
      }),
  );
}

export function serveStaticFiles(
  router: express.Router,
  frontendDir: string,
  production: boolean,
): void {
  const publicDir = path.join(frontendDir, "public");
  const assets = loadAssets(path.join(frontendDir, "dist", "assets"));
  // The two icons sit in app/ for as long as Next builds it.
  const rootFiles = new Map(
    ROOT_FILES.map((name) => [
      `/${name}`,
      existsSync(path.join(publicDir, name))
        ? publicDir
        : path.join(frontendDir, "app"),
    ]),
  );

  router.use((req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") return next();

    // An exact key, so no request path is ever turned into a file path.
    const asset = assets.get(req.path);
    if (asset) {
      setBaseHeaders(res, production);
      res.type(asset.type);
      res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
      res.setHeader("Vary", "Accept-Encoding");
      // Asked one at a time: given both, Express follows the client's order,
      // and browsers list gzip first.
      const encoding = req.acceptsEncodings("br")
        ? "br"
        : req.acceptsEncodings("gzip")
          ? "gzip"
          : undefined;
      const body = encoding ? asset[encoding] : asset.identity;
      if (encoding) res.setHeader("Content-Encoding", encoding);
      res.setHeader("Content-Length", body.length);
      res.end(body);
      return;
    }

    const root = rootFiles.get(req.path);
    if (root) {
      setBaseHeaders(res, production);
      // With `root`, so a hidden directory above the install is not refused.
      res.sendFile(req.path.slice(1), { root });
      return;
    }
    next();
  });

  for (const directory of DIRECTORIES) {
    router.use(
      `/${directory}`,
      express.static(path.join(publicDir, directory), {
        index: false,
        redirect: false,
        setHeaders: (res) => setBaseHeaders(res, production),
      }),
    );
  }
}
