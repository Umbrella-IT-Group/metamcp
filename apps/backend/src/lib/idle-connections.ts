import type { Server } from "node:http";

/**
 * How long a connection may sit idle between two requests before the gateway
 * closes it. It has to outlast the client's own idle time (a tunnel or reverse
 * proxy commonly keeps 90 seconds): if the server closes first, a request can
 * be sent on a closing connection, and the caller cannot tell whether it ran.
 * docker-entrypoint.sh gives the web server the same value.
 */
const IDLE_CONNECTION_MS = 120_000;

export function holdIdleConnections(server: Server): void {
  server.keepAliveTimeout = IDLE_CONNECTION_MS;
  // Kept above the idle time, so the limit on receiving headers never ends a
  // connection that waits for its next request.
  server.headersTimeout = IDLE_CONNECTION_MS + 5_000;
}
