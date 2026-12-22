import type { ServerResponse } from "node:http";

/**
 * Sends one comment line as soon as this GET opens a listening stream. A proxy
 * may hold a response's status back until the first byte of its body, and an
 * idle stream's first byte is the SDK's keepalive, 15 s later. Until then the
 * caller cannot tell whether its stream was accepted. A comment is no event, so
 * clients skip it as they skip the keepalive.
 *
 * On this route only a stream is answered with 200; refusals stay as they are.
 */
export function announceOpenStream(res: ServerResponse): void {
  const writeHead = res.writeHead.bind(res) as (
    ...args: unknown[]
  ) => ServerResponse;
  res.writeHead = ((...args: unknown[]) => {
    writeHead(...args);
    if (res.statusCode === 200) res.write(": open\n\n");
    return res;
  }) as typeof res.writeHead;
}
