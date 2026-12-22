import {
  auth,
  type OAuthClientProvider,
} from "@modelcontextprotocol/sdk/client/auth.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPClientTransportOptions,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ClientRequest } from "@modelcontextprotocol/sdk/types.js";
import { isRelayedUpstream401 } from "@repo/zod-types";
import { useMemoizedFn } from "ahooks";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { z } from "zod";

import { SESSION_KEYS } from "@/lib/constants";

import { ConnectionStatus } from "../lib/constants";
import { getAppUrl } from "../lib/env";
import { resolveRequestTimeouts } from "../lib/mcp-request-options";
import {
  createAuthProvider,
  scopeAuthProviderToAttempt,
} from "../lib/oauth-provider";
import { trpc } from "../lib/trpc";

interface UseConnectionOptions {
  mcpServerUuid: string;
  url: string;
  bearerToken?: string;
  isMetaMCP?: boolean;
  includeInactiveServers?: boolean;
  enabled?: boolean; // Skip hook execution when false
}

// Name a server to the proxy. A registered server is named by its uuid alone:
// the proxy then connects to the url stored on that row, which is what lets the
// server page reach a backend on the gateway's private network, and the url
// (which can carry a credential in its query string) stays out of this request.
// Only a target with no uuid is named by url, and the proxy holds that to
// public destinations.
function appendRemoteTarget(
  proxyUrl: URL,
  mcpServerUuid: string,
  url: string,
): void {
  if (mcpServerUuid) {
    proxyUrl.searchParams.append("mcpServerUuid", mcpServerUuid);
  } else {
    proxyUrl.searchParams.append("url", url);
  }
}

// A transport belongs to the connection that created it, not to the current
// target's options. End Streamable HTTP sessions before close() aborts their
// controller, and still close the client if ending its session fails.
async function closeConnection(client: Client, transport?: Transport) {
  try {
    if (transport instanceof StreamableHTTPClientTransport) {
      await transport.terminateSession();
    }
  } catch (error) {
    console.error("Error ending MCP session:", error);
  }
  try {
    await client.close();
  } catch (error) {
    console.error("Error closing MCP connection:", error);
  }
}

export function useConnection({
  mcpServerUuid,
  url,
  bearerToken,
  isMetaMCP = false,
  includeInactiveServers = false,
  enabled = true,
}: UseConnectionOptions) {
  const authProvider = createAuthProvider(mcpServerUuid, url);
  const [connectionStatus, setConnectionStatus] =
    useState<ConnectionStatus>("disconnected");
  const [mcpClient, setMcpClient] = useState<Client | null>(null);
  // Detach ownership synchronously before an asynchronous close. A newer
  // connect must neither close this pair again nor inherit the old client.
  const activeConnectionRef = useRef<{
    client: Client;
    transport: Transport;
  } | null>(null);
  const mountedRef = useRef(true);
  // Every connect() is an attempt, numbered from this counter, and an attempt
  // is current only while the counter still holds its number. A newer
  // connect(), a disconnect(), a change of what the hook connects to and an
  // unmount each move the counter on. An attempt that was waiting (on the
  // proxy health check, the handshake or a sign-in) finds out it was
  // superseded when it resumes, closes what it opened, and leaves the state and
  // the hook's sign-in flow alone. Without this the attempt that finishes last
  // decides which connection the page holds, and a slow connect to the target
  // the person just left replaces the one they selected.
  const attemptRef = useRef(0);

  // Fetch timeout configurations from the database
  const { data: mcpTimeout } = trpc.frontend.config.getMcpTimeout.useQuery(
    undefined,
    { enabled: enabled },
  );
  const { data: mcpMaxTotalTimeout } =
    trpc.frontend.config.getMcpMaxTotalTimeout.useQuery(undefined, {
      enabled: enabled,
    });
  const { data: mcpResetTimeoutOnProgress } =
    trpc.frontend.config.getMcpResetTimeoutOnProgress.useQuery(undefined, {
      enabled: enabled,
    });

  // useMemoizedFn (ahooks) erases the generic <T> from the wrapped function's
  // type, collapsing makeRequest's return to Promise<unknown> and breaking
  // schema-inferred call sites (zod 4 tightened output<T> from any to
  // unknown). The memoized function's runtime behavior is unchanged, so we
  // cast back to the real generic signature it implements.
  const makeRequest = useMemoizedFn(
    async <T extends z.ZodType>(
      request: ClientRequest,
      schema: T,
      options?: RequestOptions & { suppressToast?: boolean },
    ): Promise<z.output<T>> => {
      // State can still expose the previous client while its close awaits a
      // server response. Only the pair that still owns the connection may send.
      const client = activeConnectionRef.current?.client;
      if (!client) {
        throw new Error("MCP client not connected");
      }
      try {
        const abortController = new AbortController();

        // Get configurable timeout values from database, similar to backend metamcp-proxy.ts.
        // The fallbacks apply only while a setting has not loaded; a stored
        // value is used as stored (see lib/mcp-request-options.ts).
        const mcpRequestOptions: RequestOptions = {
          signal: options?.signal ?? abortController.signal,
          ...resolveRequestTimeouts(
            {
              resetTimeoutOnProgress: mcpResetTimeoutOnProgress,
              timeout: mcpTimeout,
              maxTotalTimeout: mcpMaxTotalTimeout,
            },
            {
              resetTimeoutOnProgress: options?.resetTimeoutOnProgress,
              timeout: options?.timeout,
              maxTotalTimeout: options?.maxTotalTimeout,
            },
          ),
        };

        // The SDK asks the server for progress, and resets the timeout on it,
        // only when a handler is set. No page shows the progress itself.
        if (mcpRequestOptions.resetTimeoutOnProgress) {
          mcpRequestOptions.onprogress = () => {};
        }

        return await client.request(request, schema, mcpRequestOptions);
      } catch (e: unknown) {
        if (!options?.suppressToast) {
          const errorString = (e as Error).message ?? String(e);
          toast.error(errorString);
        }
        throw e;
      }
    },
  ) as <T extends z.ZodType>(
    request: ClientRequest,
    schema: T,
    options?: RequestOptions & { suppressToast?: boolean },
  ) => Promise<z.output<T>>;

  const checkProxyHealth = useMemoizedFn(async () => {
    try {
      const proxyHealthUrl = new URL(`/mcp-proxy/server/health`, getAppUrl());

      // Cookies will be sent automatically by the browser
      const proxyHealthResponse = await fetch(proxyHealthUrl, {
        credentials: "include", // Ensure cookies are sent
      });
      const proxyHealth = await proxyHealthResponse.json();
      if (proxyHealth?.status !== "ok") {
        throw new Error("MCP Proxy Server is not healthy");
      }
    } catch (e) {
      console.error("Couldn't connect to MCP Proxy Server", e);
      throw e;
    }
  });

  const is401Error = useMemoizedFn((error: unknown): boolean => {
    return Boolean(
      // A tool server's 401, relayed by the proxy with its status in `data` (an
      // empty 401 body leaves no "401" in the text).
      isRelayedUpstream401(error) ||
        (error instanceof Error && error.message.includes("401")) ||
        (error instanceof Error && error.message.includes("Unauthorized")) ||
        // Handle fetch errors that might come from streamable HTTP
        (error instanceof TypeError && error.message.includes("401")) ||
        // Handle response errors
        (error &&
          typeof error === "object" &&
          "status" in error &&
          (error as { status: number }).status === 401),
    );
  });

  const isProxyAuthError = useMemoizedFn((error: unknown): boolean => {
    return (
      error instanceof Error &&
      error.message.includes("Authentication required. Use the session token")
    );
  });

  const handleAuthError = useMemoizedFn(
    async (error: unknown, attemptAuthProvider: OAuthClientProvider) => {
      if (is401Error(error)) {
        sessionStorage.setItem(SESSION_KEYS.SERVER_URL, url || "");
        sessionStorage.setItem(SESSION_KEYS.MCP_SERVER_UUID, mcpServerUuid);

        const result = await auth(attemptAuthProvider, {
          serverUrl: url || "",
        });
        return result === "AUTHORIZED";
      }
      return false;
    },
  );

  const connect = useMemoizedFn(
    async (_e?: unknown, retryCount: number = 0): Promise<void> => {
      // A page can have queued disconnect().then(connect) before it unmounts.
      // Invalidation alone cannot stop that later call taking a fresh token.
      if (!mountedRef.current) return;

      // Taking the next number supersedes every earlier attempt, the ones
      // still in flight included, even when this call returns early below.
      attemptRef.current += 1;
      const attempt = attemptRef.current;
      const isCurrent = () => attemptRef.current === attempt;
      const attemptAuthProvider = scopeAuthProviderToAttempt(
        authProvider,
        isCurrent,
      );

      // Skip connection if hook is disabled
      if (!enabled) {
        console.warn("Cannot connect: useConnection hook is disabled");
        setConnectionStatus("disconnected");
        return;
      }

      // The page reads this to show progress and to know a connect is under
      // way, so a second connect is not started for the same target.
      setConnectionStatus("connecting");
      const previous = activeConnectionRef.current;
      activeConnectionRef.current = null;
      setMcpClient(null);

      // The capabilities are what a tool server sees when a detail page
      // connects, and a server may list its tools by them, so they stay.
      const client = new Client(
        {
          name: "metamcp-proxy",
          version: "2.0.0",
        },
        {
          capabilities: {
            sampling: {},
            roots: {
              listChanged: true,
            },
          },
        },
      );

      // What this attempt has opened, so it can close it when it turns out to
      // be superseded. Ending the session comes first for the same reason as
      // in disconnect(): close() aborts the transport, after which the DELETE
      // could not be sent. Neither step sends a cancellation, and neither may
      // throw into the caller; a failure is reported and the attempt ends.
      let transport: Transport | undefined;

      const abandon = () => closeConnection(client, transport);

      // Direct connect() calls can replace an already published connection.
      // Close it before opening another, including when the new attempt fails
      // or the page unmounts while that attempt is still connecting.
      if (previous) {
        await closeConnection(previous.client, previous.transport);
        if (!isCurrent()) {
          await abandon();
          return;
        }
      }

      try {
        await checkProxyHealth();
      } catch {
        // checkProxyHealth has logged the reason.
        if (!isCurrent()) {
          await abandon();
          return;
        }
        setConnectionStatus("error-connecting-to-proxy");
        return;
      }
      if (!isCurrent()) {
        await abandon();
        return;
      }

      try {
        // Inject auth manually instead of through the transport, because we're
        // connecting through the gateway's proxy first.
        const headers: HeadersInit = {};

        // Use manually provided bearer token if available, otherwise use OAuth tokens
        const token =
          bearerToken || (await attemptAuthProvider.tokens())?.access_token;
        if (!isCurrent()) {
          await abandon();
          return;
        }
        if (token) {
          headers["Authorization"] = `Bearer ${token}`;
        }

        // Create appropriate transport
        let transportOptions: StreamableHTTPClientTransportOptions;

        let mcpProxyServerUrl: URL;

        // Handle MetaMCP connections
        if (isMetaMCP) {
          // The gateway's namespace route speaks Streamable HTTP.
          mcpProxyServerUrl = new URL(url, getAppUrl());
          // Add includeInactiveServers as a query parameter
          if (includeInactiveServers) {
            mcpProxyServerUrl.searchParams.append(
              "includeInactiveServers",
              "true",
            );
          }
          transportOptions = {
            // The SDK opens the event stream without `requestInit`, so the
            // session cookie is asked for here as well.
            fetch: (url: string | URL, init?: RequestInit) =>
              fetch(url, { ...init, credentials: "include" }),
            requestInit: {
              headers,
              credentials: "include",
            },
          };
        } else {
          mcpProxyServerUrl = new URL(`/mcp-proxy/server/mcp`, getAppUrl());
          appendRemoteTarget(mcpProxyServerUrl, mcpServerUuid, url);
          transportOptions = {
            authProvider: attemptAuthProvider,
            requestInit: {
              headers,
              credentials: "include",
            },
            // Use maxTotalTimeout from database for reconnection delay, with
            // fallback to 30s
            reconnectionOptions: {
              maxReconnectionDelay: mcpMaxTotalTimeout ?? 30000,
              initialReconnectionDelay: 1000,
              reconnectionDelayGrowFactor: 1.5,
              maxRetries: 2,
            },
          };
        }

        try {
          const created = new StreamableHTTPClientTransport(mcpProxyServerUrl, {
            sessionId: undefined,
            ...transportOptions,
          });
          transport = created;

          await client.connect(created as Transport);

          // Nothing below may run for a superseded attempt: it would publish
          // a connection to a target the page has left over the one it holds.
          if (!isCurrent()) {
            await abandon();
            return;
          }

          activeConnectionRef.current = { client, transport: created };
        } catch (error) {
          // A superseded attempt that failed has nothing to report: the
          // status belongs to the attempt that replaced it.
          if (!isCurrent()) {
            await abandon();
            return;
          }

          // Name the proxy route and the server by uuid. The full URL is not
          // logged: its query string can hold the destination, an address that
          // can carry credentials.
          console.error(
            `Failed to connect to MCP Server through the gateway's proxy: ${mcpProxyServerUrl.pathname} (server ${mcpServerUuid || "unregistered"}):`,
            error,
          );

          // Check if it's a proxy auth error
          if (isProxyAuthError(error)) {
            toast.error(
              "Please enter the session token from the proxy server console in the Configuration settings.",
            );
            setConnectionStatus("error");
            return;
          }

          // The upstream can still refuse the connection after a refresh,
          // for example when the proxy uses a stored bearer token. Report
          // that second relayed 401 instead of refreshing again.
          if (retryCount > 0 && isRelayedUpstream401(error)) throw error;

          const shouldRetry = await handleAuthError(error, attemptAuthProvider);
          // Superseded while signing in: no retry.
          if (!isCurrent()) {
            await abandon();
            return;
          }
          if (shouldRetry) {
            return connect(undefined, retryCount + 1);
          }
          if (is401Error(error)) {
            // Don't set error state if we're about to redirect for auth, but
            // do leave "connecting": nothing is connecting any more.
            setConnectionStatus("disconnected");
            return;
          }
          throw error;
        }
        setMcpClient(client);
        setConnectionStatus("connected");
      } catch (e) {
        if (!isCurrent()) {
          await abandon();
          return;
        }
        console.error(e);
        setConnectionStatus("error");
      }
    },
  );

  const disconnect = useMemoizedFn(async () => {
    // An attempt still in flight must not finish into a hook that was told to
    // disconnect. A slow close owns only the connection it detached here.
    const attempt = ++attemptRef.current;
    const active = activeConnectionRef.current;
    activeConnectionRef.current = null;
    try {
      if (active) {
        await closeConnection(active.client, active.transport);
      }
      if (enabled && attemptRef.current === attempt) {
        // A stale disconnect must not clear a newer attempt's credentials.
        authProvider.clear();
      }
    } catch (error) {
      console.error("Error during disconnect:", error);
    } finally {
      // A new connect can publish while the old transport is closing.
      if (mountedRef.current && attemptRef.current === attempt) {
        setMcpClient(null);
        setConnectionStatus("disconnected");
      }
    }
  });

  // Handle enabled/disabled state changes
  useEffect(() => {
    if (!enabled && connectionStatus === "connected") {
      // Disconnect when hook becomes disabled
      disconnect();
    }
  }, [enabled, connectionStatus, disconnect]);

  // What the hook connects to. When any of it changes, or the page unmounts,
  // an attempt still in flight is for a target the page has left: it is
  // superseded, and a status that says "connecting" for it is put back, so a
  // page that does not connect to the new target does not show a connect that
  // will never finish. A page that does connect starts a new attempt after
  // this runs (a cleanup runs before the effects of the same commit).
  useEffect(() => {
    return () => {
      attemptRef.current += 1;
      setConnectionStatus((status) =>
        status === "connecting" ? "disconnected" : status,
      );
    };
  }, [
    mcpServerUuid,
    url,
    bearerToken,
    isMetaMCP,
    includeInactiveServers,
    enabled,
  ]);

  // Register once: status changes must not disconnect a reconnect that has
  // just started. Unload also invalidates a handshake that is still pending.
  useEffect(() => {
    mountedRef.current = true;
    const handleDisconnect = () => {
      if (activeConnectionRef.current) {
        void disconnect();
        return;
      }
      // OAuth can unload the page before a connection is published. Invalidate
      // that attempt without clearing the code verifier its callback needs.
      attemptRef.current += 1;
      if (mountedRef.current) {
        setMcpClient(null);
        setConnectionStatus("disconnected");
      }
    };

    window.addEventListener("beforeunload", handleDisconnect);
    window.addEventListener("unload", handleDisconnect);

    return () => {
      mountedRef.current = false;
      window.removeEventListener("beforeunload", handleDisconnect);
      window.removeEventListener("unload", handleDisconnect);
      handleDisconnect();
    };
  }, [disconnect]);

  return {
    connectionStatus,
    // Which connection the page holds; the hook's tests read it.
    mcpClient,
    makeRequest,
    connect,
    disconnect,
  };
}
