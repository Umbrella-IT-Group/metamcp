import { auth } from "@modelcontextprotocol/sdk/client/auth.js";

import { getServerSpecificKey, SESSION_KEYS } from "./constants";
import { createAuthProvider } from "./oauth-provider";
import { vanillaTrpcClient } from "./trpc";

/**
 * The /fe-oauth/callback flow: exchange the authorization code, then persist
 * the OAuth session the Inspector started for an upstream MCP server.
 *
 * It lives here rather than in components/OAuthCallback so a test can drive
 * the real code. `auth()` here talks to an authorization server from the
 * browser: it is where a stored client_secret would have been sent to a changed
 * authorization server (GHSA-6qxp-vccf-f47h), and the issuer binding has to
 * hold here. The page used to be served with no Content-Security-Policy; the
 * middleware now gives it the same nonce policy as every other page
 * (middleware.ts, lib/middleware-bypass CSP_ONLY_PREFIXES), whose
 * `connect-src 'self'` applies to this exchange too. The issuer binding does
 * not rely on it.
 *
 * Resolves to the path to navigate to. Throws when the exchange fails,
 * including when the stored client information is bound to a different
 * authorization server than the one the MCP server now advertises (the SDK
 * refuses to exchange the code rather than send it there), and when the
 * session could not be saved; the caller logs that and falls back to the
 * server list.
 *
 * Success is declared only after `oauth.upsert` answers `success: true`. The
 * tRPC procedure reports its own failures as a RESOLVED `{ success: false }`
 * reply, not a rejection, so awaiting the call alone said nothing: a failed
 * save used to be followed by clearing this tab's copy of the tokens and a
 * redirect to the server's detail page as if it had worked, leaving no
 * credentials anywhere and no sign of why. On any terminal failure the tab's
 * attempt data (the code verifier, the registration and the tokens it holds
 * for this flow) is cleared, since the authorization code is spent or refused
 * and that data is not usable for a retry.
 */
export async function completeOAuthCallback(search: string): Promise<string> {
  const params = new URLSearchParams(search);
  const code = params.get("code");
  const serverUrl = sessionStorage.getItem(SESSION_KEYS.SERVER_URL);
  const mcpServerUuid = sessionStorage.getItem(SESSION_KEYS.MCP_SERVER_UUID);

  if (!code || !serverUrl || !mcpServerUuid) {
    console.error("Missing required OAuth parameters");
    clearAttemptData(serverUrl);
    return "/mcp-servers";
  }

  try {
    return await exchangeAndSave(code, serverUrl, mcpServerUuid);
  } catch (error) {
    clearAttemptData(serverUrl);
    throw error;
  }
}

/** Remove what this tab holds for the OAuth attempt, keyed by server URL. */
function clearAttemptData(serverUrl: string | null): void {
  if (serverUrl) {
    for (const base of [
      SESSION_KEYS.CLIENT_INFORMATION,
      SESSION_KEYS.TOKENS,
      SESSION_KEYS.CODE_VERIFIER,
    ]) {
      sessionStorage.removeItem(getServerSpecificKey(base, serverUrl));
    }
  }
  sessionStorage.removeItem(SESSION_KEYS.SERVER_URL);
  sessionStorage.removeItem(SESSION_KEYS.MCP_SERVER_UUID);
}

async function exchangeAndSave(
  code: string,
  serverUrl: string,
  mcpServerUuid: string,
): Promise<string> {
  // Create auth provider with existing server UUID and URL
  const authProvider = createAuthProvider(mcpServerUuid, serverUrl);

  // Complete the OAuth flow
  const result = await auth(authProvider, {
    serverUrl,
    authorizationCode: code,
  });

  if (result !== "AUTHORIZED") {
    throw new Error(
      `Expected to be authorized after providing auth code, got: ${result}`,
    );
  }

  // Transfer OAuth data from session storage to database
  const clientInformationKey = getServerSpecificKey(
    SESSION_KEYS.CLIENT_INFORMATION,
    serverUrl,
  );
  const tokensKey = getServerSpecificKey(SESSION_KEYS.TOKENS, serverUrl);
  const codeVerifierKey = getServerSpecificKey(
    SESSION_KEYS.CODE_VERIFIER,
    serverUrl,
  );

  const clientInformation = sessionStorage.getItem(clientInformationKey);
  const tokens = sessionStorage.getItem(tokensKey);
  const codeVerifier = sessionStorage.getItem(codeVerifierKey);

  // Save OAuth session in database using tRPC. The stored values are written
  // exactly as the SDK saved them, `issuer` stamp included; the upsert schema
  // keeps it (see @repo/zod-types oauth.zod).
  const saved = await vanillaTrpcClient.frontend.oauth.upsert.mutate({
    mcp_server_uuid: mcpServerUuid,
    client_information: clientInformation
      ? JSON.parse(clientInformation)
      : undefined,
    tokens: tokens ? JSON.parse(tokens) : undefined,
    code_verifier: codeVerifier || undefined,
  });
  if (!saved.success) {
    // A fixed message: the reply's own text is the server's and is not shown.
    throw new Error("The OAuth session could not be saved.");
  }

  // Saved: clean up session storage
  clearAttemptData(serverUrl);

  // Redirect back to the MCP server detail page
  return `/mcp-servers/${mcpServerUuid}`;
}
