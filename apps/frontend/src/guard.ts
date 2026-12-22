import { LOCALE } from "@repo/zod-types";

/**
 * Where to send a visitor of a signed-in page, or null to leave them there.
 * The server makes the same check when it sends a document; this one covers
 * moving between pages afterwards. Only a clear "no session" redirects: a
 * failed check says nothing about the session.
 */
export async function signedOutRedirect(
  getSession: () => Promise<{ data: unknown; error: unknown }>,
  bare: string,
  search: string,
): Promise<string | null> {
  const { data, error } = await getSession();
  if (data !== null || error) return null;

  const query = new URLSearchParams(search).toString();
  const callbackUrl = query ? `${bare}?${query}` : bare;
  return `/${LOCALE}/login?${new URLSearchParams({ callbackUrl })}`;
}
