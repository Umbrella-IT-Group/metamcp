import { authClient } from "@/lib/auth-client";

/**
 * The owner a server form sends when the administrator picks "Private".
 *
 * The forms used to encode Private as `user_id: undefined`, which JSON drops.
 * Since fork PR #37 the gateway reads an omitted owner as PUBLIC on create and
 * as "keep the current owner" on update, so Private could never be saved
 * (issue #312). Private now names its owner: the server's stored owner when it
 * already has one (so an administrator re-picking Private on someone else's
 * private server does not take it over), otherwise the signed-in user.
 *
 * The gateway's own default (public when `user_id` is omitted) is unchanged,
 * so API and sync callers are unaffected.
 */
export function pickPrivateOwner(
  storedOwner: string | null | undefined,
  sessionUserId: string | null | undefined,
): string | undefined {
  if (typeof storedOwner === "string" && storedOwner !== "") {
    return storedOwner;
  }
  if (typeof sessionUserId === "string" && sessionUserId !== "") {
    return sessionUserId;
  }
  return undefined;
}

// Read the session before the choice is made. Waiting for it in the click
// handler leaves the form's previous owner (possibly public) ready to submit.
export function usePrivateOwner(storedOwner: string | null | undefined) {
  const { data, isPending } = authClient.useSession();
  const owner = pickPrivateOwner(storedOwner, data?.user?.id);
  return { owner, isPending: isPending && owner === undefined };
}
