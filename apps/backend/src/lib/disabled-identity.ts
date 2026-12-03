/**
 * `users.disabled` enforcement for the DATA plane (migration 0027).
 *
 * The login hook, the tRPC context and the OAuth authorize handler all refuse
 * a disabled account, but every one of them sits on the HUMAN plane. This
 * middleware is the machine plane — bearer tokens and API keys — and it is the
 * plane the 2026-08-13 attacker actually used. Without this gate "disabled"
 * meant "cannot obtain NEW credentials", which is worth very little against
 * someone already holding one: OAuth access tokens live 24h, refresh tokens
 * 365d, and API keys never expire.
 *
 * Checked against the EFFECTIVE identity, which for an API key can be two
 * accounts: the key's owner and — for an admin key carrying an acts-as
 * binding — the user it impersonates. Either being disabled refuses the
 * request. A disabled owner must not keep acting through anyone, and an
 * enabled admin must not keep acting AS someone who was just locked out.
 *
 * Returns the first disabled account id so the caller can name it in the log.
 *
 * Shared with POST /oauth/introspect's key check (routers/oauth/introspection-auth),
 * so a key refused here is refused there too.
 */
export async function findDisabledIdentity(
  candidateUserIds: Array<string | null | undefined>,
  // Injected rather than imported: this module is shared by the data plane and
  // the OAuth introspection gate, which reach the users repository through
  // different import paths (and different test seams). Passing the check keeps
  // it free of a database import, so loading it never needs DATABASE_URL.
  isDisabled: (userId: string) => Promise<boolean>,
): Promise<string | undefined> {
  for (const userId of candidateUserIds) {
    // Public API keys carry no owner (`user_id` is NULL by design — see
    // checkApiKeyAccess) and unscoped keys carry no acts-as target. There is
    // no account behind those, so there is nothing to lock out and skipping is
    // not a fail-open hole. Calling isDisabled(undefined) instead would match
    // no row, fail CLOSED to `true`, and take every public API key on the
    // gateway offline the moment this shipped.
    if (!userId) continue;
    // Sequential on purpose: at most two ids, and the common answer is "not
    // disabled" for the first one, so this is one indexed primary-key select
    // on a path that has already spent a DB round-trip validating the
    // credential itself.
    if (await isDisabled(userId)) return userId;
  }
  return undefined;
}
