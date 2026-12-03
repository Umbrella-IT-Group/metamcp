/**
 * The endpoint namespace gate: one rule for every writer that can add a route
 * to a namespace or open an endpoint, judged in one transaction under the
 * namespace's lock (db/repositories/endpoint-gate.repo).
 *
 * THE RULE. Access groups are enforced per endpoint (lib/endpoint-access-
 * control): a restricted endpoint admits administrators and members of a
 * mapped group, an unrestricted one admits every caller its auth mode accepts.
 * So a namespace that one restricted endpoint guards is open to everyone as
 * soon as a second, unrestricted endpoint serves it. The gate refuses every
 * write that would ADD such an unrestricted route while another endpoint over
 * the namespace stays restricted:
 *
 *  - create: a new unrestricted endpoint (public or private, an owner's
 *    private endpoint is also a route) over a namespace with a restricted
 *    endpoint;
 *  - move: any endpoint, restricted or not, onto such a namespace. A
 *    restricted endpoint's access-group mappings travel with it by endpoint
 *    id, so moving it would grant the namespace to the groups mapped to it;
 *  - un-restrict: opening an endpoint while another endpoint over its
 *    namespace stays restricted.
 *
 * For an admin-plane key a restricted endpoint leaving its namespace is judged
 * as opening that namespace, because the namespace loses that guard exactly as
 * it would by un-restricting it (see the second rule below).
 *
 * It applies to every writer: a human administrator's session, an admin-plane
 * key and the bootstrap. It is one-sided on purpose: restricting is always
 * allowed (refusing it would deadlock two open endpoints over one namespace),
 * and an unrestricted endpoint that already existed is not repaired by it.
 * Mappings are never copied: a new restricted endpoint starts with none and
 * admits administrators only until a group is mapped to it.
 *
 * TWO RULES FOR ADMIN-PLANE KEYS ONLY, kept beside it:
 *  - publish: an admin-plane key may not create or move a public unrestricted
 *    endpoint over a namespace that a restricted OR private endpoint serves
 *    (a key it could then create for that endpoint would reach what the gated
 *    one keeps from its owner);
 *  - un-restrict provenance: an admin-plane key may open an endpoint only to
 *    roll back a restriction it made itself in the last 24 hours, while that is
 *    still the endpoint's current restriction (endpoints.restricted_by_api_key_
 *    uuid, migration 0047). Every other un-restrict is a human's decision. The
 *    same test applies to moving a restricted endpoint out of its namespace,
 *    unless another restricted endpoint stays over that namespace.
 *
 * ONE MORE RULE FOR ADMIN-PLANE KEYS, on the auth posture rather than the
 * namespace (`admin_plane_auth_off`): a create or an update by an admin-plane
 * key may not leave an endpoint with both `enable_api_key_auth` and
 * `enable_oauth` off, a posture that asks its caller for no credential.
 * Judged on the values the write leaves, so an update that leaves a flag alone
 * is judged on the stored one. One flag on is enough, and a person is
 * unaffected.
 *
 * Every refusal is a fixed sentence naming no endpoint or namespace, answered
 * as a coded error (CONFLICT, or FORBIDDEN for the provenance rule), never as
 * `success: false`. Pure: no database, no logger.
 */

export type EndpointGateRule =
  | "namespace_restricted_create_open"
  | "namespace_restricted_move"
  | "namespace_restricted_unrestrict"
  | "admin_plane_publish"
  | "admin_plane_unrestrict"
  | "admin_plane_auth_off"
  | "endpoint_changed";

export const ENDPOINT_GATE_REFUSALS: Readonly<
  Record<EndpointGateRule, { code: "CONFLICT" | "FORBIDDEN"; message: string }>
> = {
  namespace_restricted_create_open: {
    code: "CONFLICT",
    message:
      "Another endpoint over this namespace is restricted, so a new endpoint over it must be restricted too. Create it with restricted on, then map its access groups.",
  },
  namespace_restricted_move: {
    code: "CONFLICT",
    message:
      "Another endpoint over the target namespace is restricted, so no endpoint can be moved onto it: the moved endpoint's access-group mappings would move with it. Create a new restricted endpoint over that namespace and map its groups instead.",
  },
  namespace_restricted_unrestrict: {
    code: "CONFLICT",
    message:
      "Another endpoint over this namespace is restricted, so this endpoint cannot be opened while that one stays restricted. Open or delete the other endpoint first.",
  },
  admin_plane_publish: {
    code: "CONFLICT",
    message:
      "An admin-plane API key cannot make a namespace public that a restricted or private endpoint already serves. Do this in the admin UI.",
  },
  admin_plane_unrestrict: {
    code: "FORBIDDEN",
    message:
      "An admin-plane API key can open an endpoint only to roll back a restriction it made itself in the last 24 hours. Do this in the admin UI.",
  },
  admin_plane_auth_off: {
    code: "FORBIDDEN",
    message:
      "An admin-plane API key cannot leave an endpoint with both API-key authentication and OAuth off. Turn at least one of them on.",
  },
  endpoint_changed: {
    code: "CONFLICT",
    message:
      "The endpoint changed while this request was applied. Read it again and retry.",
  },
};

/** What a create is judged on, read under the namespace lock. */
export interface CreateFacts {
  restricted: boolean;
  isPublic: boolean;
  adminPlane: boolean;
  /** Another endpoint over the namespace is restricted. */
  restrictedSibling: boolean;
  /** Another endpoint over the namespace is restricted or private. */
  gatedSibling: boolean;
}

/** What a move is judged on, read under both namespace locks. */
export interface MoveFacts {
  /** The endpoint as locked: its own restriction and owner. */
  restricted: boolean;
  isPublic: boolean;
  adminPlane: boolean;
  /** Another endpoint over the TARGET namespace is restricted. */
  restrictedSibling: boolean;
  /** Another endpoint over the target namespace is restricted or private. */
  gatedSibling: boolean;
  /**
   * Another endpoint over the SOURCE namespace is restricted, so the
   * namespace stays guarded once this one has left. Read only for an
   * admin-plane caller moving a restricted endpoint.
   */
  sourceRestrictedSibling: boolean;
  /**
   * The moved endpoint's current restriction was made by the acting
   * admin-plane key less than 24 hours ago (see isOwnRecentRestriction).
   */
  rollbackEligible: boolean;
}

/** What opening an endpoint is judged on, read under its namespace lock. */
export interface UnrestrictFacts {
  adminPlane: boolean;
  /** Another endpoint over the namespace is restricted. */
  restrictedSibling: boolean;
  /**
   * The endpoint's current restriction was made by the acting admin-plane key
   * less than 24 hours ago (always false for a human, who does not need it).
   */
  rollbackEligible: boolean;
}

/** What the auth posture is judged on: the values the write leaves. */
export interface AuthPostureFacts {
  adminPlane: boolean;
  enableApiKeyAuth: boolean;
  enableOauth: boolean;
}

/**
 * The admin-plane auth rule (see the header): refused when an admin-plane key
 * leaves both authentication modes off. Pure.
 */
export function judgeEndpointAuthPosture(
  facts: AuthPostureFacts,
): EndpointGateRule | null {
  if (facts.adminPlane && !facts.enableApiKeyAuth && !facts.enableOauth) {
    return "admin_plane_auth_off";
  }
  return null;
}

export function judgeEndpointCreate(
  facts: CreateFacts,
): EndpointGateRule | null {
  if (!facts.restricted && facts.restrictedSibling) {
    return "namespace_restricted_create_open";
  }
  if (
    facts.adminPlane &&
    facts.isPublic &&
    !facts.restricted &&
    facts.gatedSibling
  ) {
    return "admin_plane_publish";
  }
  return null;
}

export function judgeEndpointMove(facts: MoveFacts): EndpointGateRule | null {
  if (facts.restrictedSibling) return "namespace_restricted_move";
  if (
    facts.adminPlane &&
    facts.isPublic &&
    !facts.restricted &&
    facts.gatedSibling
  ) {
    return "admin_plane_publish";
  }
  // Taking a guard away from its namespace opens the namespace to an
  // unrestricted create, so an admin-plane key may do it only where the
  // un-restrict rule would let it open the endpoint itself.
  if (
    facts.adminPlane &&
    facts.restricted &&
    !facts.sourceRestrictedSibling &&
    !facts.rollbackEligible
  ) {
    return "admin_plane_unrestrict";
  }
  return null;
}

/**
 * Is the endpoint's current restriction one the acting admin-plane key made
 * itself within the rollback window? The marker (endpoints.restricted_by_api_
 * key_uuid) is cleared by every later restriction a person repeats, by an
 * opening and by a move, so a match means the key's restriction is still the
 * current one. False for a person (no key) and for a missing marker.
 */
export function isOwnRecentRestriction(
  endpoint: {
    restricted: boolean;
    restricted_by_api_key_uuid: string | null;
    restriction_recent: boolean;
  },
  actorKeyUuid: string | null,
): boolean {
  return (
    actorKeyUuid !== null &&
    endpoint.restricted &&
    endpoint.restriction_recent &&
    endpoint.restricted_by_api_key_uuid?.toLowerCase() ===
      actorKeyUuid.toLowerCase()
  );
}

export function judgeEndpointUnrestrict(
  facts: UnrestrictFacts,
): EndpointGateRule | null {
  if (facts.restrictedSibling) return "namespace_restricted_unrestrict";
  if (facts.adminPlane && !facts.rollbackEligible) {
    return "admin_plane_unrestrict";
  }
  return null;
}

/** The fields of an endpoint row the access comparison reads. */
export interface EndpointAccessFacts {
  namespace_uuid: string;
  enable_api_key_auth: boolean;
  require_scoped_api_key: boolean;
  enable_oauth: boolean;
}

/**
 * Does an endpoint update leave the endpoint open to callers it was closed to?
 * Judged on the row as locked before the write and the row the write returned,
 * so a field the request did not carry counts as what is stored. It is the
 * evidence the change budget classes `endpoint.update` by: true counts as a
 * loosening change, false (a rename, a rate-limit edit, a re-save of the same
 * values) as an ordinary one. Pure.
 *
 * Loosening is:
 *  - a move to another namespace: the endpoint now serves other tools;
 *  - the scoped-key requirement dropped while API-key authentication is on, so
 *    a gateway-wide key is accepted where only an endpoint's own was;
 *  - enabling a second credential type on a gated endpoint, or switching to
 *    the other type, which admits credentials the previous mode refused;
 *  - both modes off after at least one was on: no credential is asked for.
 * Turning API-key authentication off while OAuth stays on removes a credential
 * type, so it is not loosening; turning it off with OAuth also off is the
 * both-modes-off case above.
 * Anything else, including a stricter auth posture and every field that is not
 * about who is admitted (name, description, rate limits, the query-parameter
 * transport of a key), is not.
 */
export function endpointUpdateLoosensAccess(
  before: EndpointAccessFacts,
  after: EndpointAccessFacts,
): boolean {
  if (
    before.namespace_uuid.toLowerCase() !== after.namespace_uuid.toLowerCase()
  ) {
    return true;
  }
  if (
    before.require_scoped_api_key &&
    !after.require_scoped_api_key &&
    after.enable_api_key_auth
  ) {
    return true;
  }
  if (
    before.enable_api_key_auth &&
    !before.enable_oauth &&
    after.enable_oauth
  ) {
    return true;
  }
  // With both modes on, the middleware accepts either credential type.
  if (
    before.enable_oauth &&
    !before.enable_api_key_auth &&
    after.enable_api_key_auth
  ) {
    return true;
  }
  const wasGated = before.enable_api_key_auth || before.enable_oauth;
  const isGated = after.enable_api_key_auth || after.enable_oauth;
  return wasGated && !isGated;
}

/** How long an admin-plane key may roll back its own restriction. */
export const UNRESTRICT_ROLLBACK_WINDOW_HOURS = 24;
