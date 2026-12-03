/**
 * The endpoint namespace gate's judgement, without a database
 * (lib/endpoint-namespace-gate): the full truth table for create, move and
 * opening an endpoint, for a person's session and an admin-plane key, with
 * every "never refused" row as a negative control. The locks, the locked
 * re-read and the writers that call these are pinned against Postgres in
 * trpc/admin-plane-rails.integration.test.ts.
 */
import { describe, expect, it } from "vitest";

import {
  ENDPOINT_GATE_REFUSALS,
  endpointUpdateLoosensAccess,
  isOwnRecentRestriction,
  judgeEndpointAuthPosture,
  judgeEndpointCreate,
  judgeEndpointMove,
  judgeEndpointUnrestrict,
} from "./endpoint-namespace-gate";

const create = (over: Partial<Parameters<typeof judgeEndpointCreate>[0]>) =>
  judgeEndpointCreate({
    restricted: false,
    isPublic: true,
    adminPlane: false,
    restrictedSibling: false,
    gatedSibling: false,
    ...over,
  });
const move = (over: Partial<Parameters<typeof judgeEndpointMove>[0]>) =>
  judgeEndpointMove({
    restricted: false,
    isPublic: true,
    adminPlane: false,
    restrictedSibling: false,
    gatedSibling: false,
    sourceRestrictedSibling: false,
    rollbackEligible: false,
    ...over,
  });
const open = (over: Partial<Parameters<typeof judgeEndpointUnrestrict>[0]>) =>
  judgeEndpointUnrestrict({
    adminPlane: false,
    restrictedSibling: false,
    rollbackEligible: false,
    ...over,
  });

describe("create", () => {
  it.each([false, true])(
    "refuses an unrestricted endpoint over a namespace with a restricted one, for any writer (admin-plane %s)",
    (adminPlane) => {
      expect(
        create({ restrictedSibling: true, gatedSibling: true, adminPlane }),
      ).toBe("namespace_restricted_create_open");
    },
  );

  it("counts a private endpoint as a route like a public one", () => {
    expect(
      create({ isPublic: false, restrictedSibling: true, gatedSibling: true }),
    ).toBe("namespace_restricted_create_open");
  });

  it.each([false, true])(
    "allows a restricted endpoint over such a namespace (admin-plane %s)",
    (adminPlane) => {
      expect(
        create({
          restricted: true,
          restrictedSibling: true,
          gatedSibling: true,
          adminPlane,
        }),
      ).toBeNull();
    },
  );

  it("allows an open endpoint over a namespace nothing restricts", () => {
    expect(create({})).toBeNull();
    expect(create({ adminPlane: true })).toBeNull();
  });

  it("keeps the admin-plane publish rule: a public open endpoint over a namespace a private endpoint serves", () => {
    expect(create({ adminPlane: true, gatedSibling: true })).toBe(
      "admin_plane_publish",
    );
    // Not for a person, and not for a private or restricted new endpoint.
    expect(create({ gatedSibling: true })).toBeNull();
    expect(
      create({ adminPlane: true, gatedSibling: true, isPublic: false }),
    ).toBeNull();
    expect(
      create({ adminPlane: true, gatedSibling: true, restricted: true }),
    ).toBeNull();
  });
});

describe("move", () => {
  it.each([
    [false, false],
    [true, false],
    [false, true],
    [true, true],
  ])(
    "refuses moving any endpoint onto a namespace a restricted endpoint guards (restricted %s, admin-plane %s)",
    (restricted, adminPlane) => {
      expect(move({ restricted, adminPlane, restrictedSibling: true })).toBe(
        "namespace_restricted_move",
      );
    },
  );

  it("allows a move onto a namespace nothing restricts", () => {
    expect(move({})).toBeNull();
    // TEST-EDIT SPEC: a restricted endpoint an admin-plane key moves out must
    // now leave another guard behind (see the next case), so this case names
    // it. Before, a move out of the source namespace was never judged.
    expect(
      move({
        restricted: true,
        adminPlane: true,
        sourceRestrictedSibling: true,
      }),
    ).toBeNull();
  });

  it("judges an admin-plane key's move of a restricted endpoint out as opening its source namespace", () => {
    // Refused unless another restricted endpoint stays over the source or the
    // key's own recent restriction applies, as for opening the endpoint.
    expect(move({ restricted: true, adminPlane: true })).toBe(
      "admin_plane_unrestrict",
    );
    expect(
      move({
        restricted: true,
        adminPlane: true,
        sourceRestrictedSibling: true,
      }),
    ).toBeNull();
    expect(
      move({ restricted: true, adminPlane: true, rollbackEligible: true }),
    ).toBeNull();
    // A person keeps the right to move any endpoint out, and an endpoint that
    // guards nothing may leave freely.
    expect(move({ restricted: true })).toBeNull();
    expect(move({ adminPlane: true })).toBeNull();
    // The target rule still comes first.
    expect(
      move({
        restricted: true,
        adminPlane: true,
        rollbackEligible: true,
        restrictedSibling: true,
      }),
    ).toBe("namespace_restricted_move");
  });

  it("keeps the admin-plane publish rule for a public open endpoint", () => {
    expect(move({ adminPlane: true, gatedSibling: true })).toBe(
      "admin_plane_publish",
    );
    expect(move({ gatedSibling: true })).toBeNull();
    // TEST-EDIT SPEC: the restricted case names a remaining guard at the
    // source for the same reason as above; the publish rule is the subject.
    expect(
      move({
        adminPlane: true,
        gatedSibling: true,
        restricted: true,
        sourceRestrictedSibling: true,
      }),
    ).toBeNull();
  });
});

describe("opening an endpoint", () => {
  it.each([false, true])(
    "refuses while another endpoint over the namespace stays restricted (admin-plane %s)",
    (adminPlane) => {
      expect(
        open({ adminPlane, restrictedSibling: true, rollbackEligible: true }),
      ).toBe("namespace_restricted_unrestrict");
    },
  );

  it("lets a person open the last restricted endpoint over a namespace", () => {
    expect(open({})).toBeNull();
  });

  it("lets an admin-plane key open it only to roll back its own current restriction", () => {
    expect(open({ adminPlane: true, rollbackEligible: true })).toBeNull();
    expect(open({ adminPlane: true, rollbackEligible: false })).toBe(
      "admin_plane_unrestrict",
    );
  });
});

describe("isOwnRecentRestriction", () => {
  const key = "11111111-1111-4111-8111-111111111111";
  const marked = {
    restricted: true,
    restricted_by_api_key_uuid: key,
    restriction_recent: true,
  };

  it("holds only for the key that made the current restriction, inside the window", () => {
    expect(isOwnRecentRestriction(marked, key)).toBe(true);
    expect(isOwnRecentRestriction(marked, key.toUpperCase())).toBe(true);
    expect(
      isOwnRecentRestriction(marked, "22222222-2222-4222-8222-222222222222"),
    ).toBe(false);
    expect(
      isOwnRecentRestriction({ ...marked, restriction_recent: false }, key),
    ).toBe(false);
    expect(
      isOwnRecentRestriction(
        { ...marked, restricted_by_api_key_uuid: null },
        key,
      ),
    ).toBe(false);
    expect(isOwnRecentRestriction({ ...marked, restricted: false }, key)).toBe(
      false,
    );
    expect(isOwnRecentRestriction(marked, null)).toBe(false);
  });
});

describe("the admin-plane auth posture", () => {
  const posture = (
    over: Partial<Parameters<typeof judgeEndpointAuthPosture>[0]>,
  ) =>
    judgeEndpointAuthPosture({
      adminPlane: true,
      enableApiKeyAuth: true,
      enableOauth: true,
      ...over,
    });

  it("refuses an admin-plane key a posture with both authentication modes off", () => {
    expect(posture({ enableApiKeyAuth: false, enableOauth: false })).toBe(
      "admin_plane_auth_off",
    );
  });

  it.each([
    [
      "API-key authentication only",
      { enableApiKeyAuth: true, enableOauth: false },
    ],
    ["OAuth only", { enableApiKeyAuth: false, enableOauth: true }],
    ["both", { enableApiKeyAuth: true, enableOauth: true }],
  ])("lets an admin-plane key leave %s on", (_label, over) => {
    expect(posture(over)).toBeNull();
  });

  it("never refuses a person, who may leave both off", () => {
    expect(
      posture({
        adminPlane: false,
        enableApiKeyAuth: false,
        enableOauth: false,
      }),
    ).toBeNull();
  });

  it("answers FORBIDDEN with a fixed sentence that names no endpoint", () => {
    expect(ENDPOINT_GATE_REFUSALS.admin_plane_auth_off.code).toBe("FORBIDDEN");
    expect(ENDPOINT_GATE_REFUSALS.admin_plane_auth_off.message).not.toBe(
      ENDPOINT_GATE_REFUSALS.admin_plane_unrestrict.message,
    );
  });
});

describe("the refusals", () => {
  it("are coded, fixed and name nothing", () => {
    for (const [rule, refusal] of Object.entries(ENDPOINT_GATE_REFUSALS)) {
      expect(["CONFLICT", "FORBIDDEN"]).toContain(refusal.code);
      expect(refusal.message.length).toBeGreaterThan(20);
      // No em or en dash in a sentence a caller reads.
      expect({ rule, dash: /[\u2013\u2014]/.test(refusal.message) }).toEqual({
        rule,
        dash: false,
      });
    }
    expect(ENDPOINT_GATE_REFUSALS.admin_plane_unrestrict.code).toBe(
      "FORBIDDEN",
    );
    // A different sentence from the scope refusal, so tooling never reads it
    // as "this procedure is not available".
    expect(ENDPOINT_GATE_REFUSALS.admin_plane_unrestrict.message).not.toBe(
      "This procedure is not available to an admin-plane API key.",
    );
  });
});

describe("endpointUpdateLoosensAccess", () => {
  // The evidence the change budget classes `endpoint.update` by: true only
  // when the write opened the endpoint, never for a rename, a rate-limit edit
  // or a re-save of the same values.
  const NS_A = "11111111-1111-4111-8111-111111111111";
  const NS_B = "22222222-2222-4222-8222-222222222222";
  const posture = (over: Partial<Record<string, unknown>> = {}) => ({
    namespace_uuid: NS_A,
    enable_api_key_auth: true,
    require_scoped_api_key: false,
    enable_oauth: false,
    ...over,
  });
  const loosens = (
    before: Partial<Record<string, unknown>>,
    after: Partial<Record<string, unknown>>,
  ) =>
    endpointUpdateLoosensAccess(
      posture(before) as never,
      posture(after) as never,
    );

  it.each([
    ["no change", {}, {}],
    [
      "a re-save of the same values",
      { enable_oauth: true },
      { enable_oauth: true },
    ],
    [
      "the same namespace spelled in upper case",
      {},
      { namespace_uuid: NS_A.toUpperCase() },
    ],
    [
      "the scoped-key requirement turned on",
      {},
      { require_scoped_api_key: true },
    ],
    [
      "OAuth turned off while API keys stay on",
      { enable_oauth: true },
      { enable_oauth: false },
    ],
    [
      "OAuth turned on where nothing was asked for",
      { enable_api_key_auth: false },
      { enable_api_key_auth: false, enable_oauth: true },
    ],
    [
      "a scoped-key requirement dropped where API keys are off",
      {
        enable_api_key_auth: false,
        enable_oauth: true,
        require_scoped_api_key: true,
      },
      {
        enable_api_key_auth: false,
        enable_oauth: true,
        require_scoped_api_key: false,
      },
    ],
    [
      "an endpoint with both modes off left with both off",
      { enable_api_key_auth: false },
      { enable_api_key_auth: false },
    ],
    [
      "API-key authentication turned off while OAuth stays on",
      { enable_oauth: true },
      { enable_api_key_auth: false, enable_oauth: true },
    ],
  ])("is false for %s", (_label, before, after) => {
    expect(loosens(before, after)).toBe(false);
  });

  it.each([
    ["a move to another namespace", {}, { namespace_uuid: NS_B }],
    [
      "the scoped-key requirement dropped",
      { require_scoped_api_key: true },
      { require_scoped_api_key: false },
    ],
    [
      "OAuth turned on for an endpoint that took API keys only",
      {},
      { enable_oauth: true },
    ],
    [
      "API-key authentication turned on",
      { enable_api_key_auth: false, enable_oauth: true },
      { enable_oauth: true },
    ],
    [
      "both modes off after one was on",
      { enable_api_key_auth: false, enable_oauth: true },
      { enable_api_key_auth: false, enable_oauth: false },
    ],
    [
      "both modes switched off",
      { enable_oauth: true },
      { enable_api_key_auth: false, enable_oauth: false },
    ],
  ])("is true for %s", (_label, before, after) => {
    expect(loosens(before, after)).toBe(true);
  });
});
