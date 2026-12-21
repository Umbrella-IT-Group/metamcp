import { readFileSync } from "node:fs";
import path from "node:path";

import * as React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getTranslation, type Translations } from "@/lib/i18n";

import { ConsentDecision, type ConsentInfo } from "./consent-decision";

const LOCALES = ["en"] as const;

function translatorFor(locale: (typeof LOCALES)[number]) {
  const auth = JSON.parse(
    readFileSync(
      path.join(__dirname, "..", "public", "locales", locale, "auth.json"),
      "utf8",
    ),
  );
  const dictionary = { auth } as unknown as Translations;
  return (key: string, params?: Record<string, string | number>) =>
    getTranslation(dictionary, key, params);
}

const INFO = {
  client_id: "mcp_client_example",
  client_name: "Claude Code",
  redirect_uri: "http://localhost:53682/callback",
  scope: "mcp",
};

function render(
  overrides: Partial<ConsentInfo> = {},
  locale: (typeof LOCALES)[number] = "en",
) {
  return renderToStaticMarkup(
    React.createElement(ConsentDecision, {
      info: { ...INFO, ...overrides },
      areq: "signed-request",
      orgName: "Umbrella IT",
      t: translatorFor(locale),
    }),
  );
}

beforeEach(() => {
  // Next supplies the automatic JSX runtime; this Vitest config emits classic
  // JSX. Supply its React binding without changing the app's build config.
  vi.stubGlobal("React", React);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("consent screen warning", () => {
  it("states who supplied the name and callback, what approving grants, and who never asks", () => {
    const html = render();

    expect(html).toContain(
      "The application name and the callback address above were supplied by whoever started this request. The gateway has not verified either of them.",
    );
    expect(html).toContain(
      "Approving lets that application act as you on this gateway until the access is revoked.",
    );
    expect(html).toContain(
      "Umbrella IT never asks anyone to approve a connection for them, or to send or paste an authorization code for them. If someone asked you to, choose Deny.",
    );
  });

  it("sits after the request details and directly before the Approve button", () => {
    const html = render();

    const redirectAt = html.indexOf(INFO.redirect_uri);
    const warningAt = html.indexOf('id="consent-warning"');
    const formAt = html.indexOf("<form");
    const approveAt = html.indexOf('value="approve"');

    expect(redirectAt).toBeGreaterThan(-1);
    expect(warningAt).toBeGreaterThan(redirectAt);
    expect(formAt).toBeGreaterThan(warningAt);
    expect(approveAt).toBeGreaterThan(formAt);
    // Nothing else is rendered between the warning and the form: the slice
    // starts inside the warning's own opening tag, so any further <div> would
    // be another block in between.
    expect(html.slice(warningAt, formAt)).not.toMatch(/<div/);
  });

  it("renders a hostile application name and callback as text, never as markup", () => {
    const html = render({
      client_name: `Claude Code"><img src=x onerror=alert(1)>`,
      redirect_uri: `http://localhost:1/cb?x=<script>alert(1)</script>`,
    });

    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>");
    expect(html).toContain(
      "Claude Code&quot;&gt;&lt;img src=x onerror=alert(1)&gt;",
    );
  });

  it("renders a hostile registration address as text, never as markup", () => {
    const html = render({
      registered_seconds_ago: 60,
      registered_from_ip: `"><img src=x onerror=alert(1)>`,
      approval: "automatic",
    });

    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;");
  });

  it("posts the decision as a plain form with the signed request", () => {
    const html = render();

    expect(html).toContain('action="/oauth/authorize/decision"');
    expect(html).toContain('method="POST"');
    expect(html).toContain('name="areq" value="signed-request"');
  });

  it.each(LOCALES)(
    "has every warning sentence translated in %s, with no em dash",
    (locale) => {
      const t = translatorFor(locale);
      for (const key of [
        "auth:consentWarning",
        "auth:consentSuppliedBy",
        "auth:consentActsAsYou",
        "auth:consentNoSharing",
        "auth:consentErrorPageAddress",
        "auth:consentRegistered",
        "auth:consentRegisteredByAdministrator",
        "auth:consentRegisteredAutomatically",
        "auth:consentUnknownAddress",
      ]) {
        const text = t(key, { orgName: "Umbrella IT" });
        expect(text).not.toBe(key);
        expect(text).not.toContain("—");
      }
      expect(t("auth:consentNoSharing", { orgName: "Umbrella IT" })).toContain(
        "Umbrella IT",
      );
    },
  );
});

describe("a client identified by a published metadata document", () => {
  const renderWithHost = (
    host: string | undefined,
    locale: (typeof LOCALES)[number] = "en",
  ) =>
    renderToStaticMarkup(
      React.createElement(ConsentDecision, {
        info: { ...INFO, client_id_host: host },
        areq: "signed-request",
        orgName: "Umbrella IT",
        t: translatorFor(locale),
      }),
    );

  it("says where the details were published, and keeps the whole existing warning", () => {
    const html = renderWithHost("app.example.com");

    expect(html).toContain("Client details published by app.example.com");
    // Nothing the screen said before is removed or reworded for this client:
    // the unverified-name note and every warning sentence stay.
    expect(html).toContain("Name reported by the application, not verified");
    expect(html).toContain(
      "Approve only if you started this connection yourself.",
    );
    expect(html).toContain(
      "The application name and the callback address above were supplied by whoever started this request. The gateway has not verified either of them.",
    );
    expect(html).toContain(
      "Approving lets that application act as you on this gateway until the access is revoked.",
    );
  });

  it("never claims the client is verified", () => {
    for (const locale of LOCALES) {
      const text = translatorFor(locale)(
        "auth:consentClientDetailsPublishedBy",
        { host: "app.example.com" },
      );
      expect(text).toContain("app.example.com");
      expect(text.toLowerCase()).not.toContain("verified");
      expect(text).not.toContain("—");
    }
    expect(renderWithHost("app.example.com").toLowerCase()).not.toContain(
      "verified:",
    );
  });

  it("renders a hostile host as text, never as markup", () => {
    const html = renderWithHost(`x"><img src=x onerror=alert(1)>`);

    expect(html).not.toContain("<img src=x");
    expect(html).toContain("x&quot;&gt;&lt;img src=x onerror=alert(1)&gt;");
  });

  it("leaves the screen exactly as it was for every other client", () => {
    expect(renderWithHost(undefined)).toBe(render());
    expect(render()).not.toContain("Client details published by");
  });
});

describe("when and from where a self-registered client registered", () => {
  const registered = (info: Partial<ConsentInfo>) =>
    render({
      registered_seconds_ago: 180,
      registered_from_ip: "203.0.113.7",
      approval: "administrator",
      ...info,
    });

  /** The registration sentence's own class list and text. */
  function sentence(html: string) {
    const match = /<p id="consent-registration" class="([^"]*)">([^<]*)</.exec(
      html,
    );
    return {
      standsOut: match?.[1]?.includes("bg-destructive/10"),
      text: match?.[2],
    };
  }

  it("says it in one sentence", () => {
    expect(sentence(registered({ approval: "automatic" })).text).toBe(
      "Registered 3 minutes ago from 203.0.113.7, approved automatically.",
    );
    expect(sentence(registered({})).text).toBe(
      "Registered 3 minutes ago from 203.0.113.7, approved by an administrator.",
    );
    expect(
      sentence(registered({ approval: null, registered_from_ip: null })).text,
    ).toBe("Registered 3 minutes ago from an unknown address.");
  });

  it.each([
    [0, "0 seconds ago", true],
    [59, "59 seconds ago", true],
    [60, "1 minute ago", true],
    [3599, "59 minutes ago", true],
    [3600, "1 hour ago", false],
    [7200, "2 hours ago", false],
    [86399, "23 hours ago", false],
    [86400, "1 day ago", false],
    [3 * 86400 + 5, "3 days ago", false],
  ])(
    "at %i seconds reads %s, standing out under one hour",
    (seconds, age, standsOut) => {
      const found = sentence(registered({ registered_seconds_ago: seconds }));

      expect(found.text).toContain(`Registered ${age} from`);
      expect(found.standsOut).toBe(standsOut);
    },
  );

  it("stands out however old when no person approved it", () => {
    const html = registered({
      registered_seconds_ago: 30 * 86400,
      approval: "automatic",
    });

    expect(sentence(html).standsOut).toBe(true);
  });

  it("is absent for every other client", () => {
    expect(render()).not.toContain('id="consent-registration"');
    expect(render()).not.toContain("Registered ");
  });
});

describe("a callback on this machine", () => {
  const NOTE =
    "Your browser may show an error page afterwards. Never send its address to anyone; paste it only into a sign-in you started yourself.";

  it.each([
    "http://localhost:53682/callback",
    "http://127.0.0.1:53682/callback",
    "http://[::1]:53682/callback",
  ])("warns about the error page for %s", (redirect_uri) => {
    const html = render({ redirect_uri });

    const warningAt = html.indexOf('id="consent-warning"');
    expect(html.slice(warningAt, html.indexOf("<form"))).toContain(NOTE);
  });

  it.each([
    "https://claude.ai/api/mcp/auth_callback",
    "http://localhost.example.com/callback",
    "not a url",
  ])("says nothing about it for %s", (redirect_uri) => {
    expect(render({ redirect_uri })).not.toContain(NOTE);
  });
});
