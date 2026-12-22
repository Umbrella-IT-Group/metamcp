/** The app's router: what stays in the app and what is a page load. */
import type { MouseEvent, ReactElement } from "react";
import * as React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import * as navigation from "./navigation";
import { Link, navigate, NotFoundError } from "./navigation";

const ORIGIN = "https://gateway.example.test";

const browser = {
  location: {
    href: `${ORIGIN}/en/mcp-servers`,
    origin: ORIGIN,
    pathname: "/en/mcp-servers",
    search: "",
    hash: "",
    assign: vi.fn(),
    replace: vi.fn(),
    reload: vi.fn(),
  },
  history: { pushState: vi.fn(), replaceState: vi.fn() },
  scrollTo: vi.fn(),
  addEventListener: vi.fn(),
  removeEventListener: vi.fn(),
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubGlobal("window", browser);
  // As the component tests do: vitest compiles JSX to React.createElement.
  vi.stubGlobal("React", React);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const pushed = () =>
  browser.history.pushState.mock.calls.map((call) => call[2] as string);

describe("navigate", () => {
  it.each([
    ["/", "/en"],
    ["/register", "/en/register"],
    ["/en/namespaces", "/en/namespaces"],
    ["/mcp-servers/abc?tab=tools#top", "/en/mcp-servers/abc?tab=tools#top"],
    ["/en/nope", "/en/nope"],
  ])("moves to %s within the app, as %s", (href, to) => {
    navigate(href);

    expect(pushed()).toEqual([to]);
    expect(browser.scrollTo).toHaveBeenCalledWith(0, 0);
    expect(browser.location.assign).not.toHaveBeenCalled();
  });

  it("replaces the history entry when asked", () => {
    navigate("/mcp-servers", { replace: true });

    expect(browser.history.replaceState).toHaveBeenCalledWith(
      null,
      "",
      "/en/mcp-servers",
    );
    expect(browser.history.pushState).not.toHaveBeenCalled();
  });

  it.each(["/mcp-servers", "/en/mcp-servers"])(
    "adds no history entry for %s, the page already shown",
    (href) => {
      navigate(href);

      expect(browser.history.replaceState).toHaveBeenCalledWith(
        null,
        "",
        "/en/mcp-servers",
      );
      expect(browser.history.pushState).not.toHaveBeenCalled();
    },
  );

  it.each(["/mcp-servers?page=2", "/mcp-servers#top"])(
    "adds a history entry for %s, another place on the page already shown",
    (href) => {
      navigate(href);

      expect(pushed()).toEqual([`/en${href}`]);
    },
  );

  it.each([
    // The gateway's own routes, not pages of the app.
    "/oauth/authorize?client_id=x",
    "/nope",
    // Another origin.
    "https://client.example.test/en/login",
    // Pages the server sends with a policy of their own.
    "/consent?areq=a",
    "/en/consent?areq=a",
    "/fe-oauth/callback?code=a",
  ])("loads %s as a document", (href) => {
    navigate(href);

    expect(browser.location.assign).toHaveBeenCalledWith(
      new URL(href, ORIGIN).href,
    );
    expect(browser.history.pushState).not.toHaveBeenCalled();
  });

  it("replaces the document when a replace leaves the app", () => {
    navigate("/oauth/authorize", { replace: true });

    expect(browser.location.replace).toHaveBeenCalledWith(
      `${ORIGIN}/oauth/authorize`,
    );
    expect(browser.location.assign).not.toHaveBeenCalled();
  });
});

describe("Link", () => {
  function click(
    props: Parameters<typeof Link>[0],
    event: Partial<MouseEvent> = {},
  ) {
    const element = Link(props) as ReactElement<{
      href: string;
      onClick: (event: MouseEvent) => void;
    }>;
    const clicked = {
      button: 0,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      ...event,
    };
    element.props.onClick(clicked as unknown as MouseEvent);
    return { element, clicked };
  }

  it("keeps the address as written and moves within the app", () => {
    const { element, clicked } = click({ href: "/register" });

    expect(element.props.href).toBe("/register");
    expect(clicked.defaultPrevented).toBe(true);
    expect(pushed()).toEqual(["/en/register"]);
  });

  it.each<[string, Partial<MouseEvent>]>([
    ["a middle click", { button: 1 }],
    ["Ctrl", { ctrlKey: true }],
    ["Cmd", { metaKey: true }],
    ["Shift", { shiftKey: true }],
    ["Alt", { altKey: true }],
  ])("leaves %s to the browser", (_name, event) => {
    const { clicked } = click({ href: "/register" }, event);

    expect(clicked.defaultPrevented).toBe(false);
    expect(pushed()).toEqual([]);
  });

  it.each([{ target: "_blank" }, { download: true }])(
    "leaves %o to the browser",
    (props) => {
      const { clicked } = click({ href: "/register", ...props });

      expect(clicked.defaultPrevented).toBe(false);
      expect(pushed()).toEqual([]);
    },
  );

  it("runs the caller's handler and stops when it prevents the click", () => {
    const onClick = vi.fn((event: MouseEvent) => event.preventDefault());

    click({ href: "/register", onClick });

    expect(onClick).toHaveBeenCalled();
    expect(pushed()).toEqual([]);
  });
});

describe("the module", () => {
  it("gives one router object, and reloads on refresh", () => {
    expect(navigation.useRouter()).toBe(navigation.useRouter());

    navigation.useRouter().refresh();

    expect(browser.location.reload).toHaveBeenCalled();
  });

  it("throws what the page boundary looks for", () => {
    expect(() => navigation.notFound()).toThrow(NotFoundError);
  });
});
