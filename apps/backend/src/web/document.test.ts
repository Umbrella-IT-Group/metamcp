/**
 * What the server writes into the built index.html: the title, the description
 * and the settings the browser is given. The values are operator text, so none
 * of them may end an element or change the document around it.
 */
import { describe, expect, it } from "vitest";

import { renderDocument } from "./document";

const TEMPLATE = "<head>\n<!--app-head-->\n</head>";

const render = (env: NodeJS.ProcessEnv) =>
  renderDocument(TEMPLATE, env).toString();

const published = (html: string): Record<string, string> =>
  JSON.parse(
    html.match(
      /<script type="application\/json" id="app-config">(.*?)<\/script>/s,
    )?.[1] ?? "no data block",
  );

describe("renderDocument", () => {
  it("uses the default title and description, and publishes nothing", () => {
    const html = render({});

    expect(html).toContain("<title>Umbrella MCP Gateway</title>");
    expect(html).toContain('<meta name="description" content="Umbrella IT');
    expect(published(html)).toEqual({});
  });

  it("gives the browser the five settings and no other variable", () => {
    const settings = {
      NEXT_PUBLIC_APP_URL: "https://gateway.example.test",
      NEXT_PUBLIC_BRANDING_PRODUCT_NAME: "Acme Gateway",
      NEXT_PUBLIC_BRANDING_ORG_NAME: "Acme",
      NEXT_PUBLIC_BRANDING_LOGO_PATH: "/branding/logo.png",
      NEXT_PUBLIC_BRANDING_DESCRIPTION: "Acme's gateway",
    };

    const html = render({
      ...settings,
      NEXT_PUBLIC_OTHER: "x",
      BETTER_AUTH_SECRET: "not-for-the-browser",
    });

    expect(published(html)).toEqual(settings);
    expect(html).toContain("<title>Acme Gateway</title>");
    expect(html).not.toContain("not-for-the-browser");
  });

  it("treats a blank name as unset", () => {
    expect(render({ NEXT_PUBLIC_BRANDING_PRODUCT_NAME: "  " })).toContain(
      "<title>Umbrella MCP Gateway</title>",
    );
  });

  it("keeps a value from ending its element", () => {
    const hostile = '</title></script><script>alert(1)</script>"><!--';

    const html = render({
      NEXT_PUBLIC_BRANDING_PRODUCT_NAME: hostile,
      NEXT_PUBLIC_BRANDING_DESCRIPTION: hostile,
    });

    expect(html).not.toContain("<script>");
    expect(html.match(/<\/script>/g)).toHaveLength(1);
    expect(html.match(/<\/title>/g)).toHaveLength(1);
    expect(html).not.toContain('"><!--');
    expect(published(html).NEXT_PUBLIC_BRANDING_PRODUCT_NAME).toBe(hostile);
  });

  it("leaves no markup character in the title or the description", () => {
    // A space ends a tag name as `>` does, so `</title x` closes the title.
    const value = '</title x><b a="';

    const html = render({
      NEXT_PUBLIC_BRANDING_PRODUCT_NAME: value,
      NEXT_PUBLIC_BRANDING_DESCRIPTION: value,
    });

    const escaped = "&lt;/title x&gt;&lt;b a=&quot;";
    expect(html).toContain(`<title>${escaped}</title>`);
    expect(html).toContain(`content="${escaped}">`);
  });

  it("writes $ sequences as they are", () => {
    const value = "Cash $& $1 $$ $' Co";

    const html = render({ NEXT_PUBLIC_BRANDING_PRODUCT_NAME: value });

    expect(html).toContain("<title>Cash $&amp; $1 $$ $' Co</title>");
    expect(published(html).NEXT_PUBLIC_BRANDING_PRODUCT_NAME).toBe(value);
  });

  it("refuses a template without the marker", () => {
    expect(() => renderDocument("<head></head>", {})).toThrow(/app-head/);
  });
});
