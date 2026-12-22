/**
 * The code block colours JSON itself: what is coloured, that the text is shown
 * exactly and never as markup, and where it stops colouring.
 */
import * as React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeAll, describe, expect, it, vi } from "vitest";

import { CodeBlock, HIGHLIGHT_LIMIT } from "./code-block";

// The test transform compiles JSX to React.createElement.
beforeAll(() => {
  vi.stubGlobal("React", React);
});

type Props = React.ComponentProps<typeof CodeBlock>;

const render = (children: string, props: Partial<Props> = {}) =>
  renderToStaticMarkup(<CodeBlock {...props}>{children}</CodeBlock>);

const unescape = (markup: string) =>
  markup
    .replaceAll("&quot;", '"')
    .replaceAll("&#x27;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");

/** What the block shows, with every element taken away. */
const shown = (markup: string) =>
  unescape(
    /<code[^>]*>([\s\S]*)<\/code>/.exec(markup)![1]!.replaceAll(/<[^>]+>/g, ""),
  );

const coloured = (markup: string) =>
  [...markup.matchAll(/<span class="(text-[^"]+)">([^<]*)<\/span>/g)].map(
    (match) => [unescape(match[2]!), match[1]!],
  );

const KEY = "text-[#986801] dark:text-[#d19a66]";
const STRING = "text-[#50a14f] dark:text-[#98c379]";
const NUMBER = KEY;
const LITERAL = "text-[#0184bb] dark:text-[#56b6c2]";

describe("CodeBlock", () => {
  it("colours keys, strings, numbers and literals, and leaves punctuation plain", () => {
    const value = JSON.stringify(
      { "a key": "true: 1", n: [-1.5, 2e30], ok: false, gone: null },
      null,
      2,
    );

    expect(coloured(render(value))).toEqual([
      ['"a key"', KEY],
      ['"true: 1"', STRING],
      ['"n"', KEY],
      ["-1.5", NUMBER],
      ["2e+30", NUMBER],
      ['"ok"', KEY],
      ["false", LITERAL],
      ['"gone"', KEY],
      ["null", LITERAL],
    ]);
    expect(shown(render(value))).toBe(value);
  });

  it("shows markup inside a value as text", () => {
    const value = JSON.stringify({
      "<b>": '<img src=x onerror="alert(1)">&amp;</code></pre>',
      path: 'C:\\dir\\"q"\n\u0007',
    });
    const markup = render(value);

    expect(markup).not.toContain("<img");
    expect(markup).not.toContain("<b>");
    expect(shown(markup)).toBe(value);
  });

  it.each([
    ["ends inside a string", '{"a": "no end'],
    ["ends on a backslash", '{"a": "no end\\'],
    ["is not JSON at all", "nullable true1 - 4x: 'y'\n\t<tag>"],
    ["is empty", ""],
  ])("keeps the text exactly when it %s", (_name, value) => {
    expect(shown(render(value))).toBe(value);
  });

  // Matching from every quote in turn would take quadratic time here and run
  // into the test timeout.
  it("reads a long unterminated run of escaped quotes once", () => {
    const value = `"${'\\"'.repeat(49_000)}`;

    expect(shown(render(value))).toBe(value);
  });

  it("colours up to the limit and shows anything longer plain", () => {
    const atLimit = `"${"a".repeat(HIGHLIGHT_LIMIT - 2)}"`;
    expect(coloured(render(atLimit))).toHaveLength(1);
    expect(coloured(render(`${atLimit} `))).toEqual([]);

    const megabyte = JSON.stringify(
      Array.from({ length: 25_000 }, (_, i) => ({ id: i, name: "tool" })),
      null,
      2,
    );
    expect(megabyte.length).toBeGreaterThan(1_000_000);
    const markup = render(megabyte, { showLineNumbers: true });
    expect(markup).not.toContain("<span");
    expect(shown(markup)).toBe(megabyte);
  });

  it("wraps long lines unless told not to", () => {
    expect(render("{}")).toContain("white-space:pre-wrap");
    expect(render("{}", { wrapLines: false })).toContain('white-space:pre"');
    expect(render("{}", { maxHeight: "300px" })).toContain("max-height:300px");
  });

  it("numbers the lines when asked, outside the selectable text", () => {
    const markup = render('{\n  "a": 1\n}', { showLineNumbers: true });
    const numbers = [
      ...markup.matchAll(/<span aria-hidden="true"[^>]*>(\d+)<\/span>/g),
    ].map((match) => match[1]);

    expect(numbers).toEqual(["1", "2", "3"]);
    expect(markup).toContain("select-none");
    expect(coloured(markup)).toEqual([
      ['"a"', KEY],
      ["1", NUMBER],
    ]);
  });

  it("shows another language plain", () => {
    const markup = render('echo "1" true', { language: "bash" });

    expect(coloured(markup)).toEqual([]);
    expect(shown(markup)).toBe('echo "1" true');
  });
});
