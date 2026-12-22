"use client";

import { type ReactNode, useMemo } from "react";

import { cn } from "@/lib/utils";

/**
 * Above this many characters the text is shown plain. Every coloured token is
 * an element of its own, and a very large value would add tens of thousands of
 * them to the page.
 */
export const HIGHLIGHT_LIMIT = 100_000;

// One JSON string, number or literal. A string is matched whole, so nothing
// inside it is coloured again. Its closing quote is optional so that text which
// ends inside a string is read once, not once more from every quote in it.
const JSON_TOKEN =
  /"[^"\\]*(?:\\[\s\S][^"\\]*)*"?|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b/g;
// Sticky: does a colon follow from `lastIndex`, which makes the string a key.
const COLON_FOLLOWS = /\s*:/y;

// The Atom One Light and Dark colours.
const TOKEN_CLASS = {
  key: "text-[#986801] dark:text-[#d19a66]",
  string: "text-[#50a14f] dark:text-[#98c379]",
  number: "text-[#986801] dark:text-[#d19a66]",
  literal: "text-[#0184bb] dark:text-[#56b6c2]",
};

/** The text as React children, so nothing in it is ever read as markup. */
function colourJson(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let end = 0;
  for (const match of text.matchAll(JSON_TOKEN)) {
    const [token] = match;
    if (match.index > end) nodes.push(text.slice(end, match.index));
    end = match.index + token.length;

    let kind: keyof typeof TOKEN_CLASS = "number";
    if (token.startsWith('"')) {
      COLON_FOLLOWS.lastIndex = end;
      kind = COLON_FOLLOWS.test(text) ? "key" : "string";
    } else if (token === "true" || token === "false" || token === "null") {
      kind = "literal";
    }
    nodes.push(
      <span key={match.index} className={TOKEN_CLASS[kind]}>
        {token}
      </span>,
    );
  }
  nodes.push(text.slice(end));
  return nodes;
}

interface CodeBlockProps {
  children: string;
  /** Only "json" is coloured; any other language is shown plain. */
  language?: string;
  className?: string;
  showLineNumbers?: boolean;
  maxHeight?: string;
  wrapLines?: boolean;
}

export function CodeBlock({
  children,
  language = "json",
  className,
  showLineNumbers = false,
  maxHeight = "400px",
  wrapLines = true,
}: CodeBlockProps) {
  const content = useMemo(() => {
    if (children.length > HIGHLIGHT_LIMIT) return children;
    const colour = (text: string) =>
      language === "json" ? colourJson(text) : text;
    if (!showLineNumbers) return colour(children);

    const lines = children.split("\n");
    const gutter = `calc(${String(lines.length).length}ch + 0.75rem)`;
    return lines.map((line, index) => (
      <span key={index} className="flex">
        <span
          aria-hidden
          className="shrink-0 select-none pr-3 text-right opacity-50"
          style={{ minWidth: gutter }}
        >
          {index + 1}
        </span>
        <span className="min-w-0 flex-1">{colour(line)}</span>
      </span>
    ));
  }, [children, language, showLineNumbers]);

  return (
    <div
      className={cn("relative rounded-md overflow-hidden border", className)}
    >
      <pre
        className="m-0 overflow-auto bg-background p-3 text-foreground"
        style={{ maxHeight, fontSize: "12px" }}
      >
        <code
          className={`language-${language}`}
          style={{ whiteSpace: wrapLines ? "pre-wrap" : "pre" }}
        >
          {content}
        </code>
      </pre>
    </div>
  );
}
