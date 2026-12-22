/**
 * The keys the app names against the texts the locale files hold, both ways.
 * A named key with no text shows on screen as itself; a text no key reaches is
 * dead weight that every visitor downloads.
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

import ts from "typescript";
import { describe, expect, it } from "vitest";

import { endpointGateState } from "./endpoint-gate-state";
import { getTranslation, translations } from "./i18n";

const FRONTEND = path.join(__dirname, "..");
// The schemas the forms validate with name their messages by key.
const SCHEMAS = path.join(FRONTEND, "..", "..", "packages", "zod-types", "src");

const NAMESPACES = readdirSync(path.join(FRONTEND, "public", "locales", "en"))
  .map((file) => file.replace(/\.json$/, ""))
  .join("|");
const KEY = new RegExp(`^(${NAMESPACES}):[\\w.-]+$`);
const KEY_START = new RegExp(`^(${NAMESPACES}):`);

// A key built from parts is not a literal that can be read off the source, so
// each template that builds one is listed with every key it can produce.
const bools = [false, true];
const BUILT_KEYS: Record<string, string[]> = {
  "`access:groups.gate.${endpointGateState(endpoint)}`": bools.flatMap((a) =>
    bools.flatMap((b) =>
      bools.map(
        (c) =>
          `access:groups.gate.${endpointGateState({
            restricted: a,
            enable_oauth: b,
            enable_api_key_auth: c,
          })}`,
      ),
    ),
  ),
};

const named = new Set<string>(Object.values(BUILT_KEYS).flat());
const templates = new Set<string>();

/** The strings a `t()` argument can be, as far as it spells them out. */
function spelled(node: ts.Expression): string[] {
  if (ts.isStringLiteralLike(node)) return [node.text];
  if (ts.isConditionalExpression(node))
    return [...spelled(node.whenTrue), ...spelled(node.whenFalse)];
  if (ts.isBinaryExpression(node))
    return [...spelled(node.left), ...spelled(node.right)];
  return [];
}

function read(file: string, counts: (key: string) => boolean) {
  const source = ts.createSourceFile(
    file,
    readFileSync(file, "utf8"),
    ts.ScriptTarget.Latest,
    true,
  );
  const visit = (node: ts.Node) => {
    if (ts.isStringLiteralLike(node)) {
      if (KEY.test(node.text) && counts(node.text)) named.add(node.text);
    } else if (
      ts.isTemplateExpression(node) &&
      KEY_START.test(node.head.text)
    ) {
      templates.add(node.getText());
    } else if (
      ts.isCallExpression(node) &&
      node.expression.getText() === "t" &&
      node.arguments[0]
    ) {
      const argument = node.arguments[0];
      if (
        ts.isTemplateExpression(argument) ||
        (ts.isBinaryExpression(argument) &&
          argument.operatorToken.kind === ts.SyntaxKind.PlusToken)
      ) {
        templates.add(argument.getText());
      } else {
        // The older form, "namespaces.name", means "namespaces:name".
        for (const text of spelled(argument)) {
          if (!text.includes(":")) named.add(text.replace(".", ":"));
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}

const sources = (directory: string) =>
  readdirSync(directory, { recursive: true, encoding: "utf8" })
    .filter((file) => /\.tsx?$/.test(file) && !/\.test\.tsx?$/.test(file))
    .map((file) => path.join(directory, file));

for (const directory of ["app", "components", "hooks", "lib", "src"]) {
  for (const file of sources(path.join(FRONTEND, directory))) {
    read(file, () => true);
  }
}
// Only the validation messages: other strings there are not for the screen.
for (const file of sources(SCHEMAS)) {
  read(file, (key) => key.startsWith("validation:"));
}

/** Every key that has a text, as `namespace:dotted.path`. */
function textKeys(node: object, prefix: string): string[] {
  return Object.entries(node).flatMap(([name, value]) =>
    typeof value === "string"
      ? [prefix + name]
      : textKeys(value as object, `${prefix}${name}.`),
  );
}

describe("translation keys", () => {
  it("finds the keys it is meant to check", () => {
    expect(named.size).toBeGreaterThan(500);
    // One of each way a key is named: literal, older form, built, schema.
    expect(named).toContain("common:cancel");
    expect(named).toContain("namespaces:namespacesTotal");
    expect(named).toContain("access:groups.gate.noAuth");
    expect(named).toContain("validation:accessGroupName.tooLong");
  });

  it("knows every template that builds a key", () => {
    expect([...templates].sort()).toEqual(Object.keys(BUILT_KEYS).sort());
  });

  it("has text for every key the app names", () => {
    const missing = [...named].filter(
      (key) => getTranslation(translations, key) === key,
    );
    expect(missing.sort()).toEqual([]);
  });

  it("has no text that no key reaches", () => {
    const texts = Object.entries(translations).flatMap(([namespace, node]) =>
      textKeys(node, `${namespace}:`),
    );
    expect(texts.filter((key) => !named.has(key))).toEqual([]);
  });

  // The SDK resets its timer on progress, so the setting works.
  it("does not call the reset-on-progress setting unfinished", () => {
    const label = getTranslation(
      translations,
      "settings:mcpResetTimeoutOnProgress",
    );
    expect(label).not.toMatch(/development/i);
  });
});
