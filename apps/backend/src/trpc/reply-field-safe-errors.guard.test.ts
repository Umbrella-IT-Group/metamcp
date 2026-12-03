/**
 * Regression guard: a tRPC implementation never puts a caught error in a reply.
 *
 * Every `*.impl.ts` handler here returns `{ success: false, message }` (or
 * `error`, or a `warning`) as ordinary response data, which tRPC's error
 * masking does not cover. Drizzle wraps a failed query in a DrizzleQueryError
 * whose message is "Failed query: <sql>\nparams: <bound values>", so a reply
 * built from `error.message` hands the SQL and the bound values (credentials,
 * administrator-authored text) to whoever made the request, and an input that
 * is not a uuid is enough to provoke one.
 *
 * A caught error reaches a reply field only through `clientSafeMessage(...)`
 * (lib/client-safe-error), which keeps the message of an error written for the
 * caller (a `ClientSafeError`: a refusal, a validation sentence, a
 * configuration problem) and answers anything else with a fixed sentence. The
 * sibling guard, log-safe-db-errors.guard.test.ts, does the same for the log.
 *
 * The scan is static and deterministic. It parses each implementation file and
 * finds, inside a `catch` clause or a rejection handler, every place a caught
 * identifier flows into a reply field:
 *  - a property named message, error, warning, detail(s) or errors (a
 *    shorthand `{ error }` included);
 *  - an assignment to a variable or property whose name ends in message,
 *    warning or error;
 *  - an argument of `errors.push(...)` or `warnings.push(...)`;
 * unless the value passes through `clientSafeMessage(...)` or
 * `describeDbError(...)`. The result is compared with ALLOWED below: an entry
 * names a site by file and message and says why its caught error can never be
 * a database error; an entry that no longer matches a site fails the test, so
 * the list cannot go stale.
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import ts from "typescript";
import { describe, expect, it } from "vitest";

type Finding = {
  file: string;
  line: number;
  /** The reply field, or the receiver of the push. */
  field: string;
  /** The text of the value, shortened. */
  value: string;
};

const REPLY_FIELDS = new Set([
  "message",
  "error",
  "warning",
  "detail",
  "details",
  "errors",
]);
const REPLY_VARIABLE = /(message|warning|error)$/i;
const REPLY_COLLECTION = /^(errors|warnings)$/;
const SAFE_WRAPPERS = new Set(["clientSafeMessage", "describeDbError"]);

/**
 * Names a `catch` clause or a rejection handler binds around `node`. The same
 * rule the log guard applies: a function parameter that is not a handler of a
 * rejection is not a caught error.
 */
function caughtNamesAround(node: ts.Node): Set<string> {
  const names = new Set<string>();
  for (let current = node.parent; current; current = current.parent) {
    if (ts.isCatchClause(current) && current.variableDeclaration) {
      names.add(current.variableDeclaration.name.getText());
    }
    if (
      (ts.isArrowFunction(current) || ts.isFunctionExpression(current)) &&
      current.parent &&
      ts.isCallExpression(current.parent) &&
      ts.isPropertyAccessExpression(current.parent.expression)
    ) {
      const method = current.parent.expression.name.text;
      const isRejectionHandler =
        method === "catch" ||
        (method === "then" && current.parent.arguments[1] === current);
      const first = current.parameters[0];
      if (isRejectionHandler && first) names.add(first.name.getText());
    }
  }
  return names;
}

/** Does `node` mention a caught identifier outside a safe wrapper call? */
function mentions(node: ts.Node, caught: Set<string>): boolean {
  if (
    ts.isCallExpression(node) &&
    ts.isIdentifier(node.expression) &&
    SAFE_WRAPPERS.has(node.expression.text)
  ) {
    return false;
  }
  if (ts.isIdentifier(node) && caught.has(node.text)) {
    // A name used as a property key, as in `{ error: false }`, is not a use.
    const parent = node.parent;
    if (
      parent &&
      ts.isPropertyAssignment(parent) &&
      parent.name === node &&
      !ts.isShorthandPropertyAssignment(parent)
    ) {
      return false;
    }
    if (
      parent &&
      ts.isPropertyAccessExpression(parent) &&
      parent.name === node
    ) {
      return false;
    }
    return true;
  }
  let found = false;
  ts.forEachChild(node, (child) => {
    if (!found && mentions(child, caught)) found = true;
  });
  return found;
}

const shorten = (text: string): string =>
  text.replace(/\s+/g, " ").slice(0, 90);

export function findCaughtErrorsInReplies(
  source: string,
  file: string,
): Finding[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const findings: Finding[] = [];
  const add = (node: ts.Node, field: string, value: ts.Node): void => {
    findings.push({
      file,
      line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
      field,
      value: shorten(value.getText(sf)),
    });
  };

  const visit = (node: ts.Node): void => {
    // { message: <expr> } and { error: <expr> }
    if (
      ts.isPropertyAssignment(node) &&
      REPLY_FIELDS.has(node.name.getText(sf))
    ) {
      const caught = caughtNamesAround(node);
      if (caught.size > 0 && mentions(node.initializer, caught)) {
        add(node, node.name.getText(sf), node.initializer);
      }
    }
    // { error } where `error` is the caught identifier
    if (ts.isShorthandPropertyAssignment(node)) {
      const caught = caughtNamesAround(node);
      if (caught.has(node.name.text) && REPLY_FIELDS.has(node.name.text)) {
        add(node, node.name.text, node.name);
      }
    }
    // mcpServerWarning = `... ${error.message}`; result.message = error.message
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      const target = ts.isPropertyAccessExpression(node.left)
        ? node.left.name.text
        : node.left.getText(sf);
      if (REPLY_VARIABLE.test(target)) {
        const caught = caughtNamesAround(node);
        if (caught.size > 0 && mentions(node.right, caught)) {
          add(node, target, node.right);
        }
      }
    }
    // errors.push(`...${error.message}`)
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === "push" &&
      REPLY_COLLECTION.test(node.expression.expression.getText(sf))
    ) {
      const caught = caughtNamesAround(node);
      if (
        caught.size > 0 &&
        node.arguments.some((argument) => mentions(argument, caught))
      ) {
        add(node, node.expression.expression.getText(sf), node.arguments[0]);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return findings;
}

const keyOf = (finding: Finding): string =>
  `${finding.file} | ${finding.field}`;

/**
 * Sites where a caught error reaches a reply field outside the wrappers, each
 * with the reason its error can never carry a database message. Every other
 * catch in the implementations answers through clientSafeMessage.
 */
const ALLOWED: Record<string, string> = {
  "api-keys.impl.ts | detail":
    "the `detail` of a denied audit row (written to audit_log, never returned) naming `error.rule`, the fixed rule id of an ApiKeyMintRefusal, an enum string with no message in it",
};

const here = path.dirname(fileURLToPath(import.meta.url));

function implementationFiles(): string[] {
  return readdirSync(here)
    .filter((name) => name.endsWith(".impl.ts"))
    .sort();
}

describe("tRPC implementations never put a caught error in a reply", () => {
  it("scans the implementation files it is meant to scan", () => {
    const files = implementationFiles();
    expect(files.length).toBeGreaterThan(10);
    for (const expected of [
      "access-groups.impl.ts",
      "endpoints.impl.ts",
      "mcp-servers.impl.ts",
      "namespaces.impl.ts",
      "oauth-clients.impl.ts",
      "oauth.impl.ts",
      "tools.impl.ts",
    ]) {
      expect(files).toContain(expected);
    }
  });

  it("finds no reply field built from a caught error outside clientSafeMessage", () => {
    const unlisted: string[] = [];
    const seen = new Set<string>();
    for (const file of implementationFiles()) {
      const source = readFileSync(path.join(here, file), "utf8");
      for (const finding of findCaughtErrorsInReplies(source, file)) {
        const key = keyOf(finding);
        seen.add(key);
        if (!(key in ALLOWED)) {
          unlisted.push(
            `${finding.file}:${finding.line} puts a caught error in \`${finding.field}\` (${finding.value}); answer through clientSafeMessage`,
          );
        }
      }
    }
    expect(unlisted).toEqual([]);

    const stale = Object.keys(ALLOWED).filter((key) => !seen.has(key));
    expect(stale).toEqual([]);
  });

  it("explains every allowed site", () => {
    for (const [key, reason] of Object.entries(ALLOWED)) {
      expect(reason.length, key).toBeGreaterThan(20);
    }
  });
});

describe("the scanner", () => {
  const scan = (body: string) =>
    findCaughtErrorsInReplies(body, "planted.impl.ts");

  it("flags the message of a caught error returned as a reply", () => {
    const findings = scan(`
      async function create() {
        try { await repo.create(); }
        catch (error) {
          return {
            success: false,
            message: error instanceof Error ? error.message : "Internal server error",
          };
        }
      }`);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ field: "message" });
  });

  it("flags the error field, a shorthand, a template and a push", () => {
    expect(
      scan(`try { a(); } catch (e) { return { error: e.message }; }`),
    ).toHaveLength(1);
    expect(
      scan(`try { a(); } catch (error) { return { error }; }`),
    ).toHaveLength(1);
    expect(
      scan(
        "try { a(); } catch (e) { warning = `failed (${e instanceof Error ? e.message : 'x'})`; }",
      ),
    ).toHaveLength(1);
    expect(
      scan("try { a(); } catch (e) { errors.push(`bad: ${e.message}`); }"),
    ).toHaveLength(1);
  });

  it("flags a rejection handler's error", () => {
    expect(
      scan(`p.catch((err) => { return { message: err.message }; });`),
    ).toHaveLength(1);
  });

  it("accepts the same replies through the wrappers", () => {
    expect(
      scan(
        `try { a(); } catch (error) { return { success: false, message: clientSafeMessage(error) }; }`,
      ),
    ).toEqual([]);
    expect(
      scan(
        `try { a(); } catch (e) { return { error: clientSafeMessage(e, "x") }; }`,
      ),
    ).toEqual([]);
    expect(
      scan(
        "try { a(); } catch (e) { errors.push(`bad: ${clientSafeMessage(e)}`); }",
      ),
    ).toEqual([]);
  });

  it("ignores a reply that mentions no caught error, and a message outside a catch", () => {
    expect(
      scan(
        `try { a(); } catch (error) { log(describeDbError(error)); return { success: false, message: "Failed" }; }`,
      ),
    ).toEqual([]);
    expect(scan(`return { message: refusal.message };`)).toEqual([]);
    expect(
      scan(`function f(error) { return { message: error.message }; }`),
    ).toEqual([]);
  });
});
