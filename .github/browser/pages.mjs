// Drives the web app of a running gateway in headless Chrome over the DevTools
// protocol, with nothing but Node. The HTTP tests cannot see a page that loads
// and then fails in the browser, so this fails on any console error, uncaught
// exception or content security policy violation on the way.
//
// run.sh sets APP_URL, EMAIL, PASSWORD (an administrator) and PG (the
// database's container, to approve the one OAuth client it registers).
// CHROME_BIN names the browser, google-chrome by default.
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";

const { APP_URL: base, EMAIL, PASSWORD, PG } = process.env;

// ------------------------------------------------------------------ browser
const profile = mkdtempSync(path.join(tmpdir(), "browser-check-"));
const chrome = spawn(
  process.env.CHROME_BIN || "google-chrome",
  [
    "--headless=new",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
    "--no-sandbox", // it only ever loads the gateway under test
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-gpu",
    "about:blank",
  ],
  { stdio: ["ignore", "ignore", "pipe"] },
);
process.on("exit", () => {
  chrome.kill("SIGKILL");
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
});

const port = await new Promise((resolve, reject) => {
  let said = "";
  chrome.on("error", reject);
  chrome.on("exit", () => reject(new Error(`Chrome exited:\n${said}`)));
  chrome.stderr.on("data", (chunk) => {
    said += chunk;
    const listening = /DevTools listening on ws:\/\/[^:]+:(\d+)\//.exec(said);
    if (listening) resolve(listening[1]);
  });
});

const targets = await (
  await fetch(`http://127.0.0.1:${port}/json/list`)
).json();
const socket = new WebSocket(
  targets.find((target) => target.type === "page").webSocketDebuggerUrl,
);
await new Promise((resolve, reject) => {
  socket.onopen = resolve;
  socket.onerror = reject;
});

let sent = 0;
const waiting = new Map();
const problems = [];
const documents = [];
let step = "start";

function problem(text) {
  problems.push(`${step}: ${String(text).slice(0, 400)}`);
}

socket.onmessage = ({ data }) => {
  const message = JSON.parse(data);
  if (message.id) {
    waiting.get(message.id)?.(message);
    waiting.delete(message.id);
    return;
  }
  const { method, params } = message;
  if (
    method === "Runtime.consoleAPICalled" &&
    ["error", "assert"].includes(params.type)
  ) {
    problem(params.args.map((a) => a.value ?? a.description ?? "").join(" "));
  }
  if (method === "Runtime.exceptionThrown") {
    const { exception, text } = params.exceptionDetails;
    problem(exception?.description ?? text);
  }
  if (method === "Log.entryAdded" && params.entry.level === "error") {
    problem(`${params.entry.text} ${params.entry.url ?? ""}`);
  }
  if (
    method === "Audits.issueAdded" &&
    params.issue.code === "ContentSecurityPolicyIssue"
  ) {
    problem(
      `policy violation ${JSON.stringify(params.issue.details.contentSecurityPolicyIssueDetails)}`,
    );
  }
  if (method === "Network.requestWillBeSent" && params.type === "Document") {
    documents.push(params.request.url.slice(base.length));
  }
};

function cdp(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++sent;
    waiting.set(id, (message) =>
      message.error
        ? reject(new Error(`${method}: ${message.error.message}`))
        : resolve(message.result),
    );
    socket.send(JSON.stringify({ id, method, params }));
  });
}

async function evaluate(expression) {
  const { result, exceptionDetails } = await cdp("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (exceptionDetails) {
    throw new Error(
      exceptionDetails.exception?.description ?? exceptionDetails.text,
    );
  }
  return result.value;
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(what, expression) {
  const end = Date.now() + 20_000;
  while (Date.now() < end) {
    // A navigation can take the page away mid-question.
    if (await evaluate(`Boolean(${expression})`).catch(() => false)) return;
    await pause(100);
  }
  const seen = await evaluate(
    `location.href + " | " + document.body.innerText.slice(0, 300)`,
  ).catch(() => "?");
  throw new Error(`${step}: no ${what}. At ${seen}`);
}

/** Time for a page's own requests to finish and their errors to arrive. */
const settle = () => pause(1500);

const goto = (target) => cdp("Page.navigate", { url: base + target });
const at = (target) =>
  `location.pathname + location.search === ${JSON.stringify(target)}`;
const element = (selector) =>
  `document.querySelector(${JSON.stringify(selector)})`;
const button = (text) =>
  `[...document.querySelectorAll("button, [role=menuitem]")].find((b) => b.innerText.trim() === ${JSON.stringify(text)})`;

/** A real pointer click, which the menu components need. */
async function click(expression) {
  await until(`element ${expression}`, expression);
  const { x, y } = await evaluate(`(() => {
    const target = ${expression};
    target.scrollIntoView({ block: "center" });
    const box = target.getBoundingClientRect();
    return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
  })()`);
  for (const type of ["mousePressed", "mouseReleased"]) {
    await cdp("Input.dispatchMouseEvent", {
      type,
      x,
      y,
      button: "left",
      clickCount: 1,
    });
  }
}

async function type(selector, value) {
  await evaluate(`${element(selector)}.focus()`);
  await cdp("Input.insertText", { text: value });
}

async function signIn() {
  await until("sign-in form", element("#email"));
  await type("#email", EMAIL);
  await type("#password", PASSWORD);
  await click(element("button[type=submit]"));
}

/** A tRPC call with the page's session, as the app makes it. */
async function trpc(procedure, input) {
  const reply = await evaluate(`fetch("/trpc/frontend.${procedure}", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(${JSON.stringify(input)}),
  }).then((response) => response.json())`);
  const data = reply.result?.data;
  if (!data?.success) {
    throw new Error(`${procedure}: ${JSON.stringify(reply).slice(0, 300)}`);
  }
  return data.data;
}

const done = (text) => console.log(`ok   ${step}: ${text}`);

for (const domain of ["Page", "Runtime", "Log", "Network", "Audits"]) {
  await cdp(`${domain}.enable`);
}
await cdp("Page.addScriptToEvaluateOnNewDocument", {
  source: `
    document.addEventListener("securitypolicyviolation", (event) =>
      console.error("policy violation", event.violatedDirective, event.blockedURI));
    document.addEventListener("DOMContentLoaded", () => {
      window.themeBeforeTheApp = document.documentElement.className;
    });`,
});

try {
  step = "a deep link without a session";
  await goto("/en/live-logs?x=1");
  await until(
    "sign-in page with the link to come back to",
    `${at("/en/login?callbackUrl=%2Flive-logs%3Fx%3D1")} && ${element("#email")}`,
  );
  await until("logo", `[...document.images].some((i) => i.naturalWidth > 0)`);
  await until("title", `document.title === "Umbrella MCP Gateway"`);
  await settle();
  done("sent to sign in, which renders");

  step = "the check of this check";
  // An inline script has to be refused, and the refusal has to be seen.
  const before = problems.length;
  await evaluate(`{
    const script = document.createElement("script");
    script.textContent = "window.ran = true";
    document.head.append(script);
  }`);
  await settle();
  if (problems.length === before || (await evaluate("window.ran === true"))) {
    throw new Error("an inline script was not refused, or nothing noticed");
  }
  problems.length = before;
  done("a refused script is recorded");

  step = "password sign-in";
  await signIn();
  await until(
    "the deep link",
    `${at("/en/live-logs?x=1")} && ${element('a[href="/settings"]')}`,
  );
  await settle();
  done("signed in, and back at the deep link with its query");

  step = "the sidebar";
  const loaded = documents.length;
  // By its own heading: the sidebar has one that is always there.
  for (const [page, heading] of [
    ["mcp-servers", "MCP Servers"],
    ["namespaces", "MetaMCP Namespaces"],
    ["endpoints", "MetaMCP Endpoints"],
    ["api-keys", "API Keys"],
    ["oauth-clients", "OAuth Clients"],
    ["settings", "Settings"],
  ]) {
    step = `the ${page} page`;
    await click(element(`a[href="/${page}"]`));
    await until(
      "heading",
      `${at(`/en/${page}`)} && [...document.querySelectorAll("h1, h2")].some((h) => h.innerText.trim() === ${JSON.stringify(heading)})`,
    );
    await settle();
    done("shown");
  }
  if (documents.length !== loaded) {
    throw new Error(`the sidebar loaded documents: ${documents.slice(loaded)}`);
  }

  step = "a theme kept over a reload";
  await click(
    `[...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "Toggle theme")`,
  );
  await click(button("Dark"));
  await until(
    "dark theme",
    `document.documentElement.classList.contains("dark")`,
  );
  await goto("/en/endpoints");
  await until(
    "the page, dark before the app ran",
    `window.themeBeforeTheApp === "dark" && [...document.querySelectorAll("h1, h2")].some((h) => h.innerText.trim() === "MetaMCP Endpoints")`,
  );
  await settle();
  done("theme-init.js applied it, and a signed-in reload stays on its page");

  // A server page, with the gateway standing in for the tool server. The page
  // connects through /mcp-proxy by itself.
  step = "a server page";
  const server = await trpc("mcpServers.create", {
    name: "browser-check",
    type: "STREAMABLE_HTTP",
    // As the gateway reaches itself from inside its own container.
    url: "http://localhost:12008/metamcp/open/mcp",
  });
  await goto(`/en/mcp-servers/${server.uuid}`);
  await until(
    "a connected server page",
    `document.body.innerText.includes("browser-check") && document.body.innerText.includes("Connected")`,
  );
  await settle();
  // Leave while the session cookie is there: leaving ends the proxy's session,
  // and the next step signs out.
  await goto("/en/endpoints");
  await until("another page", at("/en/endpoints"));
  await settle();
  done("connected through the proxy, and left");

  // The consent page, with a listener here as the client's loopback callback.
  step = "preparing an OAuth client";
  let returned;
  const listener = createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    if (url.pathname === "/callback") returned = url.searchParams;
    response.writeHead(200, { "content-type": "text/html" });
    response.end("<title>client callback</title><link rel=icon href=data:,>");
  });
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const callback = `http://127.0.0.1:${listener.address().port}/callback`;
  const registered = await (
    await fetch(`${base}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Browser check client",
        redirect_uris: [callback],
        token_endpoint_auth_method: "none",
      }),
    })
  ).json();
  if (!/^[\w-]+$/.test(registered.client_id ?? "")) {
    throw new Error(`no client: ${JSON.stringify(registered)}`);
  }
  execFileSync("docker", [
    "exec",
    PG,
    "psql",
    "-U",
    "contract",
    "-d",
    "contract",
    "-v",
    "ON_ERROR_STOP=1",
    "-qc",
    `update oauth_clients set approval_status = 'approved', approved_at = now() where client_id = '${registered.client_id}'`,
  ]);
  done("client registered and approved");

  step = "consent, starting signed out";
  const verifier = randomBytes(32).toString("base64url");
  await cdp("Network.clearBrowserCookies");
  await goto(
    `/oauth/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: registered.client_id,
      redirect_uri: callback,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state: "browser-check",
    })}`,
  );
  await signIn();
  await until(
    "consent page",
    `location.pathname === "/en/consent" && ${button("Approve")} && document.body.innerText.includes("Browser check client")`,
  );
  await settle();
  done("shown, with the request kept through sign-in");

  step = "the code to the client";
  await click(button("Approve"));
  await until("the client's callback", `document.title === "client callback"`);
  await settle();
  if (returned?.get("state") !== "browser-check") {
    throw new Error("the client got no code with its state");
  }
  const token = await (
    await fetch(`${base}/oauth/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: returned.get("code"),
        client_id: registered.client_id,
        redirect_uri: callback,
        code_verifier: verifier,
      }),
    })
  ).json();
  if (!token.access_token) {
    throw new Error(`no token: ${token.error ?? "no error named"}`);
  }
  done("the client got the code and exchanged it for a token");
} catch (error) {
  problem(error.stack ?? error.message);
}

if (problems.length) {
  console.error(`FAILED, ${problems.length} problem(s):`);
  for (const line of problems) console.error(`  ${line}`);
  process.exit(1);
}
console.log("No console errors and no policy violations.");
process.exit(0);
