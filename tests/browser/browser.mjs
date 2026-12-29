// Runs the web workbench against the mock tenant and drives it in Chrome, with nothing but Node.
// Every test gets its own mock tenant, its own program and its own browser profile, so none depends on another.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const PATIENCE = 60_000;

/** Tries until the result is truthy. Pages change at their own pace, so nothing here waits for a fixed time. */
export async function until(what, attempt) {
  const end = Date.now() + PATIENCE;
  for (;;) {
    const result = await attempt();
    if (result) return result;
    if (Date.now() > end) throw new Error(`Waited ${PATIENCE / 1000} seconds for ${what}.`);
    await sleep(50);
  }
}

/** Starts a program and waits for the address that it prints. */
async function start(program, args, options) {
  const child = spawn(program, args, { stdio: ["ignore", "pipe", "pipe"], ...options });
  let output = "", stopped = null;
  for (const stream of [child.stdout, child.stderr]) stream.on("data", data => { output += data; });
  child.on("error", error => { stopped = error.message; });
  child.on("exit", code => { stopped ??= `exit code ${code}`; });
  const url = await until(`${path.basename(args[0] ?? program)} to start`, () => {
    if (stopped) throw new Error(`${program} stopped (${stopped}): ${output}`);
    return output.match(/https?:\/\/\S+/)?.[0];
  });
  return { url, stop: () => child.kill() };
}

function built(project, file) {
  const found = ["Release", "Debug"].map(c => path.join(root, project, "bin", c, "net11.0", file)).filter(f => fs.existsSync(f));
  if (found.length === 0) throw new Error(`${file} is not built. Run 'dotnet build SentinelWorkbench.slnx' first.`);
  return found.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs)[0];
}

function findChrome() {
  const places = [process.env.CHROME, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"];
  return places.find(p => p && fs.existsSync(p)) ?? (() => { throw new Error("Chrome was not found. Set CHROME to its path."); })();
}

/** Chrome reads commands from one pipe and answers on another, each ending in a zero byte. */
class Chrome {
  #child; #profile; #next = 0; #waiting = new Map(); #listeners = new Set();

  constructor() {
    this.#profile = fs.mkdtempSync(path.join(os.tmpdir(), "swb-chrome-"));
    this.#child = spawn(findChrome(), ["--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-proxy-server", "--disable-gpu", `--user-data-dir=${this.#profile}`,
      // The machines that run CI do not allow Chrome's sandbox. Only the workbench itself is ever opened here.
      ...(process.env.CI ? ["--no-sandbox"] : []), "about:blank"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
    let rest = "";
    this.#child.stdio[4].setEncoding("utf8").on("data", data => {
      const parts = (rest + data).split("\0");
      rest = parts.pop();
      parts.map(p => JSON.parse(p)).forEach(m => this.#receive(m));
    });
  }

  #receive(message) {
    const waiting = this.#waiting.get(message.id);
    if (!waiting) { for (const listener of this.#listeners) listener(message); return; }
    this.#waiting.delete(message.id);
    if (message.error) waiting.reject(new Error(message.error.message)); else waiting.resolve(message.result);
  }

  send(method, params = {}, sessionId = undefined) {
    const id = ++this.#next;
    this.#child.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
    return new Promise((resolve, reject) => this.#waiting.set(id, { resolve, reject }));
  }

  listen(listener) { this.#listeners.add(listener); return () => this.#listeners.delete(listener); }

  async close() {
    const gone = new Promise(resolve => this.#child.on("exit", resolve));
    this.#child.kill();
    await gone;
    fs.rmSync(this.#profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

let shared = null;
export const closeBrowser = async () => { await shared?.close(); shared = null; };

/** One tab. */
class Page {
  /** Faults in the page's own script, and dialogs, which hostile text would open. */
  faults = [];

  static async attach(chrome, targetId) {
    const page = new Page();
    page.id = targetId;
    page.chrome = chrome;
    page.session = (await chrome.send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
    chrome.listen(({ sessionId, method, params }) => {
      if (sessionId !== page.session) return;
      if (method === "Runtime.exceptionThrown") page.faults.push(params.exceptionDetails.exception?.description ?? params.exceptionDetails.text);
      if (method === "Page.javascriptDialogOpening") { page.faults.push(`dialog: ${params.message}`); page.send("Page.handleJavaScriptDialog", { accept: true }); }
    });
    await Promise.all([page.send("Runtime.enable"), page.send("Page.enable")]);
    return page;
  }

  send(method, params) { return this.chrome.send(method, params, this.session); }

  /** Runs a function in the page. It cannot use anything from the test except its arguments. */
  async run(code, ...args) {
    const { result, exceptionDetails } = await this.send("Runtime.evaluate", { expression: `(${code})(...${JSON.stringify(args)})`, awaitPromise: true, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  }

  wait(what, code, ...args) { return until(what, () => this.run(code, ...args)); }

  /** Loads the page again. While the browser goes to the new page, the old one can still answer, and then nothing does. */
  async reload() {
    await this.run(() => { window.isOld = true; });
    await this.send("Page.reload");
    await until("the page to load again", () => this.run(() => !window.isOld).catch(() => false));
    await this.loaded();
  }

  size(width, height) { return this.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false }); }

  /** Goes to a page of the workbench, and waits until it shows what it loaded. */
  async go(hash) {
    await this.run(h => { location.hash = h; }, hash);
    await this.loaded();
  }

  async loaded() {
    const hash = await this.run(() => location.hash);
    try { return await this.wait(`${hash} to load`, () => document.querySelector("main h1") && !document.querySelector("main .ghost, main [aria-busy=true]")); }
    catch (error) { throw new Error(`${error.message} It shows: ${(await this.text("main"))?.slice(0, 300) || "nothing"}`); }
  }

  text(selector) { return this.run(s => document.querySelector(s)?.innerText ?? null, selector); }

  async click(name) {
    await this.wait(`the button '${name}'`, n => [...document.querySelectorAll("button")].some(b => b.textContent.trim() === n && !b.disabled), name);
    await this.run(n => [...document.querySelectorAll("button")].find(b => b.textContent.trim() === n).click(), name);
  }

  enabled(name) { return this.run(n => { const b = [...document.querySelectorAll("button")].find(b => b.textContent.trim() === n); return !!b && !b.disabled; }, name); }

  /** Fills in a field by its label, or the query editor when there is no label. */
  fill(label, value) {
    return this.run((l, v) => {
      const field = l ? [...document.querySelectorAll("main label")].find(x => x.firstChild.textContent === l).querySelector("input, textarea, select") : document.querySelector(".editor textarea");
      field.value = v;
      for (const type of ["input", "change"]) field.dispatchEvent(new Event(type, { bubbles: true }));
    }, label, value);
  }

  value(label) {
    return this.run(l => (l ? [...document.querySelectorAll("main label")].find(x => x.firstChild.textContent === l)?.querySelector("input, textarea, select") : document.querySelector(".editor textarea"))?.value ?? null, label);
  }

  /** True when the browser would ask before it closes this tab. */
  asksBeforeClosing() { return this.run(() => !window.dispatchEvent(new Event("beforeunload", { cancelable: true }))); }
}

/**
 * Starts everything for one test, and stops it again afterwards.
 * @param person True to be signed in as alex@example.com. Otherwise the program signs in as an app.
 */
export async function workbench(t, { person = false } = {}) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "swb-page-"));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }));
  fs.writeFileSync(path.join(folder, "sentinel-workbench.yaml"), "tenantId: contoso.example\nworkspace: { subscriptionId: sub, resourceGroup: rg, name: ws }\n");

  const home = path.join(folder, ".home");
  if (person) {
    fs.mkdirSync(home);
    fs.writeFileSync(path.join(home, "session.json"), JSON.stringify({ tenantId: "contoso.example", clientId: "demo", refreshToken: "demo" }));
  }

  const tenant = await start("dotnet", [built("tests/SentinelWorkbench.MockTenant", "SentinelWorkbench.MockTenant.dll"), "0"]);
  t.after(tenant.stop);
  const [program, ...before] = process.env.WORKBENCH ? [path.resolve(process.env.WORKBENCH)] : ["dotnet", built("src/SentinelWorkbench.Cli", "sentinel-workbench.dll")];
  const server = await start(program, [...before, "serve", "--port", "0"], {
    cwd: folder,
    env: { ...process.env, SENTINEL_WORKBENCH_TEST_ENDPOINT: tenant.url, SENTINEL_WORKBENCH_HOME: home, SENTINEL_WORKBENCH_AUTH: person ? "browser" : "client-secret", AZURE_CLIENT_ID: "demo", AZURE_CLIENT_SECRET: "demo" },
  });
  t.after(server.stop);

  const chrome = shared ??= new Chrome();
  const { browserContextId } = await chrome.send("Target.createBrowserContext");
  t.after(() => chrome.send("Target.disposeBrowserContext", { browserContextId }));
  const open = async url => Page.attach(chrome, (await chrome.send("Target.createTarget", { url, browserContextId })).targetId);

  /** Tabs the page itself, or the person using it, opened. */
  const others = async known => (await chrome.send("Target.getTargets")).targetInfos.filter(i => i.type === "page" && i.browserContextId === browserContextId && !known.includes(i.targetId));

  const page = await open(server.url);
  await page.size(1440, 900);
  await page.loaded();
  return {
    page,
    /** Opens an address in a tab that knows nothing of the first one. */
    newTab: hash => open(new URL("/" + hash, server.url).href),
    adopt: async known => Page.attach(chrome, (await until("a new tab", async () => (await others(known))[0])).targetId),
    /** What someone else does in the portal at the same time. */
    async rule(id, change) {
      const address = `${tenant.url}/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws/providers/Microsoft.SecurityInsights/alertRules/${id}?api-version=2025-09-01`;
      const headers = { Authorization: "Bearer test", "Content-Type": "application/json" };
      const rule = await (await fetch(address, { headers })).json();
      if (!change) return rule.properties;
      Object.assign(rule.properties, change);
      const answer = await fetch(address, { method: "PUT", headers, body: JSON.stringify(rule) });
      if (!answer.ok) throw new Error(`The mock tenant refused the change: HTTP ${answer.status}`);
      return rule.properties;
    },
  };
}
