#!/usr/bin/env node
// End-to-end test of the browser extension (design.md §15): a headless browser with a
// throwaway profile loads the test build of the extension, which talks to the real
// rootvault-native-host, which talks to a test "app" (core example browser_test_server)
// holding a test vault. Local test pages stand in for websites.
//
//   node tools/browser-test/run.mjs [chromium|firefox|zen|edge|all]   (default: all)
//     ROOTVAULT_TEST_CHROMIUM, _FIREFOX, _ZEN and _EDGE name the programs to use, for
//     example Chrome for Testing. "all" skips Zen when its variable is not set.
//   node tools/browser-test/run.mjs desktop [firefox|chromium|edge]
//
// `desktop` runs the real desktop app (debug build) in a hidden KWin (tools/gui-test)
// with a demo vault and a fake HOME, so the host manifest it writes lands in the
// temporary directory; Chromium then uses that manifest. The app's in-app script allows
// the pairing and later locks the app.
//
// On Windows `desktop` runs the finished app of windows/build.ps1 -Checks (or the one in
// ROOTVAULT_TEST_APP) with a made-up vault, worked by windows/browser-app.ps1; leave mouse and
// keyboard alone. The part with the clipboard is left out when something is in it, unless that is
// exactly ROOTVAULT_TEST_CLIPBOARD. ROOTVAULT_TEST_SHOTS names a folder for pictures.
// ROOTVAULT_TEST_VISIBLE=1 shows the browser, to see whether its "Unlock" brings the app to the front.
//
// Nothing outside a new temporary directory is touched: the browser profile, the
// Rootvault home, the native host manifest (and, for Firefox-based browsers, HOME) all
// live there, and it is removed at the end (ROOTVAULT_TEST_KEEP=1 keeps it).
//
// On Windows the browsers find the host through the registry, so there the test installs a
// copy of the host with its own `--install`, and windows.mjs puts the registration of this
// user back at the end. "all" runs the browsers it finds. It also tests what depends on the
// system there: a restarted app, "Start Rootvault", and that no host process is left.

import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { copyFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync, openSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";
import { HOST_FILE, PROFILE, WINDOWS, forgetProfile, guardRegistration, installed, isRunning, killTree, processesOf } from "./windows.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const HOST_NAME = "io.github.rootvaultapp.rootvault";
const FIREFOX_ID = "rootvault@rootvaultapp.github.io";
const CHROMIUM_ID = "gdoefenklgcpeddemhaknmaimgfbdddl";
const FIXED_UUID = "5d1f4c2a-8e0b-4b8e-9c55-7a1d2f3e4b6c";
const EXE = WINDOWS ? ".exe" : "";
/** The browsers' registry keys that `rootvault-native-host --install` writes on Windows. */
const HOST_KEYS = ["Mozilla", "Google\\Chrome", "Chromium", "Microsoft\\Edge"].map((b) => `HKCU\\Software\\${b}\\NativeMessagingHosts`);

/** `desktop` on Windows with ROOTVAULT_TEST_VISIBLE=1: a browser with windows, to see who comes to the front. */
const VISIBLE = WINDOWS && process.env.ROOTVAULT_TEST_VISIBLE === "1";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
function check(cond, what) {
  console.log(`${cond ? "  ok  " : "  FAIL"} ${what}`);
  if (!cond) failures++;
}

async function until(f, what, ms = 15000) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    try {
      last = await f();
      if (last) return last;
    } catch (e) {
      last = e;
    }
    await sleep(200);
  }
  throw new Error(`timed out waiting for ${what} (last: ${last instanceof Error ? last.message : JSON.stringify(last)})`);
}

/** The program of a browser: from its variable, else the usual one (null: not found). */
function program(name) {
  const chosen = process.env[`ROOTVAULT_TEST_${name.toUpperCase()}`];
  if (chosen) return chosen;
  if (WINDOWS) return installed(name);
  return { chromium: "chromium", firefox: "firefox", zen: "zen-browser", edge: "microsoft-edge" }[name];
}

// ---------------------------------------------------------------- build

/** Cargo's folder for debug builds; `target/` unless the user's configuration moves it. */
let built;

function buildAll() {
  console.log("building extension (test build), native host, test server…");
  const { target_directory } = JSON.parse(execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps"], { cwd: ROOT, encoding: "utf8", maxBuffer: 1 << 26, stdio: ["ignore", "pipe", "inherit"] }));
  built = join(target_directory, "debug");
  execFileSync(process.execPath, ["build.mjs", "--test"], { cwd: join(ROOT, "browser"), stdio: "inherit" });
  execFileSync("cargo", ["build", "-q", "-p", "rootvault-native-host", "--bin", "rootvault-native-host", "-p", "rootvault-core", "--example", "browser_test_server"], { cwd: ROOT, stdio: "inherit" });
}

// ---------------------------------------------------------------- test web pages

const LOGIN = `<!doctype html><title>Login</title><h1>Log in</h1>
<form method="post" action="/welcome"><input name="user" autocomplete="username" placeholder="User">
<input name="pass" type="password" autocomplete="current-password" placeholder="Password">
<button id="go">Log in</button></form>`;

function pages() {
  const server = createServer((req, res) => {
    const port = server.address().port;
    const html = (b) => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(b);
    };
    const path = req.url.split("?")[0];
    if (path === "/login") return html(LOGIN);
    if (path === "/welcome") return req.resume().on("end", () => html("<!doctype html><title>Welcome</title><h1>Welcome</h1>"));
    if (path === "/signup") return html(`<!doctype html><title>Sign up</title><form method="post" action="/welcome"><input name="user" autocomplete="username"><input type="password" name="new" autocomplete="new-password"><input type="password" name="again" autocomplete="new-password"><button>Sign up</button></form>`);
    // A strict policy must not take the menu's style, and a modal dialog must not block it.
    if (path === "/strict") {
      res.setHeader("content-security-policy", "default-src 'none'; form-action 'self'");
      return html(LOGIN);
    }
    if (path === "/dialog") return html(`<!doctype html><title>Dialog</title><button>Behind</button><dialog>${LOGIN.slice(LOGIN.indexOf("<form"))}</dialog><script>document.querySelector("dialog").showModal()</script>`);
    if (path === "/newsletter") return html(`<!doctype html><title>News</title><form method="post" action="/welcome"><input name="email" type="email" placeholder="Your email"><button>Subscribe</button></form>`);
    if (path === "/otp") return html(`<!doctype html><title>Code</title><input id="code" autocomplete="one-time-code" inputmode="numeric">`);
    if (path === "/frame-other") return html(`<!doctype html><title>Frame</title><p>embedded</p><iframe src="http://localhost:${port}/login" width="600" height="300"></iframe>`);
    if (path === "/frame-same") return html(`<!doctype html><title>Frame</title><p>embedded</p><iframe src="/login" width="600" height="300"></iframe>`);
    res.writeHead(404).end();
  });
  return new Promise((r) => server.listen(0, "127.0.0.1", () => r(server)));
}

// ---------------------------------------------------------------- the test "app"

class App {
  constructor(home, port) {
    this.lines = [];
    this.waiters = [];
    const bin = join(built, `examples/browser_test_server${EXE}`);
    this.proc = spawn(bin, [String(port)], { env: { ...process.env, ROOTVAULT_HOME: home }, stdio: ["pipe", "pipe", "inherit"] });
    createInterface({ input: this.proc.stdout }).on("line", (l) => {
      const v = JSON.parse(l);
      this.lines.push(v);
      this.waiters = this.waiters.filter((w) => !w(v));
    });
  }
  next(pred, what, ms = 15000) {
    const found = this.lines.find(pred);
    if (found) {
      this.lines.splice(this.lines.indexOf(found), 1);
      return Promise.resolve(found);
    }
    return new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(`app did not report ${what}`)), ms);
      this.waiters.push((v) => {
        if (!pred(v)) return false;
        clearTimeout(t);
        this.lines.splice(this.lines.indexOf(v), 1);
        res(v);
        return true;
      });
    });
  }
  send(cmd) {
    this.proc.stdin.write(cmd + "\n");
  }
  async dump() {
    this.send("dump");
    return (await this.next((v) => v.dump, "dump")).dump;
  }
  /** End it by closing its input, so it removes its socket on the way out. */
  async stop() {
    this.proc.stdin.end();
    await Promise.race([new Promise((r) => this.proc.once("exit", r)), sleep(3000)]);
    this.proc.kill();
  }
}

// ---------------------------------------------------------------- drivers

/** Windows: the browser processes still to end, also when the test is interrupted. */
const started = new Set();
/** A process that ended is forgotten at once: Windows may give its number to another one. */
function track(proc) {
  started.add(proc.pid);
  proc.on("exit", () => started.delete(proc.pid));
}
/** Windows: the folder with the installed host and the app that the host starts. */
let programs = null;
function endPrograms() {
  if (programs) for (const p of ["rootvault-windows.exe", "rootvault-native-host.exe"]) processesOf(join(programs, p)).forEach(killTree);
  programs = null;
}

/**
 * Close a browser on Windows as a user does. Ending its process, as on Linux, is no request
 * there but a kill, which would leave Firefox's own child processes running.
 */
async function endBrowser(browser, close, pid) {
  await Promise.race([browser.cmd(close).catch(() => {}), sleep(5000)]);
  const closed = await until(() => !isRunning(pid), "the browser to close", 15000).catch(() => false);
  check(closed, "the browser closes");
  if (!closed) killTree(pid);
  started.delete(pid);
}

/** Chromium over the DevTools protocol. */
class Cdp {
  static async launch(tmp, env, binary, profile = join(tmp, "chromium")) {
    if (WINDOWS) return Cdp.launchWithPipe(env, binary, profile);
    if (!existsSync(join(profile, "NativeMessagingHosts", `${HOST_NAME}.json`))) {
      mkdirSync(join(profile, "NativeMessagingHosts"), { recursive: true });
      writeFileSync(
        join(profile, "NativeMessagingHosts", `${HOST_NAME}.json`),
        JSON.stringify({ name: HOST_NAME, description: "test", path: join(built, "rootvault-native-host"), type: "stdio", allowed_origins: [`chrome-extension://${CHROMIUM_ID}/`] }),
      );
    }
    const ext = join(ROOT, "browser/dist-test/chromium");
    const proc = spawn(
      binary,
      ["--headless=new", `--user-data-dir=${profile}`, "--remote-debugging-port=0", `--load-extension=${ext}`, `--disable-extensions-except=${ext}`, "--no-first-run", "--no-default-browser-check", "--disable-gpu", "about:blank"],
      { env, stdio: ["ignore", "ignore", "pipe"] },
    );
    const ws = await new Promise((res, rej) => {
      let err = "";
      proc.stderr.on("data", (d) => {
        err += d;
        const m = err.match(/DevTools listening on (ws:\/\/\S+)/);
        if (m) res(m[1]);
      });
      proc.on("exit", () => rej(new Error("chromium exited: " + err.slice(-500))));
    });
    const socket = new WebSocket(ws);
    const d = new Cdp(proc, (text) => socket.send(text));
    socket.addEventListener("message", (e) => d.receive(e.data));
    await new Promise((r) => socket.addEventListener("open", r));
    await d.extensionLoaded();
    return d;
  }
  /**
   * Google's and Microsoft's own builds ignore --load-extension (Chrome since 137). The
   * DevTools protocol can load an extension instead, but only over a pipe.
   */
  static async launchWithPipe(env, binary, profile) {
    const proc = spawn(
      binary,
      [
        ...(VISIBLE ? [] : ["--headless=new"]), `--user-data-dir=${profile}`, `--profile-directory=${PROFILE}`, "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
        "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-sync",
        // No sign-in with the Windows account (Edge), no search for devices in the network,
        // about which the Windows firewall would ask.
        "--disable-features=msImplicitSignin,MediaRouter,DialMediaRouteProvider", "about:blank",
      ],
      { env, stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] },
    );
    track(proc);
    const [, , , input, output] = proc.stdio;
    // Writing to a browser that ended: the pending command reports it.
    input.on("error", () => {});
    const d = new Cdp(proc, (text) => input.write(text + "\0"));
    let rest = "";
    output.setEncoding("utf8");
    output.on("data", (data) => {
      const messages = (rest + data).split("\0");
      rest = messages.pop();
      for (const m of messages) d.receive(m);
    });
    proc.on("error", (e) => d.fail(e));
    proc.on("exit", (code) => d.fail(new Error(`${binary} ended (${code})`)));
    const { id } = await d.cmd("Extensions.loadUnpacked", { path: join(ROOT, "browser/dist-test/chromium") });
    if (id !== CHROMIUM_ID) throw new Error(`the extension has the id ${id}`);
    await d.extensionLoaded();
    return d;
  }
  constructor(proc, send) {
    this.proc = proc;
    this.send = send;
    this.id = 0;
    this.pending = new Map();
    this.extBase = `chrome-extension://${CHROMIUM_ID}/`;
  }
  /** The extension's worker has to be up before its pages answer. */
  async extensionLoaded() {
    await until(async () => (await this.cmd("Target.getTargets")).targetInfos.some((t) => t.url.startsWith(this.extBase)), "the extension to load");
  }
  receive(text) {
    const m = JSON.parse(text);
    const p = this.pending.get(m.id);
    if (p) {
      this.pending.delete(m.id);
      m.error ? p.rej(new Error(m.error.message)) : p.res(m.result);
    }
  }
  /** The browser is gone: nothing answers the commands under way. */
  fail(error) {
    for (const p of this.pending.values()) p.rej(error);
    this.pending.clear();
  }
  cmd(method, params = {}, sessionId) {
    const id = ++this.id;
    return new Promise((res, rej) => {
      this.pending.set(id, { res, rej });
      this.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }
  async open(url) {
    const { targetId } = await this.cmd("Target.createTarget", { url });
    const { sessionId } = await this.cmd("Target.attachToTarget", { targetId, flatten: true });
    // A new tab first holds an empty page, which is "complete" too.
    await until(() => this.evalIn({ sessionId }, `location.href !== "about:blank" && document.readyState === "complete"`), `${url} to load`);
    return { sessionId, targetId };
  }
  async evalIn(h, expression) {
    const r = await this.cmd("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, h.sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  }
  async click(h, x, y) {
    await this.cmd("Page.bringToFront", {}, h.sessionId);
    for (const type of ["mousePressed", "mouseReleased"]) await this.cmd("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 }, h.sessionId);
  }
  async key(h, key) {
    const code = { Tab: 9, Enter: 13, Escape: 27, ArrowUp: 38, ArrowDown: 40 }[key];
    for (const type of ["keyDown", "keyUp"]) await this.cmd("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode: code, ...(key === "Enter" && type === "keyDown" ? { text: "\r" } : {}) }, h.sessionId);
  }
  /** A picture of the page as PNG. */
  async shot(h) {
    return (await this.cmd("Page.captureScreenshot", {}, h.sessionId)).data;
  }
  async close(h) {
    await this.cmd("Target.closeTarget", { targetId: h.targetId }).catch(() => {});
  }
  async quit() {
    if (WINDOWS) return endBrowser(this, "Browser.close", this.proc.pid);
    this.proc.kill();
  }
}

/** Firefox (and Firefox-based browsers) over WebDriver BiDi. */
class Bidi {
  static async launch(tmp, env, binary) {
    const fakeHome = join(tmp, "home-dir");
    const profile = join(tmp, "firefox-profile");
    mkdirSync(profile, { recursive: true });
    writeFileSync(
      join(profile, "user.js"),
      [
        `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ [FIREFOX_ID]: FIXED_UUID }))});`,
        `user_pref("browser.shell.checkDefaultBrowser", false);`,
        `user_pref("datareporting.policy.dataSubmissionEnabled", false);`,
        `user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);`,
        `user_pref("browser.startup.homepage_override.mstone", "ignore");`,
        // Windows: a new profile may add Firefox to the programs started at login and to the
        // Start menu.
        `user_pref("browser.startup.windowsLaunchOnLogin.enabled", false);`,
        `user_pref("browser.startup.windowsLaunchOnLogin.alreadyApplied", true);`,
        `user_pref("browser.privacySegmentation.createdShortcut", true);`,
        `user_pref("browser.shell.customIcon.perUserStartMenuShortcutCreated", true);`,
      ].join("\n"),
    );
    // Firefox and Zen read ~/.mozilla/native-messaging-hosts (on Windows the registry).
    const manifest = () => JSON.stringify({ name: HOST_NAME, description: "test", path: join(built, "rootvault-native-host"), type: "stdio", allowed_extensions: [FIREFOX_ID] });
    // ROOTVAULT_TEST_MANIFEST_DIRS (comma-separated) checks which folder a browser reads.
    const dirs = WINDOWS ? [] : process.env.ROOTVAULT_TEST_MANIFEST_DIRS?.split(",") ?? [".mozilla/native-messaging-hosts"];
    for (const dir of dirs) {
      mkdirSync(join(fakeHome, dir), { recursive: true });
      writeFileSync(join(fakeHome, dir, `${HOST_NAME}.json`), manifest());
    }
    const proc = spawn(binary, [...(VISIBLE ? [] : ["--headless"]), "--no-remote", "--remote-debugging-port", "0", "--profile", profile, "about:blank"], {
      // System access: BiDi may then run scripts in the extension's own pages (throwaway profile only).
      env: { ...env, ...(WINDOWS ? {} : { HOME: fakeHome }), ...(VISIBLE ? {} : { MOZ_HEADLESS: "1" }), MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (WINDOWS) track(proc);
    const url = await new Promise((res, rej) => {
      let out = "";
      const on = (d) => {
        out += d;
        const m = out.match(/WebDriver BiDi listening on (ws:\/\/\S+)/);
        if (m) res(m[1]);
      };
      proc.stdout.on("data", on);
      proc.stderr.on("data", on);
      proc.on("exit", () => rej(new Error(`${binary} exited: ${out.slice(-800)}`)));
    });
    const d = new Bidi(proc, new WebSocket(`${url}/session`));
    await new Promise((r) => d.ws.addEventListener("open", r));
    const { capabilities } = await d.cmd("session.new", { capabilities: {} });
    // On Windows the program that was started may be a launcher that starts the browser.
    d.pid = capabilities["moz:processID"] ?? proc.pid;
    if (WINDOWS) started.add(d.pid);
    await d.cmd("webExtension.install", { extensionData: { type: "path", path: join(ROOT, "browser/dist-test/firefox") } });
    d.extBase = `moz-extension://${FIXED_UUID}/`;
    return d;
  }
  constructor(proc, ws) {
    this.proc = proc;
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(e.data);
      const p = this.pending.get(m.id);
      if (p) {
        this.pending.delete(m.id);
        m.type === "error" ? p.rej(new Error(`${m.error}: ${m.message}`)) : p.res(m.result);
      }
    });
  }
  cmd(method, params = {}) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((res, rej) => this.pending.set(id, { res, rej }));
  }
  async open(url) {
    if (url.startsWith(this.extBase)) return this.openExtensionPage(url);
    const { context } = await this.cmd("browsingContext.create", { type: "tab" });
    await this.cmd("browsingContext.navigate", { context, url, wait: "complete" });
    return { context };
  }
  /** BiDi may not navigate to extension pages: the extension's own page opens them. */
  async openExtensionPage(url) {
    const find = async (u) => {
      const { contexts } = await this.cmd("browsingContext.getTree", {});
      return contexts.find((c) => c.url === u && !this.used?.has(c.context));
    };
    this.used ??= new Set();
    if (!this.helper) {
      // The test build opens options.html?test when it is installed.
      const c = await until(() => find(`${this.extBase}options.html?test`), "the extension's own page");
      this.helper = { context: c.context };
      this.used.add(c.context);
      if (url === `${this.extBase}options.html`) return this.helper;
    }
    await this.evalIn(this.helper, `chrome.tabs.create({ url: ${JSON.stringify(url)} }).then(() => true)`);
    const c = await until(() => find(url), `${url} to open`);
    this.used.add(c.context);
    const h = { context: c.context };
    await until(async () => (await this.evalIn(h, "document.readyState")) === "complete", `${url} to load`);
    return h;
  }
  async evalIn(h, expression) {
    const r = await this.cmd("script.evaluate", { expression, target: { context: h.context }, awaitPromise: true, serializationOptions: { maxObjectDepth: 4 } });
    if (r.type === "exception") throw new Error(r.exceptionDetails.text);
    return fromRemote(r.result);
  }
  async click(h, x, y) {
    await this.cmd("browsingContext.activate", { context: h.context });
    await this.cmd("input.performActions", {
      context: h.context,
      actions: [{ type: "pointer", id: "mouse", parameters: { pointerType: "mouse" }, actions: [{ type: "pointerMove", x: Math.round(x), y: Math.round(y) }, { type: "pointerDown", button: 0 }, { type: "pointerUp", button: 0 }] }],
    });
  }
  async key(h, key) {
    const value = { Tab: "\uE004", Enter: "\uE007", Escape: "\uE00C", ArrowUp: "\uE013", ArrowDown: "\uE015" }[key];
    await this.cmd("input.performActions", { context: h.context, actions: [{ type: "key", id: "keyboard", actions: [{ type: "keyDown", value }, { type: "keyUp", value }] }] });
  }
  /** A picture of the page as PNG. */
  async shot(h) {
    return (await this.cmd("browsingContext.captureScreenshot", { context: h.context })).data;
  }
  async close(h) {
    if (h === this.helper) return;
    await this.cmd("browsingContext.close", { context: h.context }).catch(() => {});
  }
  async quit() {
    if (WINDOWS) return endBrowser(this, "browser.close", this.pid);
    this.proc.kill();
  }
}

function fromRemote(v) {
  if (!v) return undefined;
  switch (v.type) {
    case "undefined":
    case "null":
      return null;
    case "string":
    case "number":
    case "boolean":
      return v.value;
    case "array":
      return (v.value ?? []).map(fromRemote);
    case "object":
      return Object.fromEntries((v.value ?? []).map(([k, x]) => [typeof k === "string" ? k : fromRemote(k), fromRemote(x)]));
    default:
      return v.value;
  }
}

// ---------------------------------------------------------------- the scenario

const text = (b, h) => b.evalIn(h, "document.body.innerText");
const clickText = (b, h, label) =>
  b.evalIn(h, `(() => { const b = [...document.querySelectorAll("button")].find(b => b.textContent.trim() === ${JSON.stringify(label)}); if (!b) return false; b.click(); return true; })()`);

async function popupFor(b, helper, url) {
  const tabId = await until(() => b.evalIn(helper, `chrome.tabs.query({}).then(t => t.find(x => x.url === ${JSON.stringify(url)})?.id ?? null)`), `a tab with ${url}`);
  return b.open(`${b.extBase}popup.html?tab=${tabId}`);
}

async function scenario(b, app, web) {
  const helper = await b.open(`${b.extBase}options.html`);

  // Pairing: refused once, then allowed.
  const loginUrl = `${web}/login`;
  const login = await b.open(loginUrl);
  let popup = await popupFor(b, helper, loginUrl);
  await until(async () => (await text(b, popup)).includes("Pair this browser"), "the pairing screen");
  app.send("deny");
  await clickText(b, popup, "Pair");
  const denied = await app.next((v) => v.pair, "a pairing request");
  check(/^[A-Z]{5}-[A-Z]{5}-[A-Z]{5}$/.test(denied.pair) && denied.emojis?.length === 9 && denied.allowed === false, "the app is asked with the emoji grid and letters");
  await until(async () => (await text(b, popup)).includes("not allowed"), "the refusal");
  check(true, "a refused pairing says so");
  app.send("allow");
  await clickText(b, popup, "Pair");
  const asked = await app.next((v) => v.pair, "a pairing request");
  check(asked.allowed, "pairing allowed in the app");
  await until(async () => (await text(b, popup)).includes("Test vault"), "the vault screen");
  // The list comes after the rest of the screen.
  const shown = await until(async () => [await text(b, popup)].find((t) => t.includes("Test Login")), "the list");
  check(shown.includes("Test Login") && !shown.includes("Other Site"), "matches list only the login for this site");

  // Fill.
  await clickText(b, popup, "Fill");
  const code = await app.next((v) => v.copy !== undefined, "the one-time code copy");
  check(/^\d{6}$/.test(code.copy), "filling copies the one-time code");
  const values = await until(async () => {
    const v = await b.evalIn(login, `[document.querySelector("[name=user]").value, document.querySelector("[name=pass]").value]`);
    return v[1] ? v : null;
  }, "filled fields");
  check(values[0] === "alice" && values[1] === "correct horse", "user name and password filled");
  await b.close(popup);

  // A login for another site asks first and fills nothing.
  await b.evalIn(login, `document.querySelector("[name=pass]").value = ""`);
  popup = await popupFor(b, helper, loginUrl);
  await until(async () => (await text(b, popup)).includes("Test Login"), "the list");
  await b.evalIn(popup, `(() => { const s = document.querySelector("input[type=search]"); s.value = "other"; s.dispatchEvent(new Event("input")); })()`);
  await until(async () => (await text(b, popup)).includes("Other Site"), "search results");
  await clickText(b, popup, "Fill");
  await until(async () => (await text(b, popup)).includes("This login is for other.example.com"), "the question");
  check((await b.evalIn(login, `document.querySelector("[name=pass]").value`)) === "", "nothing filled before the answer");

  // Copy through the app.
  await b.evalIn(popup, `(() => { const s = document.querySelector("input[type=search]"); s.value = ""; s.dispatchEvent(new Event("input")); })()`);
  await until(async () => {
    const t = await text(b, popup);
    return !t.includes("Other Site") && t.includes("Test Login");
  }, "the matches again");
  check(await clickText(b, popup, "Copy password"), "the copy menu entry is there");
  check((await app.next((v) => v.copy !== undefined, "a copy")).copy === "correct horse", "copy goes through the app");
  await b.close(popup);

  // One-time code field.
  const otpUrl = `${web}/otp`;
  const otp = await b.open(otpUrl);
  popup = await popupFor(b, helper, otpUrl);
  await until(async () => (await text(b, popup)).includes("Test Login"), "the list");
  await clickText(b, popup, "Fill one-time code");
  const otpValue = await until(() => b.evalIn(otp, `document.getElementById("code").value || null`), "the code");
  check(/^\d{6}$/.test(otpValue), "one-time code filled");
  await b.close(popup);
  await b.close(otp);

  // A sign-up form gets a new password from the app, in both fields.
  const signupUrl = `${web}/signup`;
  const signup = await b.open(signupUrl);
  popup = await popupFor(b, helper, signupUrl);
  await until(async () => (await text(b, popup)).includes("Generate a password"), "the generate button");
  await clickText(b, popup, "Generate a password for this page");
  const generated = await until(async () => {
    const v = await b.evalIn(signup, `[document.querySelector("[name=new]").value, document.querySelector("[name=again]").value]`);
    return v[0] ? v : null;
  }, "the new password");
  check(generated[0].length === 20 && generated[0] === generated[1], "a generated password fills the new password and its repeat");
  await app.next((v) => v.changed, "the generator history entry");
  check(true, "the app keeps it in the generator history");
  await b.close(popup);
  await b.close(signup);

  // Frames: one of the same site is filled, one of another site is not.
  for (const [path, want] of [["/frame-same", true], ["/frame-other", false]]) {
    const url = `${web}${path}`;
    const page = await b.open(url);
    await sleep(300);
    popup = await popupFor(b, helper, url);
    await until(async () => (await text(b, popup)).includes("Test Login"), "the list");
    await clickText(b, popup, "Fill");
    if (want) {
      await until(async () => (await text(b, popup).catch(() => "closed")).match(/Filled|closed/), "the fill");
      check(true, "a login frame of the same site is filled");
    } else {
      await until(async () => (await text(b, popup)).includes("No login form found"), "the message");
      check(true, "a login frame of another site is not filled");
    }
    await b.close(popup);
    await b.close(page);
  }

  // Locking.
  popup = await popupFor(b, helper, loginUrl);
  await until(async () => (await text(b, popup)).includes("Test Login"), "the list");
  app.send("lock");
  await until(async () => (await text(b, popup)).includes("Rootvault is locked"), "the locked screen");
  check(true, "the popup follows the app's lock");
  await clickText(b, popup, "Unlock");
  await app.next((v) => v.unlock, "the unlock request");
  check(true, "Unlock brings up the app");
  app.send("unlock");
  await until(async () => (await text(b, popup)).includes("Test Login"), "the list after unlocking");
  check(true, "the popup follows the app's unlock");
  await b.close(popup);

  // Saving a new login and updating a password.
  const on = await b.evalIn(helper, `chrome.runtime.sendMessage({ op: "set_save_enabled", on: true }).then(a => a.ok && a.value)`);
  check(on === true, "saving switched on");
  const saveCase = async (user, pass, label) => {
    const page = await b.open(loginUrl);
    await b.evalIn(page, `document.querySelector("[name=user]").value = ${JSON.stringify(user)}; document.querySelector("[name=pass]").value = ${JSON.stringify(pass)}`);
    const r = await b.evalIn(page, `(() => { const r = document.getElementById("go").getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
    await b.click(page, r[0], r[1]);
    const pos = await until(
      () =>
        b.evalIn(page, `(() => { if (!location.pathname.startsWith("/welcome")) return null; const host = [...document.querySelectorAll("body > div")].find(d => d.shadowRoot); const btn = host && [...host.shadowRoot.querySelectorAll("button")].find(x => x.textContent === ${JSON.stringify(label)}); if (!btn) return null; const r = btn.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2, host.shadowRoot.textContent]; })()`),
      `the "${label}" bar`,
    );
    await b.click(page, pos[0], pos[1]);
    await app.next((v) => v.changed, "the saved login");
    await b.close(page);
    return pos[2];
  };
  await saveCase("carol", "pw one", "Save");
  let logins = await app.dump();
  const carol = logins.find((l) => l.username === "carol");
  check(carol?.password === "pw one" && carol.url === web, "a new login is saved with the page's origin");
  const barText = await saveCase("alice", "new password", "Update");
  check(barText.includes("Test Login"), "the update bar names the login");
  logins = await app.dump();
  check(logins.find((l) => l.username === "alice")?.password === "new password", "the changed password is stored");
  await suggestScenario(b, app, web, helper);
  await b.close(login);
  await b.close(helper);
}

/** The menu at the login field. */
async function suggestScenario(b, app, web, helper) {
  const ask = (op) => b.evalIn(helper, `chrome.runtime.sendMessage(${JSON.stringify(op)}).then(a => a.ok && a.value)`);
  const menu = `[...document.querySelectorAll("div")].map(d => d.shadowRoot?.querySelector(".menu")).find(m => m)`;
  const shown = (page) => b.evalIn(page, `(() => { const m = ${menu}; return m ? [...m.children].map(c => c.textContent).join("|") : null; })()`);
  const at = (page, element) => b.evalIn(page, `(() => { const r = ${element}.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
  const clickOn = async (page, element) => b.click(page, ...(await at(page, element)));
  const row = (title) => `[...(${menu})?.querySelectorAll("button") ?? []].find(x => x.textContent.includes(${JSON.stringify(title)}))`;
  const typed = (page) => b.evalIn(page, `[document.querySelector("[name=user]").value, document.querySelector("[name=pass]").value]`);
  const filled = (page, what) => until(async () => [await typed(page)].find((v) => v[1]), what);
  const user = `document.querySelector("[name=user]")`;
  const appears = (page, what, text) => until(async () => [await shown(page)].find((t) => t?.includes(text)), what);

  let page = await b.open(`${web}/login`);
  await clickOn(page, user);
  await sleep(700);
  check((await shown(page)) === null, "without the setting a login field shows no menu");
  await b.close(page);
  check((await ask({ op: "set_suggest_enabled", on: true })) === true, "the menu switched on");

  page = await b.open(`${web}/login`);
  await b.evalIn(page, `${user}.focus()`);
  await sleep(700);
  check((await shown(page)) === null, "a page that sets the focus itself opens no menu");
  await clickOn(page, user);
  const text = await appears(page, "the menu", "Test Login");
  check(text.includes("alice") && !text.includes("Other Site"), "a click on the field shows the logins of this site only");
  check(await b.evalIn(page, `(() => { const m = ${menu}; return m.scrollHeight <= m.clientHeight; })()`), "two logins need no scroll bar");
  if (process.env.ROOTVAULT_TEST_SHOTS) {
    mkdirSync(process.env.ROOTVAULT_TEST_SHOTS, { recursive: true });
    writeFileSync(join(process.env.ROOTVAULT_TEST_SHOTS, `menu-${b instanceof Cdp ? "chromium" : "firefox"}.png`), Buffer.from(await b.shot(page), "base64"));
  }
  await b.evalIn(page, `${row("Test Login")}.click()`);
  await sleep(1000);
  check((await typed(page))[1] === "", "a click made by the page's script fills nothing");
  await clickOn(page, row("Test Login"));
  const values = await filled(page, "the filled fields");
  check(values.join() === "alice,new password", "a click of the user fills the login");
  await app.next((v) => v.copy !== undefined, "the one-time code copy");
  await until(async () => (await shown(page)) === null, "the menu to close");
  check(true, "the menu closes after it");
  await b.close(page);

  // Something of the page above the menu that lets clicks through.
  page = await b.open(`${web}/login`);
  await clickOn(page, user);
  await appears(page, "the menu", "Test Login");
  await b.evalIn(page, `(() => { const c = document.createElement("div"); c.popover = "manual"; c.textContent = "Win a prize"; c.style.cssText = "inset:0;margin:0;width:100%;height:100%;pointer-events:none;background:white"; document.body.append(c); c.showPopover(); })()`);
  await sleep(700);
  await clickOn(page, row("Test Login"));
  await appears(page, "the reason", "covers this menu");
  await sleep(500);
  check((await typed(page))[1] === "", "a covered menu fills nothing and says why");
  await b.close(page);

  // Only the keyboard.
  page = await b.open(`${web}/login`);
  await b.evalIn(page, `${user}.focus()`);
  await b.key(page, "ArrowDown");
  await appears(page, "the menu", "Test Login");
  await b.key(page, "Escape");
  await until(async () => (await shown(page)) === null, "the menu to close");
  await b.key(page, "Tab");
  await appears(page, "the menu at the next field", "Test Login");
  const picked = () => b.evalIn(page, `(${menu})?.querySelector(".picked")?.textContent ?? ""`);
  for (let i = 0; i < 5 && !(await picked()).includes("Test Login"); i++) await b.key(page, "ArrowDown");
  await sleep(600);
  await b.key(page, "Enter");
  await filled(page, "the fields filled with the keyboard");
  check(await b.evalIn(page, `location.pathname === "/login"`), "the keyboard opens the menu, picks and fills, without sending the form");
  await app.next((v) => v.copy !== undefined, "the one-time code copy");
  await b.close(page);

  for (const [path, what] of [["/strict", "a page with a strict content policy"], ["/dialog", "a login in a modal dialog"]]) {
    page = await b.open(`${web}${path}`);
    await clickOn(page, user);
    await appears(page, "the menu", "Test Login");
    check(await b.evalIn(page, `(() => { const s = getComputedStyle(${menu}); const f = ${user}.getBoundingClientRect(); return s.position === "fixed" && s.paddingTop === "4px" && Math.abs((${menu}).getBoundingClientRect().top - f.bottom) < 4; })()`), `${what}: the menu is at its place`);
    await sleep(600);
    await clickOn(page, row("Test Login"));
    await filled(page, "the filled fields");
    check(true, `${what}: it fills`);
    await app.next((v) => v.copy !== undefined, "the one-time code copy");
    await b.close(page);
  }

  for (const [path, field, what] of [["/newsletter", "[name=email]", "a field for a newsletter"], ["/signup", "[name=user]", "a sign-up form"]]) {
    page = await b.open(`${web}${path}`);
    await clickOn(page, `document.querySelector("${field}")`);
    await sleep(700);
    check((await shown(page)) === null, `${what} shows no menu`);
    await b.close(page);
  }

  // Locked.
  page = await b.open(`${web}/login`);
  await clickOn(page, user);
  await appears(page, "the menu", "Test Login");
  app.send("lock");
  await until(async () => (await shown(page)) === null, "the menu to close");
  check(true, "a lock closes the menu");
  await clickOn(page, user);
  const locked = await appears(page, "the menu of a locked app", "Unlock Rootvault");
  check(!locked.includes("alice"), "while locked it offers only to unlock");
  await sleep(600);
  await clickOn(page, row("Unlock Rootvault"));
  await app.next((v) => v.unlock, "the unlock request");
  check(true, "which brings up the app");
  app.send("unlock");
  await b.key(page, "Escape");
  await clickOn(page, user);
  await appears(page, "the menu after unlocking", "Test Login");
  check((await ask({ op: "set_suggest_enabled", on: false })) === false, "the menu switched off");
  await until(async () => (await shown(page)) === null, "the menu to close");
  await clickOn(page, user);
  await sleep(700);
  check((await shown(page)) === null, "and gone from open pages too");
  check((await ask({ op: "save_enabled" })) === true, "saving is still on");
  await b.close(page);
}

// ---------------------------------------------------------------- Windows

/** Install a copy of the host as a user would, and return its folder. */
function installHost(tmp, home) {
  const dir = join(tmp, "program");
  const host = join(dir, "rootvault-native-host.exe");
  mkdirSync(dir);
  programs = dir;
  copyFileSync(join(built, "rootvault-native-host.exe"), host);
  execFileSync(host, ["--install"], { env: { ...process.env, ROOTVAULT_HOME: home }, stdio: ["ignore", "ignore", "inherit"] });
  return dir;
}

function uninstallHost(dir, home) {
  const out = execFileSync(join(dir, "rootvault-native-host.exe"), ["--uninstall"], { env: { ...process.env, ROOTVAULT_HOME: home }, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  // Also shows when the host writes a key that this test does not save and restore.
  const want = HOST_KEYS.map((k) => `removed ${k}\\${HOST_NAME}`);
  check(out.trim().split(/\r?\n/).sort().join() === want.sort().join(), "the host removes its registration");
}

/** The app stops, comes back, and is started from the popup. Returns the last app's process. */
async function appScenario(b, app, restart, web, dir) {
  const helper = await b.open(`${b.extBase}options.html`);
  const loginUrl = `${web}/login`;
  const login = await b.open(loginUrl);
  const popup = await popupFor(b, helper, loginUrl);
  const shows = (what, ms) =>
    until(async () => (await text(b, popup)).includes(what), `"${what}"`, ms).catch(async (e) => {
      throw new Error(`${e.message}; the popup shows: ${JSON.stringify(await text(b, popup))}`);
    });
  await shows("Test vault");
  check(processesOf(join(dir, "rootvault-native-host.exe")).length === 1, "the browser runs one native host");
  await app.stop();
  await shows("Rootvault is closed");
  check(true, "the popup notices that the app ended");
  app = await restart();
  await b.evalIn(popup, "location.reload()");
  await shows("Test vault");
  check(true, "the browser stays paired when the app comes back");
  await app.stop();
  await shows("Rootvault is closed");

  await clickText(b, popup, "Start Rootvault");
  await shows("the Rootvault app for Windows is not installed");
  check(true, "Start Rootvault says that no desktop app is installed");
  const desktop = join(dir, "rootvault-windows.exe");
  copyFileSync(join(built, "examples", "browser_test_server.exe"), desktop);
  await clickText(b, popup, "Start Rootvault");
  await shows("Test vault", 30000);
  check(true, "Start Rootvault starts the desktop app next to the host");
  await b.close(login);
  return desktop;
}

/** After the browser closed: its host has to be gone and the app it started still there. */
async function leftovers(dir, desktop) {
  const host = join(dir, "rootvault-native-host.exe");
  const gone = await until(() => processesOf(host).length === 0, "the native host to end", 5000).catch(() => false);
  check(gone, "no native host is left after the browser closed");
  if (!desktop) return;
  await sleep(3000);
  check(processesOf(desktop).length === 1, "the app started from the popup outlives the browser");
}

// ---------------------------------------------------------------- the real desktop app

async function desktopScenario(b, web) {
  const helper = await b.open(`${b.extBase}options.html`);
  const loginUrl = `${web}/login`;
  const login = await b.open(loginUrl);
  let popup = await popupFor(b, helper, loginUrl);
  await until(async () => (await text(b, popup)).includes("Pair this browser"), "the pairing screen", 30000);
  // Not before the rig typed the unlock secret: its Enter would answer the pairing dialog.
  await sleep(6000);
  await clickText(b, popup, "Pair");
  await until(async () => (await text(b, popup)).includes("Personal"), "the vault screen (the app's script allows the pairing)", 40000).catch(async (e) => {
    throw new Error(`${e.message}; the popup shows: ${JSON.stringify(await text(b, popup))}`);
  });
  check(true, "paired with the desktop app");
  await b.evalIn(popup, `(() => { const s = document.querySelector("input[type=search]"); s.value = "mail"; s.dispatchEvent(new Event("input")); })()`);
  await until(async () => (await text(b, popup)).includes("Example <Mail> & Co"), "search results");
  check(true, "search finds a login of the demo vault, title shown as plain text");
  await clickText(b, popup, "Fill");
  await until(async () => (await text(b, popup)).includes("This login is for mail.example.org"), "the question");
  await clickText(b, popup, "Fill anyway");
  const values = await until(async () => {
    const v = await b.evalIn(login, `[document.querySelector("[name=user]").value, document.querySelector("[name=pass]").value]`);
    return v[1] ? v : null;
  }, "filled fields");
  check(values[0] === "alice@example.org" && values[1] === "correct horse battery staple", "filled from the desktop app");
  await b.close(popup);

  const on = await b.evalIn(helper, `chrome.runtime.sendMessage({ op: "set_save_enabled", on: true }).then(a => a.ok && a.value)`);
  check(on === true, "saving switched on");
  const page = await b.open(loginUrl);
  await b.evalIn(page, `document.querySelector("[name=user]").value = "carol"; document.querySelector("[name=pass]").value = "desktop pw"`);
  const r = await b.evalIn(page, `(() => { const r = document.getElementById("go").getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
  await b.click(page, r[0], r[1]);
  const pos = await until(
    () => b.evalIn(page, `(() => { const host = [...document.querySelectorAll("body > div")].find(d => d.shadowRoot); const btn = host && [...host.shadowRoot.querySelectorAll("button")].find(x => x.textContent === "Save"); if (!btn) return null; const r = btn.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`),
    "the save bar",
  );
  await b.click(page, pos[0], pos[1]);
  await until(() => b.evalIn(page, `(() => { const host = [...document.querySelectorAll("body > div")].find(d => d.shadowRoot); return host?.shadowRoot.textContent.includes("Saved to Rootvault") ?? false; })()`), "the saved message", 30000);
  check(true, "a typed login is saved in the desktop app");
  popup = await popupFor(b, helper, loginUrl);
  await until(async () => (await text(b, popup)).includes("127.0.0.1"), "the saved login in the matches");
  check((await text(b, popup)).includes("carol"), "the saved login fits the page");
  await until(async () => (await text(b, popup)).includes("Rootvault is locked"), "the lock (the app's script locks it)", 60000);
  check(true, "the popup follows the desktop app's lock");
}

async function runDesktop() {
  console.log("\n== desktop app (Chromium)");
  const tmp = mkdtempSync(join(tmpdir(), "rootvault-browser-test-"));
  const demo = join(tmp, "demo");
  const fakeHome = join(tmp, "user-home");
  const chromeProfile = join(fakeHome, ".config/chromium");
  mkdirSync(chromeProfile, { recursive: true });
  execFileSync("cargo", ["test", "-q", "-p", "rootvault-desktop", "make_demo_vault", "--", "--ignored"], { cwd: ROOT, env: { ...process.env, ROOTVAULT_DEMO_DIR: demo }, stdio: "ignore" });
  execFileSync("cargo", ["build", "-q", "-p", "rootvault-gnome"], { cwd: ROOT, stdio: "inherit" });
  const home = join(demo, "home");
  writeFileSync(join(home, "gui.json"), JSON.stringify({ browser_extension: true, idle_lock_minutes: 0 }));
  const steps = join(tmp, "steps");
  writeFileSync(steps, "sleep 2500\ntype demo\nkey enter\nsleep 85000\n");
  const web = await pages();
  const base = `http://127.0.0.1:${web.address().port}`;
  mkdirSync(join(tmp, "gui-out"), { recursive: true });
  const rigLog = openSync(join(tmp, "gui-out", "rig.log"), "a");
  const startGui = () =>
    spawn(join(ROOT, "tools/gui-test/run.sh"), ["--home", home, "--out", join(tmp, "gui-out"), "--timeout", "100", "--env", `HOME=${fakeHome}`, "--script", `${"wait:3000;dialog;click:Allow;".repeat(15)}wait:25000;action:app.lock`, steps], {
      cwd: ROOT,
      // To a file: with its output discarded the hidden KWin often does not come up.
      stdio: ["ignore", rigLog, rigLog],
      // Its own process group, so stopping it also stops KWin and the app.
      detached: true,
    });
  const stopGui = (g) => {
    try {
      process.kill(-g.pid, "SIGTERM");
    } catch {}
  };
  let gui;
  let browser;
  try {
    // The app writes the host manifest into the fake HOME once it runs. The hidden KWin
    // sometimes does not come up; try again then.
    const manifest = join(chromeProfile, "NativeMessagingHosts", `${HOST_NAME}.json`);
    for (let attempt = 1; ; attempt++) {
      gui = startGui();
      const up = await until(() => existsSync(manifest), "the app to write the host manifest", 20000).catch(() => false);
      if (up) break;
      stopGui(gui);
      await sleep(1000);
      if (attempt === 3) throw new Error("the desktop app did not start in the hidden KWin (3 tries)");
    }
    check(true, "the desktop app wrote the host manifest");
    browser = await Cdp.launch(tmp, { ...process.env, ROOTVAULT_HOME: home }, program("chromium"), chromeProfile);
    await desktopScenario(browser, base);
  } catch (e) {
    failures++;
    console.log(`  FAIL ${e.stack ?? e}`);
  } finally {
    await browser?.quit();
    if (gui) stopGui(gui);
    web.close();
    if (process.env.ROOTVAULT_TEST_KEEP) console.log(`  kept ${tmp}`);
    else setTimeout(() => rmSync(tmp, { recursive: true, force: true }), 500);
  }
}

// ---------------------------------------------------------------- the real app on Windows

/** The finished app, worked by windows/browser-app.ps1. */
class WindowsApp {
  constructor(app, home, password) {
    const args = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", join(ROOT, "windows/browser-app.ps1"), "-App", app, "-Password", password];
    if (process.env.ROOTVAULT_TEST_SHOTS) args.push("-Shots", process.env.ROOTVAULT_TEST_SHOTS);
    if (process.env.ROOTVAULT_TEST_CLIPBOARD) args.push("-ClipboardText", process.env.ROOTVAULT_TEST_CLIPBOARD);
    this.answers = [];
    this.proc = spawn("powershell.exe", args, { env: { ...process.env, ROOTVAULT_HOME: home }, stdio: ["pipe", "pipe", "inherit"] });
    createInterface({ input: this.proc.stdout }).on("line", (l) => {
      if (l.startsWith("{")) this.answers.shift()?.(JSON.parse(l));
    });
    this.proc.on("exit", () => this.answers.forEach((a) => a({ error: "the script for the app ended" })));
  }
  async do(command) {
    const answer = await new Promise((r) => {
      this.answers.push(r);
      this.proc.stdin.write(`${command}\n`);
    });
    if (answer.error) throw new Error(`${command}: ${answer.error}`);
    return answer.ok;
  }
  async end() {
    this.proc.stdin.end();
    await Promise.race([new Promise((r) => this.proc.once("exit", r)), sleep(15000)]);
  }
}

/** Logins of the vault that bridge-check makes: title, site to confirm, user name, password. */
const MAIL = ["Example <Mail> & Co", "mail.example.org", "alice@example.org", "correct horse battery staple"];
const ROUTER = ["Router", "192.0.2.1", "admin", "0O1lI|5S8B"];

async function windowsAppScenario(b, app, web) {
  const helper = await b.open(`${b.extBase}options.html`);
  const loginUrl = `${web}/login`;
  const login = await b.open(loginUrl);
  let popup = await popupFor(b, helper, loginUrl);
  const shows = (what, ms = 20000) =>
    until(async () => (await text(b, popup)).includes(what), `"${what}"`, ms).catch(async (e) => {
      throw new Error(`${e.message}; the popup shows: ${JSON.stringify(await text(b, popup))}`);
    });
  const search = (what) => b.evalIn(popup, `(() => { const s = document.querySelector("input[type=search]"); s.value = ${JSON.stringify(what)}; s.dispatchEvent(new Event("input")); })()`);
  const typed = () => b.evalIn(login, `[document.querySelector("[name=user]").value, document.querySelector("[name=pass]").value]`);

  // Pairing, while the app is locked: refused, then taken away by a lock, then allowed.
  await shows("Pair this browser");
  await clickText(b, popup, "Pair");
  const code = await app.do("code");
  check(/^[A-Z]{5}-[A-Z]{5}-[A-Z]{5}$/.test(code) && (await text(b, popup)).includes(code), `the app and the browser show the same code (${code})`);
  await app.do("shot browser-pairing");
  await app.do("answer Deny");
  await shows("not allowed");
  check(true, "Deny refuses the browser");
  await app.do("unlock");
  await clickText(b, popup, "Pair");
  await app.do("code");
  await app.do("answer Allow");
  await shows("Personal");
  check(true, "Allow pairs it, and it shows the open vault");
  check((await app.do("browsers")).length === 1, "the settings list the browser");
  check((await app.do("status")).startsWith("On."), "and say that the connection is on");
  await app.do("shot browser-settings");

  // Filling. A login with a one-time code also copies the code.
  const mayCopy = await app.do("maycopy");
  const [title, site, user, password] = mayCopy ? MAIL : ROUTER;
  await search(title);
  await shows(title);
  check(true, "search finds a login, its title shown as plain text");
  await clickText(b, popup, "Fill");
  if (site) {
    await shows(`This login is for ${site}`);
    check((await typed())[1] === "", "nothing is filled before the answer for another site");
    await clickText(b, popup, "Fill anyway");
  }
  const values = await until(async () => [await typed()].find((v) => v[1]), "filled fields");
  check(values[0] === user && values[1] === password, "user name and password are filled");
  if (mayCopy) check(/^\d{6}$/.test(await app.do("copied")), "the app copies the one-time code");
  else console.log("  skip the one-time code: there is something in the clipboard; it stays untouched");
  await b.close(popup);

  // Saving, while another page of the app is open.
  check((await b.evalIn(helper, `chrome.runtime.sendMessage({ op: "set_save_enabled", on: true }).then(a => a.ok && a.value)`)) === true, "saving switched on");
  const page = await b.open(loginUrl);
  await b.evalIn(page, `document.querySelector("[name=user]").value = "carol"; document.querySelector("[name=pass]").value = "typed in the browser"`);
  const spot = await b.evalIn(page, `(() => { const r = document.getElementById("go").getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
  await app.do("items");
  await b.click(page, spot[0], spot[1]);
  const bar = `[...document.querySelectorAll("body > div")].find(d => d.shadowRoot)?.shadowRoot`;
  const save = await until(() => b.evalIn(page, `(() => { const btn = [...(${bar}?.querySelectorAll("button") ?? [])].find(x => x.textContent === "Save"); if (!btn) return null; const r = btn.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`), "the save bar");
  await b.click(page, save[0], save[1]);
  await until(() => b.evalIn(page, `${bar}?.textContent.includes("Saved to Rootvault") ?? false`), "the saved message", 30000);
  check((await app.do("item 127.0.0.1")).includes("carol"), "a login typed in the browser is saved, and the app lists it at once");
  popup = await popupFor(b, helper, loginUrl);
  await shows("carol");
  check(true, "and offers it for the page");

  // Locked.
  await app.do("lock");
  await shows("Rootvault is locked");
  check(true, "the popup follows the lock");
  const refused = await b.evalIn(helper, `chrome.runtime.sendMessage({ op: "matches", url: ${JSON.stringify(loginUrl)} }).then(a => JSON.stringify(a))`);
  check(!refused.includes("carol"), "a locked app tells no login");
  await app.do("minimize");
  const before = await app.do("foreground");
  await clickText(b, popup, "Unlock");
  // Whether it may come to the front depends on what the user works with; it is shown in any case.
  console.log(`       in front before Unlock: ${before}, after: ${(await app.do("front")) ? "the app" : await app.do("foreground")}`);
  await app.do("unlock");
  await shows("carol");
  check(true, "after unlocking the popup lists the logins again");

  // Closed, and started again from the popup.
  check(await app.do("close"), "the app ends");
  await shows("Rootvault is closed");
  check(true, "the popup notices it");
  await clickText(b, popup, "Start Rootvault");
  await app.do("attach");
  await shows("Rootvault is locked", 30000);
  check(true, "Start Rootvault starts the app, and the browser is still paired");
  await app.do("unlock");
  await shows("carol");
  check(true, "it can be used right after unlocking");

  // Switched off, on again, and the permission taken back.
  await app.do("switch");
  await shows("Rootvault is closed");
  check(true, "switched off, the app does not answer");
  await app.do("switch");
  await until(async () => (await app.do("status")).startsWith("On."), "the connection");
  await b.evalIn(popup, "location.reload()");
  await shows("carol");
  check(true, "switched on, it does again");
  const [name] = await app.do("browsers");
  await app.do(`remove ${name}`);
  check((await app.do("browsers")).length === 0, "a browser can be removed");
  await b.evalIn(popup, "location.reload()");
  await shows("Pair this browser");
  check(true, "and has to be paired again then");
  await b.close(login);
}

async function runWindowsApp(name) {
  const binary = program(name);
  console.log(`\n== the app with ${name} (${binary})`);
  const app = resolve(process.env.ROOTVAULT_TEST_APP ?? join(ROOT, "windows/out/app/rootvault-windows.exe"));
  const bridgeCheck = join(ROOT, "windows/out/bridge-check/bridge-check.exe");
  if (!binary || !existsSync(app) || !existsSync(bridgeCheck)) throw new Error(`missing: ${binary ? `${app} or ${bridgeCheck}` : name}`);
  if (processesOf(app).length) throw new Error("the app runs already; close it first");
  const tmp = mkdtempSync(join(tmpdir(), "rootvault-browser-test-"));
  const home = join(tmp, "home");
  const password = "browser test";
  execFileSync(bridgeCheck, ["demo", tmp, password], { stdio: "ignore" });
  writeFileSync(join(home, "gui.json"), JSON.stringify({ browser_extension: true, idle_lock_minutes: 0, clipboard_seconds: 3 }));
  const web = await pages();
  const script = new WindowsApp(app, home, password);
  let browser;
  try {
    await script.do("start");
    await until(() => existsSync(HOST_FILE), "the app to register the connector");
    check(true, "the app registers the connector");
    browser = await (name === "firefox" || name === "zen" ? Bidi : Cdp).launch(tmp, { ...process.env, ROOTVAULT_HOME: home }, binary);
    await windowsAppScenario(browser, script, `http://127.0.0.1:${web.address().port}`);
  } catch (e) {
    failures++;
    console.log(`  FAIL ${e.stack ?? e}`);
    await script.do("shot browser-failed").catch(() => {});
  } finally {
    await browser?.quit();
    started.forEach(killTree);
    if (browser) await leftovers(dirname(app), app);
    await script.end();
    processesOf(app).forEach(killTree);
    web.close();
    await sleep(300);
    if (process.env.ROOTVAULT_TEST_KEEP) console.log(`  kept ${tmp}`);
    else rmSync(tmp, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  }
}

// ---------------------------------------------------------------- main

async function runOne(name) {
  const binary = program(name);
  console.log(`\n== ${name}${WINDOWS ? ` (${binary})` : ""}`);
  if (!binary) {
    failures++;
    return console.log(`  FAIL ${name} not found; set ROOTVAULT_TEST_${name.toUpperCase()}`);
  }
  const tmp = mkdtempSync(join(tmpdir(), "rootvault-browser-test-"));
  const home = join(tmp, "rootvault-home");
  const web = await pages();
  const base = `http://127.0.0.1:${web.address().port}`;
  const start = async () => {
    const a = new App(home, web.address().port);
    await a.next((v) => v.ready, "ready");
    return a;
  };
  let app;
  let browser;
  let hostDir;
  let desktop;
  try {
    app = await start();
    // The variable is for the app that "Start Rootvault" starts (Windows).
    const env = { ...process.env, ROOTVAULT_HOME: home, ROOTVAULT_TEST_LAUNCHED_PORT: String(web.address().port) };
    if (WINDOWS) hostDir = installHost(tmp, home);
    const chromium = name === "chromium" || name === "edge";
    browser = await (chromium ? Cdp : Bidi).launch(tmp, env, binary);
    await scenario(browser, app, base);
    if (WINDOWS) desktop = await appScenario(browser, app, async () => (app = await start()), base, hostDir);
  } catch (e) {
    failures++;
    console.log(`  FAIL ${e.stack ?? e}`);
  } finally {
    await browser?.quit();
    // Of a browser that did not get as far as answering.
    started.forEach(killTree);
    if (browser && hostDir) await leftovers(hostDir, desktop);
    await app?.stop();
    if (hostDir) uninstallHost(hostDir, home);
    endPrograms();
    web.close();
    await sleep(300);
    if (process.env.ROOTVAULT_TEST_KEEP) console.log(`  kept ${tmp}`);
    // Windows deletes a file only once the last program closed it.
    else rmSync(tmp, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  }
}

const which = process.argv[2] ?? "all";
if (WINDOWS && which === "desktop") execFileSync(process.execPath, ["build.mjs", "--test"], { cwd: join(ROOT, "browser"), stdio: "inherit" });
else buildAll();
if (WINDOWS) {
  process.on("exit", () => {
    started.forEach(killTree);
    endPrograms();
    forgetProfile();
  });
  guardRegistration(HOST_KEYS, HOST_NAME);
}
const all = WINDOWS ? ["firefox", "chromium", "edge", "zen"].filter(program) : ["chromium", "firefox", ...(process.env.ROOTVAULT_TEST_ZEN ? ["zen"] : [])];
if (which === "desktop" && WINDOWS) for (const n of process.argv[3] ? [process.argv[3]] : ["firefox", "chromium"]) await runWindowsApp(n);
else if (which === "desktop") await runDesktop();
else for (const n of which === "all" ? all : [which]) await runOne(n);
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
