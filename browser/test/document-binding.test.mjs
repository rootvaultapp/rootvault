import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { build } from "esbuild";

const { outputFiles: [bundle] } = await build({
  entryPoints: [fileURLToPath(new URL("../src/background.ts", import.meta.url))],
  bundle: true,
  write: false,
  format: "iife",
  define: { TEST_BUILD: "false" },
});

const site = "https://example.test/login";
const other = "https://other.test/code";
const extension = { id: "rootvault", url: "extension://rootvault/popup.html" };
const event = () => ({ addListener() {} });

function harness() {
  let receiver;
  let nativeReceiver;
  let nonce = 0;
  let registered = true;
  let registerFails = false;
  let onTabRemoved;
  let onTabUpdated;
  let tabUrl = site;
  let permission = () => true;
  const timers = new Map();
  const storage = { client: "client", key: "key", saveLogins: true, suggestLogins: true };
  const writes = [];
  const requests = [];
  const docs = new Map();
  const pageMessages = [];
  const badges = [];
  let replyTo = (msg) => {
    if (msg.type === "matches") return { logins: msg.url === site ? [{ id: "item" }] : [] };
    if (msg.type === "fill") return { username: "test", password: "synthetic", fits: true };
    if (msg.type === "fill_code") return { code: "123456" };
    if (msg.type === "generate") return { password: "generated-synthetic" };
    if (msg.type === "save_check") return { action: "new" };
    return {};
  };
  const chrome = {
    runtime: {
      id: extension.id,
      getURL: (path) => "extension://rootvault/" + path,
      sendMessage: async () => {},
      onMessage: { addListener: (fn) => { receiver = fn; } },
      onInstalled: event(),
      connectNative: () => ({
        onMessage: { addListener: (fn) => { nativeReceiver = fn; } },
        onDisconnect: event(),
        async postMessage(msg) {
          requests.push(msg);
          try {
            nativeReceiver({ id: msg.id, ok: true, result: await replyTo(msg) });
          } catch (error) {
            nativeReceiver({ id: msg.id, ok: false, error: error.code, message: error.message });
          }
        },
      }),
    },
    tabs: {
      onRemoved: { addListener: (fn) => { onTabRemoved = fn; } },
      onUpdated: { addListener: (fn) => { onTabUpdated = fn; } },
      get: async () => ({ id: 1, url: tabUrl }),
      sendMessage: async (...args) => { pageMessages.push(args); },
    },
    action: { setBadgeText: async ({ text }) => { badges.push(text); } },
    scripting: {
      async executeScript({ target, files, func, args }) {
        const frames = [...docs.entries()].filter(([id, doc]) =>
          target.allFrames || target.frameIds?.includes(id) || target.documentIds?.includes(doc.documentId));
        return frames.map(([frameId, doc]) => ({
          frameId,
          documentId: doc.documentId,
          result: files ? undefined : runInNewContext(`(${func})(...args)`, { rootvault: doc.script, args: args ?? [] }),
        }));
      },
      getRegisteredContentScripts: async () => registered ? [{}] : [],
      registerContentScripts: async () => {
        if (registerFails) throw new Error("Cannot register");
        registered = true;
      },
      unregisterContentScripts: async () => { registered = false; },
    },
    storage: { local: { get: async () => ({ ...storage }), set: async (values) => Object.assign(storage, values) } },
    permissions: { contains: async () => permission(), onRemoved: event() },
  };
  runInNewContext(bundle.text, {
    chrome, URL, TextEncoder,
    crypto: { getRandomValues: (bytes) => bytes.fill(++nonce), subtle: crypto.subtle },
    setTimeout(fn, ms) {
      const id = ++nonce;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout(id) { timers.delete(id); },
  });
  return {
    requests, writes, pageMessages, badges,
    navigate(url) { tabUrl = url; onTabUpdated(1, { url }); },
    permission(fn) { permission = fn; },
    replace(frameId, url, token, documentId, fresh = false) {
      const doc = { url, token, login: true, code: true, fresh, documentId };
      docs.set(frameId, { ...doc, script: {
        probe: () => doc,
        fill(expectedToken, expectedUrl, kind, values) {
          if (doc.token !== expectedToken || doc.url !== expectedUrl) return 0;
          writes.push({ frameId, kind, values: Array.from(values) });
          return 1;
        },
      } });
    },
    reply(fn) { const previous = replyTo; replyTo = (msg) => fn(msg, previous); },
    send(msg, sender = extension) { return new Promise((resolve) => receiver(msg, sender, resolve)); },
    closeTab() { onTabRemoved(1); },
    setting(values) { Object.assign(storage, values); },
    event(name) { nativeReceiver({ event: name }); },
    expireCaptures() {
      for (const { fn, ms } of timers.values()) if (ms === 300_000) fn();
    },
    unpair() { delete storage.client; delete storage.key; },
    failRegistration() { registered = false; registerFails = true; },
  };
}

async function startFill(h, op, url = site) {
  const page = await h.send({ op: "fill_page", tabId: 1, url });
  assert.equal(page.ok, true);
  return { op, tabId: 1, url, page: page.value, item: "item" };
}

for (const op of ["fill", "fill_code"]) {
  test(`${op} confirms the exact top document and address before requesting values`, async () => {
    const h = harness();
    h.replace(0, other, "original");
    const fill = await startFill(h, op, other);
    const first = await h.send(fill);
    assert.equal(first.value.confirm.url, other);
    assert.equal(h.requests.some((r) => r.type === op), false);
    const confirmed = { ...fill, confirmation: first.value.confirm.id };
    assert.equal((await h.send(confirmed)).value.filled, 1);
    assert.equal((await h.send(confirmed)).ok, false);
    assert.equal(h.writes.length, 1);

    const next = await h.send(fill);
    h.replace(0, other, "replacement");
    assert.equal((await h.send({ ...fill, confirmation: next.value.confirm.id })).ok, false);
    assert.equal(h.writes.length, 1);
  });

  test(`${op} stops when the top document changes during native access`, async () => {
    const h = harness();
    h.replace(0, site, "original");
    const fill = await startFill(h, op);
    h.reply((msg, previous) => {
      if (msg.type === op) h.replace(0, site, "replacement");
      return previous(msg);
    });
    assert.equal((await h.send(fill)).ok, false);
    assert.deepEqual(h.writes, []);
  });
}

test("iframe fills require a matching address and preserve the original document", async () => {
  const h = harness();
  h.replace(0, site, "top", "document-top");
  h.replace(1, site, "child", "document-child");
  h.replace(2, other, "other-child", "document-other");
  const fill = await startFill(h, "fill");
  h.reply((msg, previous) => {
    if (msg.type === "fill") h.replace(1, site, "replacement", "document-replacement");
    return previous(msg);
  });
  assert.equal((await h.send(fill)).value.filled, 1);
  assert.deepEqual(h.writes.map((w) => w.frameId), [0]);
});

test("same-document address change invalidates a confirmation", async () => {
  const h = harness();
  h.replace(0, other, "same", "document-top");
  const fill = await startFill(h, "fill_code", other);
  const challenge = await h.send(fill);
  h.replace(0, other + "?changed", "same", "document-top");
  assert.equal((await h.send({ ...fill, confirmation: challenge.value.confirm.id })).ok, false);
  assert.equal(h.requests.some((r) => r.type === "fill_code"), false);
});

const sender = (page, url = site) => ({ id: extension.id, documentId: page, frameId: 0, url, tab: { id: 1, url } });
const capture = (password) => ({ op: "captured", page: "page", url: site, username: "user", password });
const pendingPopup = { op: "redirected_save", tabId: 1 };
const popupAnswer = ({ id, action }, accept = true, tabId = 1) => ({ op: "redirected_save_answer", tabId, id, action, accept });
const pendingBar = { op: "pending_bar", page: "page" };

test("cross-origin capture is sticky and can only be saved from the toolbar popup", async () => {
  const h = harness();
  const from = sender("page");
  const destination = sender("redirect", other);
  h.reply((msg, previous) => msg.type === "save_check" ? { action: "update", title: "Synthetic title", item: "item" } : previous(msg));
  await h.send(capture("synthetic"), from);
  const bar = (await h.send(pendingBar, from)).value;
  assert.equal((await h.send(pendingPopup)).value, null);
  h.navigate(other);
  assert.equal((await h.send(pendingBar, destination)).value, null);
  assert.equal((await h.send(pendingPopup, destination)).ok, false);
  assert.equal((await h.send(pendingPopup, { ...extension, url: "extension://rootvault/options.html" })).ok, false);
  assert.equal((await h.send(popupAnswer(bar), destination)).ok, false);
  const oldAnswer = { op: "save_answer", id: bar.id, page: "page", accept: true };
  await h.send(oldAnswer, destination);
  await h.send(oldAnswer, from);
  h.navigate(site);
  assert.equal((await h.send(pendingBar, from)).value, null);
  const pending = (await h.send(pendingPopup)).value;
  assert.equal(pending.origin, "https://example.test");
  assert.equal(pending.action, "update");
  assert.equal(pending.title, "Synthetic title");
  assert.equal(pending.username, "user");
  assert.equal("password" in pending, false);
  assert.equal("item" in pending, false);
  await h.send(popupAnswer(pending, true, 2));
  assert.equal(h.requests.filter((msg) => msg.type === "save").length, 0);
  await h.send(popupAnswer(pending));
  await h.send(popupAnswer(pending));
  const saves = h.requests.filter((msg) => msg.type === "save");
  assert.equal(saves.length, 1);
  assert.equal(saves[0].url, site);
  assert.equal(saves[0].item, "item");
  assert.equal(saves[0].password, "synthetic");
  assert.deepEqual(h.badges, ["Save", ""]);
});

test("destination polling before the tab update moves an in-flight capture to the popup", async () => {
  const h = harness();
  let release;
  let ready;
  const delayed = new Promise((resolve) => { release = resolve; });
  const started = new Promise((resolve) => { ready = resolve; });
  h.reply((msg, previous) => {
    if (msg.type !== "save_check") return previous(msg);
    ready();
    return delayed;
  });
  const capturing = h.send(capture("synthetic"), sender("page"));
  await started;
  const destination = sender("redirect", other);
  assert.equal((await h.send(pendingBar, destination)).value, null);
  release({ action: "new" });
  await capturing;
  assert.equal((await h.send(pendingBar, destination)).value, null);
  assert.deepEqual(h.pageMessages, []);
  const pending = (await h.send(pendingPopup)).value;
  await h.send(popupAnswer(pending, false));
  assert.equal((await h.send(pendingPopup)).value, null);
  assert.equal(h.requests.some((msg) => msg.type === "save"), false);
});

test("a tab update before capture delivery is recovered from the current browser URL", async () => {
  const h = harness();
  h.navigate(other);
  await h.send(capture("synthetic"), sender("page"));
  assert.equal((await h.send(pendingPopup)).value.origin, "https://example.test");
  assert.equal((await h.send(pendingBar, sender("redirect", other))).value, null);
  assert.deepEqual(h.pageMessages, []);
});

test("a redirect revokes a page answer waiting for a permission check", async () => {
  const h = harness();
  const from = sender("page");
  await h.send(capture("synthetic"), from);
  const bar = (await h.send(pendingBar, from)).value;
  let allow;
  let ready;
  const started = new Promise((resolve) => { ready = resolve; });
  h.permission(() => new Promise((resolve) => { allow = resolve; ready(); }));
  const answering = h.send({ op: "save_answer", id: bar.id, page: "page", accept: true }, from);
  await started;
  h.navigate(other);
  allow(true);
  await answering;
  assert.equal(h.requests.some((msg) => msg.type === "save"), false);
  assert.equal((await h.send(pendingPopup)).value.id, bar.id);
});

test("same-origin navigation keeps the bar bound to the latest recipient", async () => {
  const h = harness();
  const from = sender("page");
  await h.send(capture("synthetic"), from);
  const bar = (await h.send(pendingBar, from)).value;
  const next = site + "/done";
  h.navigate(next);
  const destination = sender("new-page", next);
  assert.equal((await h.send(pendingBar, destination)).value.id, bar.id);
  assert.equal((await h.send(pendingPopup)).value, null);
  const answer = { op: "save_answer", id: bar.id, page: "page", accept: true };
  await h.send(answer, from);
  assert.equal(h.requests.some((msg) => msg.type === "save"), false);
  await h.send(answer, destination);
  assert.equal(h.requests.find((msg) => msg.type === "save").url, site);
});

test("redirected save honors expiry, tab close, disable, and replacement", async () => {
  for (const invalidate of [h => h.expireCaptures(), h => h.closeTab(), h => h.send({ op: "set_save_enabled", on: false }),
    h => { h.navigate(site); return h.send(capture("replacement"), sender("new-source")); }]) {
    const h = harness();
    await h.send(capture("synthetic"), sender("page"));
    h.navigate(other);
    const pending = (await h.send(pendingPopup)).value;
    await invalidate(h);
    await h.send(popupAnswer(pending));
    assert.equal((await h.send(pendingPopup)).value, null);
    assert.equal(h.requests.some((msg) => msg.type === "save"), false);
  }
});

test("a locked redirected capture asks for the resolved update before saving", async () => {
  const h = harness();
  let locked = true;
  h.reply((msg, previous) => {
    if (msg.type !== "save_check") return previous(msg);
    if (locked) throw Object.assign(new Error("Locked"), { code: "locked" });
    return { action: "update", title: "Synthetic update", item: "item" };
  });
  await h.send(capture("synthetic"), sender("page"));
  h.navigate(other);
  const pending = (await h.send(pendingPopup)).value;
  assert.equal(pending.action, "unknown");
  const lockedAnswer = (await h.send(popupAnswer(pending))).value;
  assert.equal(lockedAnswer.done, false);
  assert.match(lockedAnswer.message, /Unlock Rootvault/);
  assert.equal(h.requests.some((msg) => msg.type === "unlock"), true);
  locked = false;
  assert.equal((await h.send(popupAnswer(pending))).value.done, false);
  await h.send(popupAnswer(pending));
  assert.equal(h.requests.some((msg) => msg.type === "save"), false);
  const update = (await h.send(pendingPopup)).value;
  assert.equal(update.action, "update");
  assert.equal(update.origin, pending.origin);
  await h.send(popupAnswer(update));
  assert.equal(h.requests.find((msg) => msg.type === "save").item, "item");
});

test("latest capture wins and an old bar cannot authorize another capture", async () => {
  const h = harness();
  const from = sender("page");
  await h.send(capture("first"), from);
  const first = (await h.send({ op: "pending_bar", page: "page" }, from)).value;
  let release;
  let ready;
  const delayed = new Promise((resolve) => { release = resolve; });
  const started = new Promise((resolve) => { ready = resolve; });
  h.reply((msg, previous) => {
    if (msg.type === "save_check" && msg.password === "second") {
      ready();
      return delayed;
    }
    return previous(msg);
  });
  const second = h.send(capture("second"), from);
  await started;
  await h.send(capture("third"), from);
  release({ action: "new" });
  await second;
  const third = (await h.send({ op: "pending_bar", page: "page" }, from)).value;
  assert.notEqual(third.id, first.id);
  const answer = { op: "save_answer", page: "page", accept: true };
  await h.send({ ...answer, id: first.id }, from);
  await h.send({ ...answer, id: third.id }, sender("another-page"));
  assert.equal(h.requests.filter((msg) => msg.type === "save").length, 0);
  await h.send({ ...answer, id: third.id }, from);
  assert.deepEqual(h.requests.filter((msg) => msg.type === "save").map((msg) => msg.password), ["third"]);
});

test("captures are deduplicated while pending and discarded on timeout, tab close and disable", async () => {
  const h = harness();
  const from = sender("page");
  const pending = { op: "pending_bar", page: "page" };
  await h.send(capture("value"), from);
  await h.send(capture("value"), from);
  assert.equal(h.requests.filter((msg) => msg.type === "save_check").length, 1);
  h.expireCaptures();
  assert.equal((await h.send(pending, from)).value, null);
  await h.send(capture("value"), from);
  h.closeTab();
  assert.equal((await h.send(pending, from)).value, null);
  await h.send(capture("value"), from);
  await h.send({ op: "set_save_enabled", on: false });
  assert.equal((await h.send(pending, from)).value, null);
});

test("a failed content script registration leaves saving disabled", async () => {
  const h = harness();
  h.failRegistration();
  assert.equal((await h.send({ op: "set_save_enabled", on: true })).ok, false);
  assert.equal((await h.send({ op: "save_enabled" })).value, false);
});

const { outputFiles: [fillBundle] } = await build({
  entryPoints: [fileURLToPath(new URL("../src/fill.ts", import.meta.url))],
  bundle: true,
  write: false,
  format: "iife",
});

test("injected fill checks the isolated document token and address at the point of writing", () => {
  let nonce = 0;
  let pagehide;
  const location = { href: site };
  const writes = [];
  class Input {
    type = "password";
    isConnected = true;
    ownerDocument;
    getBoundingClientRect() { return { width: 100, height: 20 }; }
    getAttribute() { return null; }
    focus() {}
    dispatchEvent() {}
    set value(value) { writes.push(value); }
  }
  const input = new Input();
  const document = { forms: [], querySelectorAll: (selector) => selector === "input[type=password]" ? [input] : [] };
  input.ownerDocument = document;
  const context = {
    location, document, HTMLInputElement: Input, Event, KeyboardEvent: Event,
    crypto: { getRandomValues: (bytes) => bytes.fill(++nonce) },
    getComputedStyle: () => ({ opacity: "1" }),
    addEventListener: (type, fn) => { if (type === "pagehide") pagehide = fn; },
  };
  runInNewContext(fillBundle.text, context);
  const original = context.rootvault.probe();
  runInNewContext(fillBundle.text, context);
  assert.equal(context.rootvault.probe().token, original.token);
  const fill = () => context.rootvault.fill(original.token, original.url, "login", ["", "synthetic"]);
  assert.equal(fill(), 1);
  location.href = site + "?changed";
  assert.equal(fill(), 0);
  location.href = site;
  input.focus = () => { location.href = site + "?focus"; };
  assert.equal(fill(), 0);
  location.href = site;
  pagehide();
  assert.equal(fill(), 0);
  assert.deepEqual(writes, ["synthetic"]);
});

test("every status after a refused pairing says so, until the next attempt", async () => {
  const h = harness();
  h.unpair();
  h.reply((msg, previous) => {
    if (msg.type === "status") return { running: true, unlocked: false, vault: null };
    if (msg.type === "pair") throw Object.assign(new Error("denied"), { code: "denied" });
    return previous(msg);
  });
  await h.send({ op: "pair", name: "Test" });
  await setImmediate();
  // The popup asks twice at once when the answer comes while it is still drawing.
  const views = await Promise.all([h.send({ op: "status" }), h.send({ op: "status" })]);
  for (const v of views) assert.match(v.value.message ?? "", /not allowed/);
  h.reply((msg, previous) => (msg.type === "pair" ? {} : previous(msg)));
  await h.send({ op: "pair", name: "Test" });
  await setImmediate();
  assert.equal((await h.send({ op: "status" })).value.message, undefined);
});

test("generate fills a new password only into a sign-up form of the same top document", async () => {
  const h = harness();
  h.replace(0, site, "login-page");
  const page = (await h.send({ op: "fill_page", tabId: 1, url: site })).value;
  assert.equal((await h.send({ op: "generate", tabId: 1, url: site, page })).value.filled, 0);
  assert.equal(h.requests.some((r) => r.type === "generate"), false, "a login form adds nothing to the history");

  h.replace(0, site, "signup", undefined, true);
  const signup = (await h.send({ op: "fill_page", tabId: 1, url: site })).value;
  h.replace(0, site, "navigated", undefined, true);
  assert.equal((await h.send({ op: "generate", tabId: 1, url: site, page: signup })).ok, false, "the page changed");
  assert.equal(h.requests.some((r) => r.type === "generate"), false);

  const fresh = (await h.send({ op: "fill_page", tabId: 1, url: site })).value;
  assert.equal((await h.send({ op: "generate", tabId: 1, url: site, page: fresh })).value.filled, 1);
  assert.deepEqual(h.writes.at(-1), { frameId: 0, kind: "new", values: ["generated-synthetic"] });
});

// ---- the menu at the login field

const suggest = (url = site) => ({ op: "suggest", url });
const suggestFill = (url = site, item = "item") => ({ op: "suggest_fill", url, item });
const inFrame = (url, top) => ({ ...sender("document-child", url), frameId: 1, tab: { id: 1, url: top } });
const asked = (h, type) => h.requests.filter((r) => r.type === type).length;

test("the menu gets the logins of the asking page, and only that frame is filled", async () => {
  const h = harness();
  h.replace(0, site, "top", "document-top");
  h.replace(1, site, "child", "document-child");
  const from = sender("document-top");
  assert.equal((await h.send(suggest(), from)).value.logins[0].id, "item");
  assert.equal((await h.send(suggestFill(), from)).value.filled, 1);
  assert.deepEqual(h.writes, [{ frameId: 0, kind: "login", values: ["test", "synthetic"] }]);
  h.event("locked");
  assert.equal(h.pageMessages.at(-1)[0], 1);
  assert.equal(h.pageMessages.at(-1)[1].op, "close_menu");
});

test("a page gets no logins of an address that is not its own", async () => {
  const h = harness();
  h.replace(0, other, "top", "document-top");
  for (const from of [sender("document-top", other), { ...sender("document-top"), origin: "null" }, { ...sender("document-top"), documentLifecycle: "prerender" }]) {
    assert.equal((await h.send(suggest(), from)).value, null);
    assert.equal((await h.send(suggestFill(), from)).ok, false);
  }
  assert.equal(asked(h, "matches"), 0);
  // Its own address, but an item of another site.
  assert.equal((await h.send(suggestFill(other), sender("document-top", other))).ok, false);
  assert.equal(asked(h, "fill"), 0);
  assert.deepEqual(h.writes, []);
});

test("an embedded frame gets only logins that fit the page around it too", async () => {
  const h = harness();
  h.replace(1, site, "child", "document-child");
  assert.equal((await h.send(suggest(), inFrame(site, other))).value, null);
  assert.equal((await h.send(suggestFill(), inFrame(site, other))).ok, false);
  assert.equal(asked(h, "fill"), 0);
  assert.equal((await h.send(suggest(), inFrame(site, site))).value.logins.length, 1);
  assert.equal((await h.send(suggestFill(), inFrame(site, site))).value.filled, 1);
});

test("a menu fill stops when the document changes or the app says it does not fit", async () => {
  const h = harness();
  h.replace(0, site, "top");
  h.reply((msg, previous) => {
    if (msg.type === "fill") h.replace(0, site, "replacement");
    return previous(msg);
  });
  assert.equal((await h.send(suggestFill(), sender("page"))).value?.filled ?? 0, 0);
  h.reply((msg, previous) => msg.type === "fill" ? { username: "test", password: "synthetic", fits: false } : previous(msg));
  assert.equal((await h.send(suggestFill(), sender("page"))).ok, false);
  assert.deepEqual(h.writes, []);
});

test("without the setting or the permission a page learns nothing", async () => {
  const h = harness();
  h.replace(0, site, "top", "document-top");
  const from = sender("document-top");
  const nothing = async () => {
    const before = h.requests.length;
    assert.equal((await h.send(suggest(), from)).value, null);
    assert.equal((await h.send(suggestFill(), from)).ok, false);
    assert.equal((await h.send({ op: "suggest_unlock" }, from)).value, null);
    assert.equal(h.requests.length, before);
  };
  h.permission(() => false);
  await nothing();
  h.permission(() => true);
  h.setting({ suggestLogins: false });
  await nothing();
});

test("a locked app offers to unlock, a closed one nothing", async () => {
  const h = harness();
  const fail = (code) => Object.assign(new Error(code), { code });
  h.reply((msg, previous) => {
    if (msg.type === "matches") throw fail("locked");
    return msg.type === "status" ? { running: true, unlocked: false, vault: null, paired: true, app: "terminal" } : previous(msg);
  });
  assert.deepEqual({ ...(await h.send(suggest(), sender("page"))).value }, { state: "locked", app: "terminal" });
  h.reply((msg, previous) => { if (msg.type === "matches") throw fail("not_running"); return previous(msg); });
  assert.equal((await h.send(suggest(), sender("page"))).value, null);
});

test("web pages may not switch the menu, and extension pages do not act as pages", async () => {
  const h = harness();
  assert.equal((await h.send({ op: "set_suggest_enabled", on: false }, sender("page"))).ok, false);
  assert.equal((await h.send({ op: "matches", url: site }, sender("page"))).ok, false);
  assert.equal((await h.send(suggest())).ok, false);
});
