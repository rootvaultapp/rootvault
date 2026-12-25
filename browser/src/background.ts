// The extension's background (an event page in Firefox, a service worker in Chromium).
// It owns the connection to Rootvault and answers the popup, the options page and the
// save script. It keeps no vault data: values to fill pass through on their way into the
// page, and a submitted login waits here only until the user answers the save prompt.

import type { Answer, Bar, FillResult, Logins, Op, RedirectedSave, SaveAnswer, StatusView } from "./messages";
import { Native, RvError } from "./native";
import { type PairingCode, pairingCode, randomHex } from "./pairing";
import type { Probe } from "./fill";

const native = new Native((event) => {
  if (event === "locked" || event === "app_closed" || event === "disconnected") confirmations.clear();
  if (event === "unlocked" || event === "locked" || event === "app_closed" || event === "disconnected") changed();
});

/** Tell open extension pages (the popup) that the state changed. */
function changed() {
  chrome.runtime.sendMessage({ op: "changed" }).catch(() => {});
}

// ---- pairing

interface Creds {
  client: string;
  key: string;
}

async function creds(): Promise<Creds | null> {
  const c = await chrome.storage.local.get(["client", "key"]);
  return typeof c.client === "string" && typeof c.key === "string" ? { client: c.client, key: c.key } : null;
}

let pairing: { code: PairingCode } | null = null;
let pairingError: string | null = null;

async function ensureHello() {
  if (native.hello) return;
  const c = await creds();
  if (!c) throw new RvError("not_paired", "This browser is not paired with Rootvault yet.");
  try {
    await native.request("hello", { ...c });
    native.hello = true;
  } catch (e) {
    // The browser was removed in Rootvault's settings: pair again.
    if (e instanceof RvError && e.code === "not_paired") await chrome.storage.local.remove(["client", "key"]);
    throw e;
  }
}

/** A request that needs a paired browser. */
async function call<T = any>(
  type: string, body: Record<string, unknown> = {}, timeoutMs?: number, stillCurrent?: () => boolean,
): Promise<T> {
  const request = () => {
    if (stillCurrent && !stillCurrent()) throw new Error("The save prompt expired.");
    return native.request<T>(type, body, timeoutMs);
  };
  await ensureHello();
  try {
    return await request();
  } catch (e) {
    if (e instanceof RvError && e.code === "not_paired") {
      native.hello = false;
      await ensureHello();
      return request();
    }
    throw e;
  }
}

async function pair(name: string): Promise<StatusView> {
  const client = randomHex(16);
  const key = randomHex(32);
  const code = await pairingCode(key);
  pairing = { code };
  pairingError = null;
  // The app shows a dialog; the answer can take a while.
  native
    .request("pair", { client, key, name }, 10 * 60_000)
    .then(async () => {
      await chrome.storage.local.set({ client, key });
      native.hello = true;
    })
    .catch((e: RvError) => {
      pairingError = e.code === "denied" ? "The pairing was not allowed in Rootvault." : e.message;
    })
    .finally(() => {
      pairing = null;
      changed();
    });
  return { state: "pairing", code };
}

async function status(): Promise<StatusView> {
  if (pairing) return { state: "pairing", code: pairing.code };
  let st: { running: boolean; unlocked: boolean; vault: string | null; paired?: boolean; app?: "desktop" | "terminal" };
  try {
    st = await native.request("status");
  } catch (e) {
    const err = e as RvError;
    if (err.code === "no_host" || err.code === "not_running") return { state: err.code, message: err.message };
    return { state: "error", message: err.message };
  }
  if (!st.running) return { state: "not_running" };
  for (let again = false; ; again = true) {
    try {
      await ensureHello();
    } catch (e) {
      const err = e as RvError;
      if (err.code === "not_paired") {
        // Kept until the next attempt: the popup may ask twice at once and show the second answer.
        return { state: "not_paired", message: pairingError ?? undefined };
      }
      return { state: "error", message: err.message };
    }
    st = await native.request("status");
    if (st.paired !== false || again) break;
    // The browser was removed in the app after it said hello: say it again to find out.
    native.hello = false;
  }
  const app = st.app === "terminal" ? "terminal" : "desktop";
  if (!st.unlocked) return { state: "locked", app };
  if (!st.vault) return { state: "no_vault", app };
  return { state: "ready", vault: st.vault, app };
}

// ---- filling

type FillKind = "login" | "code";
type FillFrame = Probe & { frameId: number; documentId?: string };

const pageChanged = () => new Error("The page changed. Reopen Rootvault to fill on this page.");

async function probeFrames(tabId: number, allFrames: boolean): Promise<FillFrame[]> {
  const target = allFrames ? { tabId, allFrames: true } : { tabId, frameIds: [0] };
  await chrome.scripting.executeScript({ target, files: ["fill.js"] });
  const results = await chrome.scripting.executeScript({
    target,
    func: () => (globalThis as any).rootvault?.probe() ?? null,
  });
  return results.flatMap(({ frameId, documentId, result }) => result ? [{ ...result, frameId, documentId }] : []);
}

async function fillPage(tabId: number, url: string): Promise<string> {
  const [top] = await probeFrames(tabId, false);
  if (!top || top.url !== url || !webOrigin(url)) throw pageChanged();
  return top.token;
}

/** Check the frame's own address under the item's matching rule. */
async function frameFits(item: string, url: string): Promise<boolean> {
  const m = await call<Logins>("matches", { url });
  return m.logins.some((l) => l.id === item);
}

interface FillPlan {
  item: string;
  top: FillFrame;
  frames: FillFrame[];
  kind: FillKind;
}

const confirmations = new Map<number, { id: string; plan: FillPlan; expires: number }>();

function confirmFill(tabId: number, plan: FillPlan): FillResult {
  const id = randomHex(16);
  confirmations.set(tabId, { id, plan, expires: Date.now() + 60_000 });
  return { confirm: { id, url: plan.top.url }, filled: 0, totpCopied: false };
}

async function requireCurrentTop(tabId: number, top: FillFrame) {
  const [current] = await probeFrames(tabId, false);
  if (current?.token !== top.token || current.url !== top.url || current.documentId !== top.documentId) throw pageChanged();
}

async function fill(msg: Extract<Op, { op: "fill" | "fill_code" }>): Promise<FillResult> {
  const { item, tabId, page, url, confirmation } = msg;
  const kind = msg.op === "fill" ? "login" : "code";
  let plan: FillPlan;
  if (confirmation) {
    const pending = confirmations.get(tabId);
    if (!pending || pending.id !== confirmation) throw pageChanged();
    confirmations.delete(tabId);
    plan = pending.plan;
    if (pending.expires <= Date.now() || plan.item !== item || plan.kind !== kind || plan.top.token !== page || plan.top.url !== url) {
      throw pageChanged();
    }
  } else {
    confirmations.delete(tabId);
    const frames = await probeFrames(tabId, true).catch(() => probeFrames(tabId, false));
    const top = frames.find((f) => f.frameId === 0);
    if (!top || top.token !== page || top.url !== url || !webOrigin(top.url)) throw pageChanged();
    plan = { item, top, frames, kind };
  }

  if (!confirmation && !(await frameFits(item, plan.top.url))) {
    await requireCurrentTop(tabId, plan.top);
    return confirmFill(tabId, plan);
  }

  const targets: FillFrame[] = [];
  for (const frame of plan.frames) {
    if (frame[kind] && (frame.frameId === 0 || (webOrigin(frame.url) && await frameFits(item, frame.url)))) targets.push(frame);
  }
  await requireCurrentTop(tabId, plan.top);
  if (targets.length === 0) return { filled: 0, totpCopied: false };

  let values: string[];
  let totpCopied = false;
  if (kind === "login") {
    const v = await call<{ username: string; password: string; fits: boolean; totp_copied: boolean }>(
      "fill", { item, url: plan.top.url }, 30_000,
    );
    if (!v.fits && !confirmation) {
      await requireCurrentTop(tabId, plan.top);
      return confirmFill(tabId, plan);
    }
    values = [v.username, v.password];
    totpCopied = v.totp_copied;
  } else {
    const { code } = await call<{ code: string }>("fill_code", { item });
    values = [code];
  }
  await requireCurrentTop(tabId, plan.top);

  let filled = 0;
  for (const frame of targets) {
    const target = frame.documentId ? { tabId, documentIds: [frame.documentId] } : { tabId, frameIds: [frame.frameId] };
    const results = await chrome.scripting.executeScript({
      target,
      func: (token: string, url: string, kind: FillKind, values: string[]) =>
        (globalThis as any).rootvault?.fill(token, url, kind, values) ?? 0,
      args: [frame.token, frame.url, kind, values],
    }).catch(() => []);
    filled += Number(results[0]?.result ?? 0);
  }
  return { filled, totpCopied };
}

/**
 * Fill a new password into the sign-up or change form of the tab's top document. The app
 * generates it (default preset) and keeps it in its generator history; the page is checked
 * before, so a page without such fields adds nothing to the history.
 */
async function generate(msg: Extract<Op, { op: "generate" }>): Promise<{ filled: number }> {
  const { tabId, page, url } = msg;
  const [top] = await probeFrames(tabId, false);
  if (!top || top.token !== page || top.url !== url || !webOrigin(top.url)) throw pageChanged();
  if (!top.fresh) return { filled: 0 };
  const { password } = await call<{ password: string }>("generate", {}, 30_000);
  await requireCurrentTop(tabId, top);
  const target = top.documentId ? { tabId, documentIds: [top.documentId] } : { tabId, frameIds: [0] };
  const results = await chrome.scripting.executeScript({
    target,
    func: (token: string, url: string, values: string[]) => (globalThis as any).rootvault?.fill(token, url, "new", values) ?? 0,
    args: [top.token, top.url, [password]],
  }).catch(() => []);
  return { filled: Number(results[0]?.result ?? 0) };
}

function webOrigin(url: string | undefined): string | undefined {
  if (!url) return;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") return parsed.origin;
  } catch {
    // Only browser-reported HTTP(S) addresses are eligible.
  }
}

function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

// ---- saving logins

const SAVE_SCRIPT = "rootvault-save";
const PENDING_MS = 5 * 60_000;

type SaveCheck = { action: "new" | "update" | "same"; item?: string; title?: string };

interface PendingSave {
  id: string;
  source: string;
  topOrigin: string;
  origin: string;
  url: string;
  username: string;
  password: string;
  bar?: Omit<Bar, "id">;
  recipient?: string;
  redirected?: true;
  item: string | null;
  busy: boolean;
  expires: number;
  timer: ReturnType<typeof setTimeout>;
}

const pendingSaves = new Map<number, PendingSave>();

function discardSave(tabId: number, id?: string) {
  const p = pendingSaves.get(tabId);
  if (!p || (id !== undefined && p.id !== id)) return;
  clearTimeout(p.timer);
  p.password = "";
  p.username = "";
  p.bar = undefined;
  pendingSaves.delete(tabId);
  if (p.redirected) notifyRedirectedSave(tabId);
}

function notifyRedirectedSave(tabId: number) {
  const p = pendingSaves.get(tabId);
  void chrome.action.setBadgeText({ tabId, text: p?.redirected && p.bar ? "Save" : "" }).catch(() => {});
  void chrome.runtime.sendMessage({ op: "redirected_save_changed", tabId }).catch(() => {});
}

function observeSaveOrigin(tabId: number, p: PendingSave, url: string) {
  if (p.redirected || webOrigin(url) === p.topOrigin) return;
  // Keep the popup as the only recipient even if a later redirect returns to the source site.
  p.redirected = true;
  p.recipient = undefined;
  if (p.bar) notifyRedirectedSave(tabId);
}

function refreshSaveBar(tabId: number) {
  void chrome.tabs.sendMessage(tabId, { op: "refresh_bar" }, { frameId: 0 }).catch(() => {});
}

function discardSaves() {
  for (const tabId of pendingSaves.keys()) {
    const redirected = pendingSaves.get(tabId)?.redirected;
    discardSave(tabId);
    if (!redirected) refreshSaveBar(tabId);
  }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  discardSave(tabId);
  confirmations.delete(tabId);
});
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (!change.url) return;
  confirmations.delete(tabId);
  const p = pendingFor(tabId);
  if (p) observeSaveOrigin(tabId, p, change.url);
});

function pendingFor(tabId: number): PendingSave | undefined {
  const p = pendingSaves.get(tabId);
  if (p && p.expires <= Date.now()) {
    discardSave(tabId, p.id);
    return;
  }
  return p;
}

const savePermission = { origins: ["<all_urls>"] };

async function saveRegistered(): Promise<boolean> {
  return (await chrome.scripting.getRegisteredContentScripts({ ids: [SAVE_SCRIPT] })).length > 0;
}

async function saveAllowed(): Promise<boolean> {
  const { saveLogins } = await chrome.storage.local.get("saveLogins");
  return saveLogins === true && (await chrome.permissions.contains(savePermission));
}

async function saveEnabled(): Promise<boolean> {
  return await saveAllowed() && await saveRegistered();
}

async function registerSaveScript() {
  await chrome.scripting.registerContentScripts([
    { id: SAVE_SCRIPT, matches: ["<all_urls>"], js: ["save.js"], allFrames: true, runAt: "document_idle", persistAcrossSessions: true },
  ]);
}

let saveSetting = Promise.resolve();
function updateSaveSetting(on?: boolean): Promise<boolean> {
  const update = saveSetting.then(async () => {
    const registered = await saveRegistered();
    const enabled = on ?? await saveAllowed();
    if (!enabled) {
      // Disable captures before removing the script, including on already open pages.
      discardSaves();
      await chrome.storage.local.set({ saveLogins: false });
      if (registered) await chrome.scripting.unregisterContentScripts({ ids: [SAVE_SCRIPT] });
      return false;
    }
    try {
      if (!(await chrome.permissions.contains(savePermission))) throw new Error("Saving needs access to all websites.");
      if (!registered) await registerSaveScript();
      if (on === true) await chrome.storage.local.set({ saveLogins: true });
      return true;
    } catch (e) {
      discardSaves();
      await chrome.storage.local.set({ saveLogins: false });
      if (!registered && await saveRegistered()) {
        await chrome.scripting.unregisterContentScripts({ ids: [SAVE_SCRIPT] });
      }
      throw e;
    }
  });
  saveSetting = update.then(() => {}, () => {});
  return update;
}

const reconcileSaveSetting = () => void updateSaveSetting().catch(() => {});
chrome.runtime.onStartup?.addListener(reconcileSaveSetting);
chrome.runtime.onInstalled.addListener(() => {
  reconcileSaveSetting();
  // tools/browser-test drives the extension through its own page; WebDriver BiDi may not
  // open extension pages itself.
  if (TEST_BUILD) void chrome.tabs.create({ url: "options.html?test" });
});
chrome.permissions.onRemoved?.addListener(reconcileSaveSetting);

function activeSender(sender: chrome.runtime.MessageSender): boolean {
  return !sender.documentLifecycle || sender.documentLifecycle === "active";
}

async function captured(sender: chrome.runtime.MessageSender, msg: Extract<Op, { op: "captured" }>) {
  const { username, password, page, url } = msg;
  const tabId = sender.tab?.id;
  const topOrigin = webOrigin(sender.tab?.url);
  const origin = webOrigin(url);
  if (tabId === undefined || !topOrigin || !origin || !activeSender(sender) || url !== sender.url || !password) return;
  if (sender.frameId === 0 && origin !== topOrigin) return;
  const source = sender.documentId ?? page;
  if (!source) return;
  const previous = pendingFor(tabId);
  if (previous?.source === source && previous.url === url && previous.username === username && previous.password === password) return;

  // Reserve the capture before any asynchronous check so an older result cannot win.
  discardSave(tabId);
  if (previous?.recipient) refreshSaveBar(tabId);
  const id = randomHex(16);
  const p: PendingSave = {
    id, source, topOrigin, origin, url, username, password, item: null, busy: false, expires: Date.now() + PENDING_MS,
    timer: setTimeout(() => {
      if (pendingSaves.get(tabId)?.id !== id) return;
      discardSave(tabId, id);
      if (!p.redirected) refreshSaveBar(tabId);
    }, PENDING_MS),
  };
  pendingSaves.set(tabId, p);
  try {
    if (!(await saveEnabled()) || pendingFor(tabId) !== p) return;
    // The tab update may have arrived before the capture message from the old document.
    const currentTab = await chrome.tabs.get(tabId);
    if (pendingFor(tabId) !== p) return;
    if (currentTab.url) observeSaveOrigin(tabId, p, currentTab.url);
    const check = await call<SaveCheck>(
      "save_check", { url, username, password }, undefined, () => pendingFor(tabId) === p,
    );
    if (pendingFor(tabId) !== p || check.action === "same") return;
    p.bar = { action: check.action, title: check.title ?? hostOf(url), username };
    p.item = check.item ?? null;
  } catch (e) {
    // When locked, the app checks again after unlocking.
    if (pendingFor(tabId) !== p || !(e instanceof RvError) || (e.code !== "locked" && e.code !== "no_vault")) return;
    p.bar = { action: "unknown", title: hostOf(url), username };
  } finally {
    if (!p.bar) discardSave(tabId, id);
  }
  // Ask the current top-frame script to fetch the bar with its document identity.
  if (p.redirected) notifyRedirectedSave(tabId);
  else refreshSaveBar(tabId);
}

function barRecipient(tabId: number, sender: chrome.runtime.MessageSender, page: string, p: PendingSave): string | undefined {
  if (p.redirected || sender.frameId !== 0 || !activeSender(sender) || !page ||
      !sender.url || sender.url !== sender.tab?.url) return;
  observeSaveOrigin(tabId, p, sender.url);
  if (p.redirected) return;
  return sender.documentId ?? page;
}

async function answerSave(tabId: number, p: PendingSave, accept: boolean, recipient?: string): Promise<SaveAnswer> {
  const current = () => pendingFor(tabId) === p && (recipient === undefined ? p.redirected === true :
    !p.redirected && p.recipient === recipient);
  if (!current() || !p.bar) return { done: true };
  if (!accept) {
    discardSave(tabId, p.id);
    return { done: true };
  }
  if (p.busy) return { done: false };
  p.busy = true;
  try {
    const enabled = await saveEnabled();
    if (!current()) return { done: true };
    if (!enabled) {
      discardSave(tabId, p.id);
      return { done: true };
    }
    if (p.bar.action === "unknown") {
      const check = await call<SaveCheck>(
        "save_check", { url: p.url, username: p.username, password: p.password }, undefined, current,
      );
      if (!current()) return { done: true };
      if (check.action === "same") {
        discardSave(tabId, p.id);
        return { done: true, message: "Rootvault already has this login." };
      }
      p.item = check.item ?? null;
      if (p.redirected) {
        p.bar = { action: check.action, title: check.title ?? hostOf(p.url), username: p.username };
        return { done: false };
      }
    }
    await call("save", { url: p.url, username: p.username, password: p.password, item: p.item },
      60_000, current);
    const authorized = current();
    discardSave(tabId, p.id);
    return { done: true, message: authorized ? (p.item ? "Password updated in Rootvault." : "Saved to Rootvault.") : undefined };
  } catch (e) {
    if (!current()) return { done: true };
    const err = e as RvError;
    if (err.code === "locked") {
      native.request("unlock").catch(() => {});
      return { done: false, message: p.redirected ? "Unlock Rootvault, then reopen this popup to continue." :
        "Unlock Rootvault, then click Save again." };
    }
    return { done: false, message: err.message };
  } finally {
    p.busy = false;
  }
}

// ---- messages from the extension's pages

async function handle(msg: Op, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const tabId = sender.tab?.id;
  switch (msg.op) {
    case "status":
      return status();
    case "pair":
      return pair(msg.name);
    case "forget":
      confirmations.clear();
      discardSaves();
      await chrome.storage.local.remove(["client", "key"]);
      native.hello = false;
      return null;
    case "launch":
      return native.request("launch");
    case "unlock":
      return native.request("unlock");
    case "matches":
      return call<Logins>("matches", { url: msg.url });
    case "search":
      return call<Logins>("search", { query: msg.query });
    case "fill_page":
      return fillPage(msg.tabId, msg.url);
    case "fill":
    case "fill_code":
      return fill(msg);
    case "copy":
      return call("copy", { item: msg.item, field: msg.field });
    case "generate":
      return generate(msg);
    case "save_enabled":
      return saveEnabled();
    case "set_save_enabled":
      return updateSaveSetting(msg.on);
    case "captured":
      await captured(sender, msg);
      return null;
    case "pending_bar": {
      if (tabId === undefined) return null;
      const p = pendingFor(tabId);
      if (!p) return null;
      const recipient = barRecipient(tabId, sender, msg.page, p);
      if (!recipient || !p.bar) return null;
      p.recipient = recipient;
      return { id: p.id, ...p.bar } satisfies Bar;
    }
    case "save_answer": {
      if (tabId === undefined) return { done: true };
      const p = pendingFor(tabId);
      const recipient = p && barRecipient(tabId, sender, msg.page, p);
      if (!p || p.id !== msg.id || !recipient || p.recipient !== recipient) return { done: true };
      return answerSave(tabId, p, msg.accept, recipient);
    }
    case "redirected_save": {
      const p = pendingFor(msg.tabId);
      if (!p?.redirected || !p.bar) return null;
      return { id: p.id, origin: p.origin, ...p.bar } satisfies RedirectedSave;
    }
    case "redirected_save_answer": {
      const p = pendingFor(msg.tabId);
      if (!p?.redirected || p.id !== msg.id || p.bar?.action !== msg.action) return { done: true };
      return answerSave(msg.tabId, p, msg.accept);
    }
  }
}

/** What the save script, which runs inside web pages, may ask. */
const CONTENT_OPS = new Set(["captured", "pending_bar", "save_answer"]);
const POPUP_SAVE_OPS = new Set(["redirected_save", "redirected_save_answer"]);

chrome.runtime.onMessage.addListener((msg: Op, sender, sendResponse) => {
  // Only the extension's own pages and scripts; web pages cannot reach this listener.
  if (sender.id !== chrome.runtime.id || typeof msg?.op !== "string" || msg.op === ("changed" as string)) return false;
  // The popup and the options page may ask everything; a script in a web page only what
  // saving needs, so a compromised page process cannot ask for passwords.
  const fromExtensionPage = (sender.url ?? "").startsWith(chrome.runtime.getURL(""));
  const popupUrl = chrome.runtime.getURL("popup.html");
  const fromPopup = sender.url === popupUrl || (TEST_BUILD && sender.url?.startsWith(popupUrl + "?tab="));
  if (fromExtensionPage === CONTENT_OPS.has(msg.op) || (POPUP_SAVE_OPS.has(msg.op) && !fromPopup)) {
    sendResponse({ ok: false, code: "invalid", message: "not allowed here" } satisfies Answer);
    return false;
  }
  handle(msg, sender).then(
    (value) => sendResponse({ ok: true, value } satisfies Answer),
    (e) => sendResponse({ ok: false, code: e instanceof RvError ? e.code : "failed", message: String(e?.message ?? e) } satisfies Answer),
  );
  return true;
});
