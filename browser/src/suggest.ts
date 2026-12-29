// Registered on all pages only when the user switched on "Show my logins at the login field"
// in the options (design.md §15 "Menu at the login field"). When the user clicks a login
// field, it shows the logins that fit the page; a click on one lets the background fill it.
//
// The page is not trusted. It cannot read the menu (closed shadow root) or click in it
// (isTrusted), but it can try to get a click of the user on a menu the user does not see. So
// the menu is in the browser's top layer, where no style of the page reaches it, and takes a
// click only after it was in sight for a moment, with nothing of the page above it.

import { takesLogin } from "./fields";
import { ask, type FillResult, type LoginSummary, type Suggestions } from "./messages";

/** How long the menu has to be in sight before it takes a click. */
const IN_SIGHT_MS = 400;
const TAB_MS = 500;

const CSS = `
.menu { all: initial; position: fixed; display: block; box-sizing: border-box; overflow: auto; padding: 4px; border-radius: 8px;
  font: 14px/1.35 system-ui, sans-serif; background: #ffffff; color: #1d1d20; border: 1px solid #d0d0d7; box-shadow: 0 6px 24px rgba(0,0,0,.18); }
.menu:not(:popover-open) { display: none; }
button { all: unset; display: block; box-sizing: border-box; width: 100%; padding: 6px 10px; border-radius: 5px; cursor: pointer; }
button:hover, button.picked { background: #e8effc; }
.title, .sub { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.title { font-weight: 600; }
.sub, .from { color: #5b5b66; }
.from, .note { margin: 0; padding: 4px 10px; font-size: 12px; }
.note { font-size: 13px; }
.spoken { all: initial; position: fixed; top: 0; left: 0; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
@media (prefers-color-scheme: dark) {
  .menu { background: #26262b; color: #ececf1; border-color: #3d3d45; }
  button:hover, button.picked { background: #34435f; }
  .sub, .from { color: #a8a8b3; }
}`;

interface Menu {
  field: HTMLInputElement;
  host: HTMLElement;
  box: HTMLElement;
  spoken: HTMLElement;
  /** Where the field was when the menu was put beside it. */
  at: DOMRect;
  /** Since when it is in sight, as far as the browser can tell; 0 = it is not. */
  since: number;
  picked: number;
  busy: boolean;
  watch?: IntersectionObserver;
}

let menu: Menu | null = null;
let request = 0; // Another number means that an answer comes too late.
let waiting: HTMLInputElement | null = null; // The user went to unlock Rootvault from here.
let lastTab = -Infinity;

function close() {
  request++;
  menu?.watch?.disconnect();
  menu?.host.remove();
  menu = null;
}

function element<K extends keyof HTMLElementTagNameMap>(tag: K, cls: string, text = ""): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  e.className = cls;
  e.textContent = text;
  return e;
}

async function open(field: HTMLInputElement) {
  if (menu?.field === field || !takesLogin(field)) return;
  close();
  const current = request;
  const found = await ask<Suggestions | null>({ op: "suggest", url: location.href }).catch(() => null);
  if (!found || current !== request || document.activeElement !== field || !takesLogin(field)) return;
  show(field, found.state === "ready" ? found.logins.map(row) : [unlockRow(found.app)]);
}

function show(field: HTMLInputElement, rows: HTMLElement[]) {
  const host = document.createElement("div");
  const root = host.attachShadow({ mode: TEST_BUILD ? "open" : "closed" });
  const style = document.createElement("style");
  style.textContent = CSS;
  const box = element("div", "menu");
  box.popover = "manual";
  const spoken = element("p", "spoken");
  spoken.setAttribute("role", "status");
  box.append(...rows, element("p", "from", "Rootvault"));
  root.append(style, box, spoken);
  // The field keeps the focus, so the page notices nothing and typing goes on.
  box.addEventListener("mousedown", (e) => e.preventDefault());
  // Behind an open dialog of the page nothing can be clicked, so the menu goes into it.
  (field.closest("dialog, [popover]") ?? document.body ?? document.documentElement).append(host);
  menu = { field, host, box, spoken, at: field.getBoundingClientRect(), since: 0, picked: -1, busy: false };
  box.showPopover();
  place(menu);
  watchSight(menu);
  spoken.textContent = rows.length === 1 ? "Rootvault: one entry. Arrow down selects it." : `Rootvault: ${rows.length} entries. Arrow down selects one.`;
}

/** Below the field, or above it when there is more room. */
function place(m: Menu) {
  const at = m.field.getBoundingClientRect();
  const [below, above] = [innerHeight - at.bottom - 8, at.top - 8];
  const up = below < Math.min(m.box.scrollHeight, 160) && above > below;
  const width = Math.min(Math.max(at.width, 240), innerWidth - 8);
  Object.assign(m.box.style, {
    width: `${width}px`,
    maxHeight: `${Math.min(Math.max(up ? above : below, 60), 320)}px`,
    left: `${Math.max(4, Math.min(at.left, innerWidth - width - 4))}px`,
    top: up ? "auto" : `${at.bottom + 2}px`,
    bottom: up ? `${innerHeight - at.top + 2}px` : "auto",
  });
  m.at = at;
  if (m.since) m.since = performance.now();
}

/** Chromium tells whether anything covers or changes the menu; elsewhere `isCovered` looks for it. */
function watchSight(m: Menu) {
  if (!("isVisible" in IntersectionObserverEntry.prototype)) {
    m.since = performance.now();
    return;
  }
  const options = { trackVisibility: true, delay: 100 } as IntersectionObserverInit;
  m.watch = new IntersectionObserver((entries) => {
    const seen = (entries[entries.length - 1] as IntersectionObserverEntry & { isVisible: boolean }).isVisible;
    if (!seen) m.since = 0;
    else if (!m.since) m.since = performance.now();
  }, options);
  m.watch.observe(m.box);
}

/** Something that the page put into the top layer, except what the field itself is in. */
function isCovered(m: Menu): boolean {
  return Array.from(document.querySelectorAll(":popover-open, :modal, :fullscreen")).some((e) => !e.contains(m.field));
}

/** What to tell the user instead of doing it; an empty text: just wait. */
function refusal(m: Menu): string | null {
  const now = m.field.getBoundingClientRect();
  if (!takesLogin(m.field) || Math.abs(now.left - m.at.left) > 2 || Math.abs(now.top - m.at.top) > 2) return "The page changed. Click the field again.";
  if (!m.since || isCovered(m)) return "Something on this page covers this menu. Use the Rootvault button of the browser.";
  return performance.now() - m.since < IN_SIGHT_MS ? "" : null;
}

function say(m: Menu, text: string) {
  m.box.querySelector(".note")?.remove();
  const note = element("p", "note", text);
  note.setAttribute("role", "status");
  m.box.append(note);
  note.scrollIntoView({ block: "nearest" });
}

/** Do it for a real click or key of the user, once, when the user can see the menu. */
async function act(run: (m: Menu) => Promise<void>) {
  const m = menu;
  if (!m || m.busy) return;
  const no = refusal(m);
  if (no !== null) return void (no && say(m, no));
  m.busy = true;
  try {
    await run(m);
  } catch (e) {
    if (menu === m) say(m, e instanceof Error ? e.message : String(e));
  } finally {
    m.busy = false;
  }
}

function entry(title: string, sub: string, run: (m: Menu) => Promise<void>): HTMLElement {
  const b = element("button", "");
  b.type = "button";
  b.tabIndex = -1;
  b.append(element("span", "title", title));
  if (sub) b.append(element("span", "sub", sub));
  b.addEventListener("click", (e) => {
    if (e.isTrusted) void act(run);
  });
  entries.set(b, run);
  return b;
}
const entries = new WeakMap<Element, (m: Menu) => Promise<void>>();

function siteOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

function row(l: LoginSummary): HTMLElement {
  const site = siteOf(l.url);
  // Under the domain rule a login of another host of the same domain fits too: say so.
  const sub = [l.username, site !== location.host ? site : ""].filter(Boolean).join(" · ");
  return entry(l.title || "(no title)", sub, async (m) => {
    const r = await ask<FillResult>({ op: "suggest_fill", url: location.href, item: l.id });
    if (menu !== m) return;
    if (r.filled === 0) return say(m, "Rootvault could not fill this form.");
    if (!r.totpCopied) return close();
    say(m, "Filled. The one-time code is copied.");
    setTimeout(() => menu === m && close(), 2000);
  });
}

function unlockRow(app: "desktop" | "terminal"): HTMLElement {
  return entry("Unlock Rootvault", app === "terminal" ? "In the terminal where it runs" : "To see your logins here", async (m) => {
    waiting = m.field;
    await ask({ op: "suggest_unlock" });
    if (menu === m) say(m, "Come back here once it is unlocked.");
  });
}

function pick(m: Menu, step: 1 | -1) {
  const rows = Array.from(m.box.querySelectorAll("button"));
  m.picked = (m.picked + step + rows.length + (m.picked < 0 && step < 0 ? 1 : 0)) % rows.length;
  rows.forEach((r, i) => r.classList.toggle("picked", i === m.picked));
  rows[m.picked].scrollIntoView({ block: "nearest" });
  m.spoken.textContent = Array.from(rows[m.picked].children, (c) => c.textContent).join(", ");
}

// ---- what the user does in the page

const asField = (target: EventTarget | null) => (target instanceof HTMLInputElement ? target : null);

addEventListener("click", (e) => {
  if (!e.isTrusted || (menu && e.target === menu.host)) return;
  const field = asField(e.target);
  if (menu && menu.field !== field) close();
  if (field) void open(field);
}, true);

addEventListener("focusin", (e) => {
  if (menu && e.target !== menu.field) close();
  // With the keyboard. A page that sets the focus itself opens nothing.
  const field = asField(e.target);
  if (field && e.isTrusted && performance.now() - lastTab < TAB_MS) void open(field);
}, true);

addEventListener("keydown", (e) => {
  if (!e.isTrusted) return;
  if (e.key === "Tab") lastTab = performance.now();
  const field = asField(e.target);
  if (!menu || menu.field !== field || e.isComposing) {
    if (field && e.key === "ArrowDown" && !e.isComposing) void open(field);
    return;
  }
  const picked = menu.box.querySelectorAll("button")[menu.picked];
  if (e.key === "ArrowDown" || e.key === "ArrowUp") pick(menu, e.key === "ArrowDown" ? 1 : -1);
  else if (e.key === "Escape") close();
  else if (e.key === "Enter" && picked) void act(entries.get(picked)!);
  else return;
  // These keys were for the menu, not for the page.
  e.preventDefault();
  e.stopImmediatePropagation();
}, true);

addEventListener("input", (e) => {
  // The user types instead; what `fill` writes is no input of the user.
  if (e.isTrusted && menu?.field === e.target) close();
}, true);

addEventListener("scroll", (e) => {
  if (!menu || (e.target instanceof Node && menu.host.contains(e.target))) return;
  const at = menu.field.getBoundingClientRect();
  if (at.bottom < 0 || at.top > innerHeight) close();
  else place(menu);
}, true);
addEventListener("resize", () => menu && place(menu));
addEventListener("pagehide", close);
addEventListener("blur", (e) => {
  if (e.target === window) close();
});
addEventListener("focus", (e) => {
  if (e.target !== window || !waiting) return;
  const field = waiting;
  waiting = null;
  if (document.activeElement === field) void open(field);
});

chrome.runtime.onMessage.addListener((m: { op?: string }, sender) => {
  if (sender.id === chrome.runtime.id && m?.op === "close_menu") close();
});
