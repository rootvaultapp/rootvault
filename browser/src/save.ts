// Registered on all pages only when the user switched on "Offer to save logins" in the
// options (design.md §15 "Saving logins"). It reads a login form's values when the form is
// submitted and shows the save bar in the top frame. It never fills anything.

import { usernameField } from "./fields";
import { ask, type Bar } from "./messages";
import { randomHex } from "./pairing";

const page = randomHex(16);

function autocomplete(el: HTMLInputElement): string {
  return (el.getAttribute("autocomplete") ?? "").toLowerCase();
}

/** User name and password of a submitted form, or null when it is not a login. */
function snapshot(root: ParentNode): { username: string; password: string } | null {
  const pws = Array.from(root.querySelectorAll<HTMLInputElement>("input[type=password]")).filter((p) => p.value);
  if (pws.length === 0) return null;
  // A change form (current, new, repeat): the new password is the one to keep.
  const fresh = pws.filter((p) => autocomplete(p).includes("new-password"));
  const password = (fresh.length > 0 ? fresh[fresh.length - 1] : pws[0]).value;
  const user = usernameField(root, pws[0]);
  // Without a user name only a plain login form says which login it is.
  if (!user?.value && pws.length > 1) return null;
  return { username: user?.value ?? "", password };
}

function capture(root: ParentNode) {
  const s = snapshot(root);
  if (!s) return;
  chrome.runtime.sendMessage({ op: "captured", page, url: location.href, ...s }).catch(() => {});
}

const SUBMIT_TEXT = /log\s?in|sign\s?in|anmelden|einloggen|continue|weiter|submit|next|save|speichern|ändern|change|update/i;

function isSubmit(el: Element): boolean {
  if (el instanceof HTMLButtonElement) return el.type === "submit" || (!el.getAttribute("type") && el.form !== null) || SUBMIT_TEXT.test(el.textContent ?? "");
  if (el instanceof HTMLInputElement) return el.type === "submit" || el.type === "image" || (el.type === "button" && SUBMIT_TEXT.test(el.value));
  return SUBMIT_TEXT.test(el.textContent ?? "");
}

document.addEventListener("submit", (e) => e.target instanceof HTMLFormElement && capture(e.target), true);
document.addEventListener(
  "click",
  (e) => {
    if (!e.isTrusted || !(e.target instanceof Element)) return;
    const b = e.target.closest("button, input[type=submit], input[type=button], input[type=image], [role=button]");
    if (b && isSubmit(b)) capture(b.closest("form") ?? document);
  },
  true,
);
document.addEventListener(
  "keydown",
  (e) => {
    if (e.isTrusted && e.key === "Enter" && e.target instanceof HTMLInputElement) capture(e.target.form ?? document);
  },
  true,
);

// ---- the bar (top frame only)

let shown: { host: HTMLElement; id: string } | null = null;

const CSS = `
:host { all: initial; }
.bar { position: fixed; top: 12px; right: 12px; z-index: 2147483647; max-width: min(380px, calc(100vw - 24px));
  box-sizing: border-box; padding: 14px 16px; border-radius: 10px; font: 14px/1.4 system-ui, sans-serif;
  background: #ffffff; color: #1d1d20; border: 1px solid #d0d0d7; box-shadow: 0 6px 24px rgba(0,0,0,.18); }
.title { font-weight: 600; margin: 0 0 4px; }
.sub { color: #5b5b66; margin: 0 0 12px; overflow-wrap: anywhere; }
.msg { margin: 8px 0 0; }
.row { display: flex; gap: 8px; justify-content: flex-end; }
button { font: inherit; padding: 6px 14px; border-radius: 6px; border: 1px solid #c4c4cc; background: #f4f4f6; color: inherit; cursor: pointer; }
button.primary { background: #2f6fde; border-color: #2f6fde; color: #fff; }
@media (prefers-color-scheme: dark) {
  .bar { background: #26262b; color: #ececf1; border-color: #3d3d45; }
  .sub { color: #a8a8b3; }
  button { background: #33333a; border-color: #4a4a53; }
}`;

function showBar(bar: Bar) {
  if (shown?.id === bar.id && shown.host.isConnected) return;
  shown?.host.remove();
  const host = document.createElement("div");
  const root = host.attachShadow({ mode: TEST_BUILD ? "open" : "closed" });
  const style = document.createElement("style");
  style.textContent = CSS;
  const box = document.createElement("div");
  box.className = "bar";
  box.setAttribute("role", "dialog");
  const title = document.createElement("p");
  title.className = "title";
  title.textContent = bar.action === "update" ? `Update the password of “${bar.title}” in Rootvault?` : "Save this login to Rootvault?";
  const sub = document.createElement("p");
  sub.className = "sub";
  sub.textContent = bar.username ? `${bar.username} on ${bar.title}` : bar.title;
  const row = document.createElement("div");
  row.className = "row";
  const no = document.createElement("button");
  no.textContent = "Not now";
  const yes = document.createElement("button");
  yes.className = "primary";
  yes.textContent = bar.action === "update" ? "Update" : "Save";
  const msg = document.createElement("p");
  msg.className = "msg";
  msg.hidden = true;
  row.append(no, yes);
  box.append(title, sub, row, msg);
  root.append(style, box);
  const answer = async (e: MouseEvent, accept: boolean) => {
    // Only a real click by the user, never one a page script dispatched.
    if (!e.isTrusted) return;
    yes.disabled = no.disabled = true;
    let r: { ok: boolean; value?: { done: boolean; message?: string }; message?: string };
    try {
      r = await chrome.runtime.sendMessage({ op: "save_answer", id: bar.id, page, accept });
    } catch (err) {
      r = { ok: false, message: String(err) };
    }
    const done = r.ok && r.value?.done;
    const text = r.ok ? r.value?.message : r.message;
    if (text) {
      msg.textContent = text;
      msg.hidden = false;
    }
    if (done) setTimeout(() => host.remove(), text ? 2500 : 0);
    else yes.disabled = no.disabled = false;
  };
  yes.addEventListener("click", (e) => answer(e, true));
  no.addEventListener("click", (e) => answer(e, false));
  (document.body ?? document.documentElement).append(host);
  shown = { host, id: bar.id };
}

let refreshRevision = 0;
async function refreshBar() {
  const revision = ++refreshRevision;
  const bar = await ask<Bar | null>({ op: "pending_bar", page }).catch(() => null);
  if (revision !== refreshRevision) return;
  if (bar) showBar(bar);
  else shown?.host.remove();
}

if (window.top === window) {
  chrome.runtime.onMessage.addListener((m: { op?: string }, sender) => {
    if (sender.id === chrome.runtime.id && m?.op === "refresh_bar") void refreshBar();
  });
  window.addEventListener("pagehide", () => {
    refreshRevision++;
    shown?.host.remove();
  });
  window.addEventListener("pageshow", () => void refreshBar());
  // A same-origin page loaded by form submission can pick up the pending capture.
  void refreshBar();
}
