// The toolbar popup: the connection state, the logins for the current tab, search, fill
// and copy. Every value goes through the background and the desktop app.

import { ask, type FillResult, type LoginSummary, type Logins, type RedirectedSave, type SaveAnswer, type StatusView } from "./messages";
import { browserName, type PairingCode } from "./pairing";

const root = document.getElementById("app")!;
const savePanel = document.getElementById("redirected-save")!;
let tab: chrome.tabs.Tab | undefined;
let fillPage: Promise<string | null> = Promise.resolve(null);

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> & { cls?: string } = {}, ...kids: (Node | string)[]) {
  const e = document.createElement(tag);
  const { cls, ...rest } = props;
  Object.assign(e, rest);
  if (cls) e.className = cls;
  e.append(...kids);
  return e;
}

function screen(title: string, text: string, ...actions: Node[]) {
  document.body.classList.remove("vault");
  root.replaceChildren(el("div", { cls: "screen" }, el("h1", {}, title), el("p", { cls: "muted" }, text), ...actions));
}

/** The pairing code as the app shows it: a 3×3 emoji grid and the letters under it. */
function codeView(code: PairingCode | undefined): HTMLElement {
  const grid = el("div", { cls: "code-grid", ariaLabel: "Pairing code" }, ...(code?.emojis ?? []).map((e) => el("span", {}, e)));
  return el("div", { cls: "code" }, grid, el("p", { cls: "code-letters" }, code?.letters ?? ""));
}

function button(label: string, onClick: (e: MouseEvent) => void, primary = true) {
  const b = el("button", { cls: primary ? "primary" : "" }, label);
  b.addEventListener("click", onClick);
  return b;
}

let notice: HTMLElement | null = null;
function say(text: string, kind: "info" | "error" = "info") {
  notice?.remove();
  notice = el("p", { cls: `notice ${kind}`, role: "status" }, text);
  root.append(notice);
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

async function render() {
  let st: StatusView;
  try {
    st = await ask<StatusView>({ op: "status" });
  } catch (e) {
    screen("Rootvault", errorText(e), button("Try again", render));
    return;
  }
  switch (st.state) {
    case "no_host":
      return connectorScreen(st.message);
    case "not_running":
      screen("Rootvault is closed", "The connector works, but the Rootvault app is not running. Start it to fill and save logins.", button("Start Rootvault", launch));
      return;
    case "not_paired":
      return pairScreen(st.message);
    case "pairing":
      screen("Compare the code", "Rootvault shows a code now. If it is the same as this one, click Allow there.", codeView(st.code), el("p", { cls: "muted small" }, "Waiting for Rootvault…"));
      return;
    case "locked":
      if (st.app === "terminal") {
        // A terminal cannot be brought to the front; the TUI only rings its bell.
        screen("Rootvault is locked", "Unlock it in the terminal where rootvault-tui runs. This popup updates once it is unlocked.", button("Check again", render));
        void ask({ op: "unlock" }).catch(() => {});
        return;
      }
      screen("Rootvault is locked", "Unlock it in the Rootvault window, then open this again.", button("Unlock", unlock));
      return;
    case "no_vault":
      screen("No vault open", st.app === "terminal" ? "Open a vault in rootvault-tui to see its logins here." : "Open a vault in Rootvault to see its logins here.", button("Check again", render));
      return;
    case "error":
      screen("Something went wrong", st.message ?? "", button("Try again", render));
      return;
    case "ready":
      return vaultScreen(st.vault ?? "");
  }
}

/** The browser cannot start rootvault-native-host: Rootvault never set it up for this
 * browser, or the browser looks for it in a folder Rootvault does not know. */
function connectorScreen(detail?: string) {
  const chromium = !/Firefox\//.test(navigator.userAgent);
  // Windows browsers find the connector through the registry.
  const [files, place] = /Windows/.test(navigator.userAgent) ? ["looks for its connectors in a registry key", "key"] : ["keeps its connector files in a folder", "folder"];
  const steps = el(
    "ol",
    { cls: "steps" },
    el("li", {}, "Open Rootvault on this computer and switch on Settings → Browser extension (in rootvault-tui: press B)."),
    el("li", {}, chromium
      ? `Is it on already? Then this browser ${files} Rootvault does not know. Add the browser's NativeMessagingHosts ${place} under Settings → Browser extension → Other Chromium-based browsers (rootvault-tui: B, then a).`
      : "Is it on already? Then switch it off and on again once, so Rootvault writes the connector file again."),
  );
  screen(
    "Connector missing",
    "This browser cannot find the small Rootvault connector it needs to talk to the app. Rootvault itself may be running.",
    steps,
    button("Check again", render),
  );
  if (detail) root.append(el("p", { cls: "muted small detail" }, detail));
}

async function launch() {
  try {
    await ask({ op: "launch" });
  } catch (e) {
    if ((e as { code?: string }).code === "no_host") return connectorScreen(errorText(e));
    say(errorText(e), "error");
    return;
  }
  screen("Starting Rootvault…", "This takes a moment.");
  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 1000));
    const st = await ask<StatusView>({ op: "status" }).catch(() => null);
    if (st && st.state !== "not_running") return render();
  }
  render();
}

async function unlock() {
  try {
    await ask({ op: "unlock" });
    screen("Unlock in Rootvault", "The Rootvault window shows the unlock screen. This popup updates once it is unlocked.");
  } catch (e) {
    say(errorText(e), "error");
  }
}

function pairScreen(message?: string) {
  const name = el("input", { type: "text", value: browserName(navigator.userAgent), id: "name" });
  const form = el(
    "form",
    { cls: "screen" },
    el("h1", {}, "Pair this browser"),
    el("p", { cls: "muted" }, "Rootvault fills and saves logins only for browsers you allowed. Give this browser a name; Rootvault will ask you to allow it."),
    el("label", { htmlFor: "name" }, "Name"),
    name,
    el("button", { cls: "primary", type: "submit" }, "Pair"),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await ask({ op: "pair", name: name.value });
      render();
    } catch (err) {
      say(errorText(err), "error");
    }
  });
  document.body.classList.remove("vault");
  root.replaceChildren(form);
  if (message) say(message, "error");
  name.select();
}

// ---- the vault

function siteOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

async function vaultScreen(vault: string) {
  const url = tab?.url ?? "";
  const web = /^https?:/.test(url);
  const search = el("input", { type: "search", placeholder: "Search logins", ariaLabel: "Search logins" });
  const list = el("div", { cls: "list" });
  const heading = el("h2", {}, web ? `For ${siteOf(url)}` : "Search your logins");
  document.body.classList.add("vault");
  const extra: Node[] = [];
  if (web) {
    const gen = button("Generate a password for this page", () => void doGenerate(), false);
    gen.classList.add("generate");
    gen.title = "For a sign-up or change-password form: Rootvault fills a new password into it";
    extra.push(gen);
  }
  root.replaceChildren(el("header", {}, el("span", { cls: "vault" }, vault), el("a", { href: "#", id: "options" }, "Settings")), search, heading, list, ...extra);
  document.getElementById("options")!.addEventListener("click", (e) => {
    e.preventDefault();
    chrome.runtime.openOptionsPage();
  });

  const show = (found: Logins, empty: string) => {
    list.replaceChildren(...found.logins.map((l, i) => row(l, i === 0)));
    if (found.logins.length === 0) list.append(el("p", { cls: "muted" }, empty));
    if (found.more) list.append(el("p", { cls: "muted small" }, "More logins match; type more of the name to narrow the list."));
  };
  let revision = 0;
  const refresh = async (request: number) => {
    const query = search.value.trim();
    heading.textContent = query ? "Search results" : web ? `For ${siteOf(url)}` : "Search your logins";
    if (!query && !web) return;
    try {
      const result = await ask<Logins>(query ? { op: "search", query } : { op: "matches", url });
      if (request === revision && list.isConnected) {
        show(result, query ? "Nothing found." : "No login for this site. Search for one above.");
      }
    } catch (e) {
      if (request === revision && list.isConnected) say(errorText(e), "error");
    }
  };
  let timer: ReturnType<typeof setTimeout> | undefined;
  search.addEventListener("input", () => {
    const request = ++revision;
    list.replaceChildren();
    clearTimeout(timer);
    timer = setTimeout(() => refresh(request), 150);
  });
  search.addEventListener("keydown", (e) => {
    if (e.key === "Enter") (list.querySelector("button.fill") as HTMLButtonElement | null)?.click();
  });
  search.focus();
  await refresh(revision);
}

function row(l: LoginSummary, first: boolean): HTMLElement {
  const fill = el("button", { cls: `fill ${first ? "primary" : ""}`, title: "Fill user name and password" }, "Fill");
  fill.addEventListener("click", () => doFill(l, "fill"));
  const more = el("details", { cls: "more" }, el("summary", { title: "More", ariaLabel: `More for ${l.title}` }, "⋯"));
  const menu = el("div", { cls: "menu" });
  const item = (label: string, f: () => void) => {
    const b = el("button", {}, label);
    b.addEventListener("click", () => {
      more.open = false;
      f();
    });
    menu.append(b);
  };
  if (l.has_username ?? Boolean(l.username)) item("Copy user name", () => copy(l, "username"));
  item("Copy password", () => copy(l, "password"));
  if (l.totp) {
    item("Copy one-time code", () => copy(l, "totp"));
    item("Fill one-time code", () => doFill(l, "fill_code"));
  }
  more.append(menu);
  // Near the bottom of the list the menu opens upwards, so it stays inside the popup.
  more.addEventListener("toggle", () => {
    if (!more.open) return;
    menu.classList.remove("up");
    const list = more.closest(".list");
    if (list && menu.getBoundingClientRect().bottom > list.getBoundingClientRect().bottom) menu.classList.add("up");
  });
  const text = el("div", { cls: "text" }, el("span", { cls: "title" }, l.title || "(no title)"), el("span", { cls: "user muted" }, l.username || siteOf(l.url)));
  return el("div", { cls: "row" }, text, fill, more);
}

async function copy(l: LoginSummary, field: "username" | "password" | "totp") {
  try {
    await ask({ op: "copy", item: l.id, field });
    say(field === "username" ? "User name copied." : field === "password" ? "Password copied; Rootvault clears the clipboard later." : "One-time code copied.");
  } catch (e) {
    say(errorText(e), "error");
  }
}

async function doFill(l: LoginSummary, op: "fill" | "fill_code", confirmation?: string) {
  if (tab?.id === undefined || !tab.url) return;
  const page = await fillPage;
  if (!page) return say("Rootvault cannot fill on this page. Copy the values instead (⋯).", "error");
  try {
    const r = await ask<FillResult>({ op, item: l.id, tabId: tab.id, url: tab.url, page, confirmation });
    if (r.confirm) return confirmOtherSite(l, op, r.confirm);
    if (r.filled === 0) {
      return say(op === "fill" ? "No login form found on this page. Copy the values instead (⋯)." :
        "No field for a one-time code found. Copy it instead.", "error");
    }
    say(r.totpCopied ? "Filled. The one-time code is copied." : "Filled.");
    setTimeout(() => window.close(), r.totpCopied ? 1400 : 400);
  } catch (e) {
    say(errorText(e), "error");
  }
}

async function doGenerate() {
  if (tab?.id === undefined || !tab.url) return;
  const page = await fillPage;
  if (!page) return say("Rootvault cannot fill on this page.", "error");
  try {
    const r = await ask<{ filled: number }>({ op: "generate", tabId: tab.id, url: tab.url, page });
    if (r.filled === 0) {
      return say("No field for a new password found on this page. Use the generator in Rootvault and copy the password.", "error");
    }
    say("New password filled. Rootvault keeps it in the generator history until you save the login.");
    setTimeout(() => window.close(), 1800);
  } catch (e) {
    say(errorText(e), "error");
  }
}

function confirmOtherSite(l: LoginSummary, op: "fill" | "fill_code", confirmation: NonNullable<FillResult["confirm"]>) {
  notice?.remove();
  const itemSite = siteOf(l.url) || "another site";
  const value = op === "fill" ? "login" : "one-time code";
  notice = el(
    "div",
    { cls: "notice warn", role: "alertdialog" },
    el("p", {}, `This ${value} is for ${itemSite}. Fill it into ${confirmation.url}?`),
    button("Fill anyway", () => doFill(l, op, confirmation.id)),
    button("Cancel", () => notice?.remove(), false),
  );
  root.append(notice);
}

let saveRevision = 0;
let answeringSave = false;
async function showRedirectedSave(message?: string) {
  const tabId = tab?.id;
  if (tabId === undefined || answeringSave) return;
  const revision = ++saveRevision;
  const pending = await ask<RedirectedSave | null>({ op: "redirected_save", tabId }).catch(() => null);
  if (revision !== saveRevision || answeringSave) return;
  const panel = el("div", { cls: "notice" });
  if (pending) {
    const update = pending.action === "update";
    panel.append(
      el("h2", {}, update ? "Update saved password?" : "Save submitted login?"),
      el("p", {}, "Original sign-in site ", el("strong", {}, pending.origin)),
    );
    if (update) panel.append(el("p", {}, `Rootvault login “${pending.title}”`));
    if (pending.username) panel.append(el("p", {}, pending.username));
    const answer = async (e: MouseEvent, accept: boolean) => {
      if (!e.isTrusted || answeringSave || revision !== saveRevision) return;
      answeringSave = true;
      yes.disabled = no.disabled = true;
      let result: SaveAnswer;
      try {
        result = await ask<SaveAnswer>({ op: "redirected_save_answer", tabId, id: pending.id, action: pending.action, accept });
      } catch (err) {
        result = { done: false, message: errorText(err) };
      } finally {
        answeringSave = false;
      }
      void showRedirectedSave(result.message);
    };
    const yes = button(update ? "Update" : pending.action === "unknown" ? "Continue" : "Save", (e) => void answer(e, true));
    const no = button("Not now", (e) => void answer(e, false), false);
    panel.append(yes, no);
  }
  if (message) panel.append(el("p", { role: "status" }, message));
  savePanel.replaceChildren(panel);
  savePanel.hidden = !pending && !message;
}

chrome.runtime.onMessage.addListener((m: { op?: string; tabId?: number }) => {
  if (m?.op === "changed") render();
  if (m?.op === "redirected_save_changed" && m.tabId === tab?.id) void showRedirectedSave();
});

(async () => {
  const forced = TEST_BUILD ? Number(new URLSearchParams(location.search).get("tab")) : 0;
  [tab] = forced ? [await chrome.tabs.get(forced)] : await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id !== undefined && tab.url && /^https?:/.test(tab.url)) {
    fillPage = ask<string>({ op: "fill_page", tabId: tab.id, url: tab.url }).catch(() => null);
  }
  void showRedirectedSave();
  render();
})();
