// The options page: saving logins and the menu at login fields (both need access to all
// websites), and the pairing.

import { ask, type Op, type StatusView } from "./messages";

interface Feature {
  box: HTMLInputElement;
  note: HTMLElement;
  name: string;
  enabled: Op;
  set: (on: boolean) => Op;
}
const feature = (id: string, name: string, enabled: Op, set: (on: boolean) => Op): Feature =>
  ({ box: document.getElementById(id) as HTMLInputElement, note: document.getElementById(`${id}-note`)!, name, enabled, set });
const features = [
  feature("save", "Saving", { op: "save_enabled" }, (on) => ({ op: "set_save_enabled", on })),
  feature("suggest", "The menu", { op: "suggest_enabled" }, (on) => ({ op: "set_suggest_enabled", on })),
];
const pairing = document.getElementById("pairing")!;
const forget = document.getElementById("forget") as HTMLButtonElement;

async function refresh() {
  for (const f of features) f.box.checked = await ask<boolean>(f.enabled).catch(() => false);
  const st = await ask<StatusView>({ op: "status" }).catch(() => null);
  const paired = st && !["not_paired", "pairing", "no_host", "not_running"].includes(st.state);
  const { client } = await chrome.storage.local.get("client");
  pairing.textContent = paired
    ? "This browser is paired with Rootvault."
    : client
      ? "This browser is paired; Rootvault is not reachable right now."
      : "This browser is not paired yet. Open the Rootvault button in the toolbar to pair it.";
  forget.disabled = !client;
}

const allSites = { origins: ["<all_urls>"] };

async function change(f: Feature) {
  const on = f.box.checked;
  // One at a time: they share the permission.
  for (const x of features) x.box.disabled = true;
  f.note.textContent = "";
  try {
    // Request during the click that turns it on.
    if (on && !(await chrome.permissions.request(allSites))) {
      f.box.checked = false;
      f.note.textContent = `${f.name} needs access to all websites, which was not given.`;
      return;
    }
    f.box.checked = await ask<boolean>(f.set(on));
  } catch (e) {
    f.box.checked = await ask<boolean>(f.enabled).catch(() => false);
    f.note.textContent = e instanceof Error ? e.message : String(e);
  } finally {
    if (!features.some((x) => x.box.checked)) await chrome.permissions.remove(allSites).catch(() => false);
    for (const x of features) x.box.disabled = false;
  }
}
for (const f of features) f.box.addEventListener("change", () => void change(f));

forget.addEventListener("click", async () => {
  await ask({ op: "forget" });
  refresh();
});

refresh();
