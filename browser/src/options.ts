// The options page: saving logins (needs access to all websites) and the pairing.

import { ask, type StatusView } from "./messages";

const save = document.getElementById("save") as HTMLInputElement;
const saveNote = document.getElementById("save-note")!;
const pairing = document.getElementById("pairing")!;
const forget = document.getElementById("forget") as HTMLButtonElement;

async function refresh() {
  save.checked = await ask<boolean>({ op: "save_enabled" }).catch(() => false);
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

const savePermission = { origins: ["<all_urls>"] };
save.addEventListener("change", async () => {
  const on = save.checked;
  save.disabled = true;
  saveNote.textContent = "";
  try {
    // Request during the click that turns saving on.
    if (on && !(await chrome.permissions.request(savePermission))) {
      save.checked = false;
      saveNote.textContent = "Saving needs access to all websites, which was not given.";
      return;
    }
    save.checked = await ask<boolean>({ op: "set_save_enabled", on });
  } catch (e) {
    save.checked = await ask<boolean>({ op: "save_enabled" }).catch(() => false);
    saveNote.textContent = e instanceof Error ? e.message : String(e);
  } finally {
    if (!save.checked) await chrome.permissions.remove(savePermission).catch(() => false);
    save.disabled = false;
  }
});

forget.addEventListener("click", async () => {
  await ask({ op: "forget" });
  refresh();
});

refresh();
