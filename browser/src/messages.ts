// Messages between the extension's pages (popup, options, content scripts) and the
// background, and the answers' shapes.

import type { PairingCode } from "./pairing";

export type State = "no_host" | "not_running" | "not_paired" | "pairing" | "locked" | "no_vault" | "ready" | "error";

export interface StatusView {
  state: State;
  vault?: string | null;
  /** The code shown while a pairing waits for the user in the app. */
  code?: PairingCode;
  message?: string;
  /** Which Rootvault app answers: the desktop app or the terminal UI (unlocked in its terminal). */
  app?: "desktop" | "terminal";
}

export interface LoginSummary {
  id: string;
  title: string;
  username: string;
  has_username?: boolean;
  url: string;
  totp: boolean;
  fits: boolean;
}

export interface Logins {
  logins: LoginSummary[];
  more: boolean;
}

export type Op =
  | { op: "status" }
  | { op: "pair"; name: string }
  | { op: "forget" }
  | { op: "launch" }
  | { op: "unlock" }
  | { op: "matches"; url: string }
  | { op: "search"; query: string }
  | { op: "fill_page"; tabId: number; url: string }
  | { op: "fill" | "fill_code"; item: string; tabId: number; url: string; page: string; confirmation?: string }
  | { op: "copy"; item: string; field: "username" | "password" | "totp" }
  | { op: "generate"; tabId: number; url: string; page: string }
  | { op: "save_enabled" }
  | { op: "set_save_enabled"; on: boolean }
  | { op: "suggest_enabled" }
  | { op: "set_suggest_enabled"; on: boolean }
  | { op: "redirected_save"; tabId: number }
  | { op: "redirected_save_answer"; tabId: number; id: string; action: Bar["action"]; accept: boolean }
  // From the save script:
  | { op: "captured"; page: string; url: string; username: string; password: string }
  | { op: "pending_bar"; page: string }
  | { op: "save_answer"; id: string; page: string; accept: boolean }
  // From the suggest script:
  | { op: "suggest"; url: string }
  | { op: "suggest_fill"; url: string; item: string }
  | { op: "suggest_unlock" };

export type Answer<T = unknown> = { ok: true; value: T } | { ok: false; code: string; message: string };

export interface FillResult {
  /** The login is for another site: ask first, nothing was filled. */
  confirm?: { id: string; url: string };
  filled: number;
  totpCopied: boolean;
}

/** What the save bar shows. */
export interface Bar {
  id: string;
  action: "new" | "update" | "unknown";
  title: string;
  username: string;
  message?: string;
}

export interface RedirectedSave extends Bar {
  origin: string;
}

export interface SaveAnswer {
  done: boolean;
  message?: string;
}

/** What the menu at a login field shows. */
export type Suggestions = { state: "ready"; logins: LoginSummary[] } | { state: "locked"; app: "desktop" | "terminal" };

export async function ask<T>(msg: Op): Promise<T> {
  const a = (await chrome.runtime.sendMessage(msg)) as Answer<T> | undefined;
  if (!a) throw new Error("The extension's background did not answer.");
  if (!a.ok) throw Object.assign(new Error(a.message), { code: a.code });
  return a.value;
}
