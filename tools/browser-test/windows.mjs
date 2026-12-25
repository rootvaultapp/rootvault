// The Windows side of run.mjs: where browsers are, how to end them, and how to put the
// native host registration of this user back exactly as it was.
//
// Browsers on Windows find native hosts only through the registry of the user, so the test
// cannot keep the registration inside its temporary directory as on Linux. It saves what
// `rootvault-native-host --install` is about to replace and restores it at the end, also
// after Ctrl+C or an error. A run that was killed leaves the copy behind; the next run
// restores from it before it does anything else.

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, rmdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export const WINDOWS = process.platform === "win32";

const system32 = (program) => join(process.env.SystemRoot ?? "C:\\Windows", "System32", program);

// ---------------------------------------------------------------- programs

const PLACES = {
  chromium: ["Google\\Chrome\\Application\\chrome.exe", "Chromium\\Application\\chrome.exe"],
  edge: ["Microsoft\\Edge\\Application\\msedge.exe"],
  firefox: ["Mozilla Firefox\\firefox.exe"],
  zen: ["Zen Browser\\zen.exe"],
};

/** The usual place of a browser, or null when it is not there. */
export function installed(name) {
  const roots = [process.env.ProgramFiles, process.env["ProgramFiles(x86)"], process.env.LOCALAPPDATA].filter(Boolean);
  return PLACES[name].flatMap((p) => roots.map((r) => join(r, p))).find((p) => existsSync(p)) ?? null;
}

// ---------------------------------------------------------------- processes

/** The ids of the running processes of the program at `path`. */
export function processesOf(path) {
  const script = "Get-Process | Where-Object { $_.Path -eq $env:ROOTVAULT_TEST_PROGRAM } | ForEach-Object { $_.Id }";
  const out = execFileSync(system32("WindowsPowerShell\\v1.0\\powershell.exe"), ["-NoProfile", "-NonInteractive", "-Command", script], {
    encoding: "utf8",
    env: { ...process.env, ROOTVAULT_TEST_PROGRAM: path },
    stdio: ["ignore", "pipe", "ignore"],
  });
  return out.split(/\s+/).filter(Boolean).map(Number);
}

export function isRunning(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** End a process the test started, with its children. */
export function killTree(pid) {
  try {
    execFileSync(system32("taskkill.exe"), ["/PID", String(pid), "/T", "/F"], { stdio: "ignore" });
  } catch {
    // It ended by itself.
  }
}

// ---------------------------------------------------------------- the registry

function reg(...args) {
  return execFileSync(system32("reg.exe"), args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

function keyExists(key) {
  try {
    reg("query", key);
    return true;
  } catch {
    return false;
  }
}

/**
 * The profile's name in Chromium-based browsers. They keep checksums of some settings in the
 * registry under this name alone, wherever the profile's folder is: with the usual name
 * "Default" the test would overwrite those of the user's own profile.
 */
export const PROFILE = "rootvault-browser-test";

/** Remove the checksums of the test's profile. */
export function forgetProfile() {
  for (const browser of ["Google\\Chrome", "Google\\Chrome for Testing", "Chromium", "Microsoft\\Edge"]) {
    const key = `HKCU\\Software\\${browser}\\PreferenceMACs\\${PROFILE}`;
    if (keyExists(key)) reg("delete", key, "/f");
  }
}

/** `key` and the keys above it, without the root `HKCU\Software`. */
function withParents(key) {
  const parts = key.split("\\");
  return parts.map((_, i) => parts.slice(0, parts.length - i).join("\\")).filter((k) => k.split("\\").length > 2);
}

const MANIFESTS = join(process.env.LOCALAPPDATA ?? "", "rootvault", "native-messaging");
const FILES = ["firefox.json", "chromium.json"].map((f) => join(MANIFESTS, f));
/** Written when the host is registered. */
export const HOST_FILE = FILES[0];
const BACKUP = join(process.env.LOCALAPPDATA ?? "", "rootvault-browser-test");
const STATE = join(BACKUP, "state.json");

/** Put everything back that `guardRegistration` recorded, if there is a record. */
function restore() {
  if (!existsSync(BACKUP)) return;
  // Without a complete record nothing was changed yet.
  if (existsSync(STATE)) {
    const state = JSON.parse(readFileSync(STATE, "utf8"));
    for (const { key, file, missing } of state.keys) {
      if (keyExists(key)) reg("delete", key, "/f");
      if (file) reg("import", join(BACKUP, file));
      // Keys that did not exist before, from the inside out. `reg delete` takes subkeys
      // along, so one that something else uses by now (Firefox keeps settings below
      // Software\Mozilla) stays.
      for (const k of missing) if (keyExists(k) && reg("query", k).trim() === "") reg("delete", k, "/f");
    }
    for (const { path, file } of state.files) {
      if (file) {
        mkdirSync(dirname(path), { recursive: true });
        cpSync(join(BACKUP, file), path, { preserveTimestamps: true });
      } else rmSync(path, { force: true });
    }
    for (const dir of state.missingDirs) {
      try {
        rmdirSync(dir);
      } catch {
        // Not there, or something else is in it.
      }
    }
  }
  rmSync(BACKUP, { recursive: true, force: true });
}

/**
 * Save and remove the registration of the host `hostName` below `browserKeys`, and restore
 * it when this process ends. Fails while another run uses it.
 */
export function guardRegistration(browserKeys, hostName) {
  if (existsSync(STATE)) {
    const { pid } = JSON.parse(readFileSync(STATE, "utf8"));
    if (isRunning(pid)) throw new Error(`another run (process ${pid}) uses the native host registration; its copy is in ${BACKUP}`);
    console.log("restoring the native host registration that an interrupted run left");
  }
  restore();

  mkdirSync(BACKUP);
  const keys = browserKeys.map((browser, i) => {
    const key = `${browser}\\${hostName}`;
    const missing = withParents(key).filter((k) => !keyExists(k));
    if (missing.length) return { key, missing };
    reg("export", key, join(BACKUP, `key-${i}.reg`));
    return { key, file: `key-${i}.reg`, missing };
  });
  const files = FILES.map((path, i) => {
    if (!existsSync(path)) return { path };
    cpSync(path, join(BACKUP, `file-${i}`), { preserveTimestamps: true });
    return { path, file: `file-${i}` };
  });
  const missingDirs = [MANIFESTS, dirname(MANIFESTS)].filter((d) => !existsSync(d));
  writeFileSync(STATE, JSON.stringify({ pid: process.pid, keys, files, missingDirs }));

  process.on("exit", () => {
    try {
      restore();
    } catch (e) {
      console.error(`could not restore the native host registration: ${e.message}\nthe copy is in ${BACKUP}; the next run tries again`);
      process.exitCode = 1;
    }
  });
  for (const { key, file } of keys) if (file) reg("delete", key, "/f");
  for (const { path } of files) rmSync(path, { force: true });
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"]) process.on(signal, () => process.exit(130));
}
