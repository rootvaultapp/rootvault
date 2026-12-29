// Builds the extension for both browser families: dist/firefox and dist/chromium.
// Usage: node build.mjs [--zip] [--test]
// --test builds dist-test/ for tools/browser-test: access to all sites granted at install
// (no permission prompt to click), the popup takes ?tab=<id> to act on another tab, and
// the shadow roots of the save bar and the menu are open so the test can find their buttons.
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const TEST = process.argv.includes("--test");
const pkg = JSON.parse(readFileSync("package.json", "utf8"));
// 0.1.<build number>, like the Android app's versionCode: every published build is newer
// than the last. tools/release/browser.sh passes it in; reviewers of the source zip
// (no git there) set ROOTVAULT_EXT_VERSION to the version they check.
// Git runs the script, as it brings a shell on Windows too.
function buildNumber() {
  try {
    return execFileSync("git", ["-c", "alias.build-number=!./tools/release/build-number.sh", "build-number"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return "0";
  }
}
const version = process.env.ROOTVAULT_EXT_VERSION || `0.1.${buildNumber()}`;
if (!/^\d+(\.\d+){1,3}$/.test(version)) throw new Error(`bad version ${version}`);
// Signed builds update themselves from here.
const UPDATE_URL = "https://rootvault.sprei.cloud/browser/updates.json";

// Fixed public key: keeps the Chromium extension id gdoefenklgcpeddemhaknmaimgfbdddl
// (core browser::CHROMIUM_ID), which the native host manifest names.
const CHROMIUM_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA/N5tbngIRYs7tBvCPdFEMrdXRIL/145K3iR5v6YhAv/9E+yl8GLbHGn71+jnVyuhK+BCa3y/vCGGIwJxBQ/zPaLaRXPUOLOxURihuNgjo/8ca+9sCAy2paWuiwbq0q0Qb/Ed0q6KaBQXR4cvArgVE5hbkIvc5GewhwycA0r9c6w/8NZ5Hq0vMQQwgdj4qf0OG14PVz2SDuyUc4zVWHWZ51Expa4vJ3nwdmMky++ScQP6xcrGvk6pn5NqDhIFrOaEqOKrahCRsLqPw6183rvjBJ/ib5KEnpaUvxl8ZeM4mP7gJmneDTsw3FIs0SY4fovGD+ifFCIgtk13dJV5pOlriQIDAQAB";

const base = {
  manifest_version: 3,
  name: "Rootvault",
  version,
  description: "Fill and save logins with the Rootvault password manager on this computer.",
  icons: { 16: "icons/icon-16.png", 32: "icons/icon-32.png", 48: "icons/icon-48.png", 96: "icons/icon-96.png", 128: "icons/icon-128.png" },
  action: { default_popup: "popup.html", default_title: "Rootvault", default_icon: { 16: "icons/icon-16.png", 32: "icons/icon-32.png" } },
  permissions: ["nativeMessaging", "activeTab", "scripting", "storage"],
  optional_host_permissions: ["<all_urls>"],
  options_ui: { page: "options.html", open_in_tab: false },
  commands: { _execute_action: { suggested_key: { default: "Ctrl+Shift+L" }, description: "Open Rootvault" } },
};

const targets = {
  firefox: {
    ...base,
    background: { scripts: ["background.js"] },
    browser_specific_settings: {
      gecko: {
        id: "rootvault@rootvaultapp.github.io",
        strict_min_version: "142.0",
        update_url: UPDATE_URL,
        data_collection_permissions: { required: ["none"] },
      },
    },
  },
  chromium: { ...base, background: { service_worker: "background.js" }, minimum_chrome_version: "120", key: CHROMIUM_KEY },
};

for (const [name, manifest] of Object.entries(targets)) {
  if (TEST) manifest.host_permissions = ["<all_urls>"];
  const out = `${TEST ? "dist-test" : "dist"}/${name}`;
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  await build({
    entryPoints: ["src/background.ts", "src/popup.ts", "src/options.ts", "src/fill.ts", "src/save.ts", "src/suggest.ts"],
    outdir: out,
    bundle: true,
    format: "iife",
    target: "es2022",
    legalComments: "none",
    minifySyntax: true,
    define: { TEST_BUILD: String(TEST) },
    logLevel: "warning",
  });
  cpSync("static", out, { recursive: true });
  writeFileSync(`${out}/manifest.json`, JSON.stringify(manifest, null, 2) + "\n");
  if (process.argv.includes("--zip")) {
    execFileSync("zip", ["-qr", `../rootvault-${name}-${version}.zip`, "."], { cwd: out });
  }
}
console.log(`built ${pkg.name} ${version}${TEST ? " (test build)" : ""}`);
