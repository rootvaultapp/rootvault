# Rootvault browser extension

> [!WARNING]
> **Experimental software. No human has reviewed the code.**
> We strongly advise against using Rootvault as your password manager at this stage.
> Bugs could expose your secrets or lock you out of your vault. Test only with made-up data.
> Use a separate browser profile with no saved passwords or active sessions.

Fills and saves logins with the Rootvault desktop app or the terminal UI (`rootvault-tui`) on the same computer (design: `docs/design.md` §15). The extension holds no vault data and no keys: it talks to `rootvault-native-host`, which the browser starts and which relays to the running app.

## Build

```sh
npm ci            # once
npm run build     # dist/firefox and dist/chromium, version 0.1.<build number>
npm run check     # type check
npm test          # unit tests (pairing code must match the Rust core)
npm run lint      # web-ext lint of the Firefox build
```

Without git (the source zip that Mozilla's reviewers get) set the version to the one under review: `ROOTVAULT_EXT_VERSION=0.1.220 npm run build`. The build is otherwise the same.

## Install (Firefox, Zen, LibreWolf)

Open <https://rootvault.sprei.cloud/browser/> and click *Install*. The add-on is signed by Mozilla (unlisted: not in the add-on store) and updates itself from `https://rootvault.sprei.cloud/browser/updates.json`. Then continue with steps 1, 3 and 4 below.

## Release files

`tools/release/browser.sh` builds the current commit into `dist/`: one zip for Firefox-based browsers, one for Chromium-based browsers, and the source zip that Mozilla's reviewers get. The zips are unsigned. The maintainer has the Firefox zip's contents signed by Mozilla and publishes them at the address above. To distribute your own build, use an add-on id of your own (`browser_specific_settings` in `build.mjs`, `FIREFOX_ID` in `crates/rootvault-core/src/browser.rs`) and your own update address.

## Use it (development)

1. Desktop app: Settings → **Browser extension** on; or in `rootvault-tui`: `B`, Enter. That writes the native host manifests: always the shared one for Firefox-based browsers (`~/.mozilla/native-messaging-hosts`), one for each Chromium-based browser found, and one in every folder added under *Other Chromium-based browsers* (TUI: `B`, then `a`) for forks that keep their `NativeMessagingHosts` elsewhere. `rootvault-native-host --install` does the same from a terminal.
2. Load the extension:
   * **Firefox, Zen, LibreWolf:** `about:debugging` → This Firefox → *Load Temporary Add-on…* → `dist/firefox/manifest.json`. A temporary add-on is gone after a restart; for a permanent one install the signed build (above). Remove the signed one first: both have the same id.
   * **Chromium, Chrome, Brave, Thorium, Vivaldi:** `chrome://extensions` → Developer mode → *Load unpacked* → `dist/chromium`. The fixed key in the manifest keeps the id `gdoefenklgcpeddemhaknmaimgfbdddl` that the host manifest allows.
3. Click the Rootvault button in the toolbar, pair the browser (compare the emoji grid and letters with the ones the app shows, click Allow there). If the popup says *Connector missing*, the browser found no manifest: check step 1, or add the browser's folder.
4. Two things are off until you switch them on in the extension's settings, because they need access to all websites: saving typed logins, and a menu with your logins when you click a login field. Without the menu, open the popup with the toolbar button or Ctrl+Shift+L. A website can notice the menu, and a hostile one can try to trick you into a click on it; design.md §15 says what the extension does about that.

## End-to-end tests

`node tools/browser-test/run.mjs [chromium|firefox|zen|edge|all]` runs the test build (`npm run build -- --test`, in `dist-test/`) in a headless browser with a throwaway profile, against the real native host and a test vault served by `cargo run -p rootvault-core --example browser_test_server`. Nothing outside a temporary directory is touched.

On Windows the browsers find the host only through the registry, so the test registers its own copy with `--install` and then puts the earlier registration of your account back, also after Ctrl+C. If the test was killed, the next run does that first. `ROOTVAULT_TEST_CHROMIUM`, `_FIREFOX`, `_ZEN` and `_EDGE` name the program to test, for example an unpacked [Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/).
