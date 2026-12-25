# Rootvault for Android

> [!WARNING]
> **Experimental software. No human has reviewed the code.**
> We strongly advise against using Rootvault as your password manager at this stage.
> Bugs could expose your secrets or lock you out of your vault. Test only with made-up data.
> Use an emulator and a separate test vault. Keep autofill off on your everyday phone.

Kotlin + Jetpack Compose app over the Rust core (`crates/rootvault-ffi`, UniFFI). Design:
[`docs/design.md`](../docs/design.md) §14.

## What it does (first slice)

* First start: join a vault you already use (the other device approves, both show the same emoji code; or "With QR codes or a file": the phone shows an animated QR code and scans the answer, or swaps files through the share sheet) or create a new one.
* Stores: Nextcloud (log in through the browser, or with an app password), any WebDAV server, S3-compatible storage, or a folder on the phone that a sync app such as Syncthing keeps in step (chosen with the system folder picker). No SFTP.
* Unlock with the master password, then with the fingerprint (strong biometrics; the password is asked again once every 30 days). The keystore is bound to the phone's hardware keystore.
* Item list with search (as on the desktop: title, tags, user name, email, website; `type:NAME` words) and a filter (active / archive / trash, item types, tags with "every tag" or "any of them"), and quick copy of username and password, item details (hidden values, one-time codes, open the website), add and edit items with one-time codes (scan the QR code) and SSH keys ("Generate a new key pair (Ed25519)"). Item menu ⋮: History (earlier values of the title and every field, hidden values revealed only on request, copy, restore one), Archive / Move out of the archive, Move to trash. Vault menu: Archive (archived items, also found by search), Trash (restore within 30 days) and Tags (rename, recolor with a palette color or any #rrggbb, delete, add) and Item types (your own types: create, change, reorder fields, delete; share as JSON files through the file picker or the share menu, import them).
* Wi-Fi networks (vault menu): Rootvault suggests the vault's networks to Android, which then joins them by itself (on by default, a switch per vault; Android asks once), and "Save on this phone" puts them into Android's own list for good, up to 5 per system dialog. Rootvault asks once when new networks arrive. Add a network by scanning its QR code or from a screenshot of it.
* Generator (menu "Generator", and the dice on hidden fields and the drop-downs on username and email fields of the item form): passwords (each character set off, on or exactly N times), passphrases, usernames (any number of digits) and email addresses (plus addresses, random catch-all addresses), presets with a starred default the generator opens with, an editable value rated as you type, the history of generated values, the strength bar and cracking times. Presets, your addresses and the history sync with the vault.
* Autofill in other apps and browsers that support Android autofill: "Fill with Rootvault" on login forms opens a picker (matching websites first); turn it on from the menu ("Fill passwords in other apps"). Rootvault groups native fields within the same container, including simple single-child layout wrappers. In web content it pairs fields only within the same document and HTML form when Android exposes those boundaries. If the pairing is unclear, Rootvault offers the focused field on its own. On sign-up and change-password forms (fields marked as new passwords, or exactly two password fields) it also offers "Generate a password with Rootvault": the generator opens (default preset), and "Use this password" fills the new password and its repeat; it goes into the generator history, and Android offers to save the login once the form is sent.
* Settings: unlock with the master password or a separate passphrase for this phone, fingerprint unlock on or off, when the vault locks (right away, or 1 minute / 5 / 15 minutes / 1 hour / 5 hours / any number of minutes after the app leaves the screen, or only by hand, with a warning), change the master password (applies to all devices).
* Paper backups (Devices): choose how the sheet is protected, print it with Android's print dialog or save it as a PDF, and write the key from the screen onto it. "Restore from a paper backup" on the first screen scans the sheet, reads a picture or PDF of it, or takes the typed code. Rootvault offers one after creating a vault.
* Security alerts: the status line opens the list; dismiss a rollback or tamper alert, resolve a fork of the device list (keep one version, merge, or "I did not make this change").
* Saving logins: when you type a login into another app or a browser by hand, Android asks "Save to Rootvault?"; after unlocking, Rootvault saves it as a new login or offers to update a matching one. If the browser's website cannot be verified, you can explicitly save a new login linked to the browser app. Rootvault leaves the website blank and skips website matching.
* Autofill rules per item: linked apps (offered first; picking an item in a new app asks "Remember for this app?", saving a login from an app links it) and the website rule (domain, exact host, never) on the item screen.
* Picking a store the phone knows: the folder of a vault it already uses just opens it; another copy of such a vault (e.g. copied to a USB stick) asks whether to use that copy from now on or keep the old location (all devices must use the same copy).
* A vault folder on a USB stick or memory card that is unplugged (or whose permission Android dropped, or that was moved) is an offline state with a plain hint: cached items stay usable, edits wait on the phone, and the vault syncs by itself when the folder is back; "Choose the folder again" re-picks it.
* A sync that cannot reach the store (offline, or a USB stick that is out) shows a "Sync failed" dialog when you start it yourself; a background sync shows it once when the store goes away.
* Devices: approve or reject devices that ask to join, scan a new device's QR code or open its request file, remove devices (with the master password), and the history of every change of the devices and the master password, newest first.
* Locks when the screen turns off (switch "Lock with the phone" in Settings, on by default), and after the time chosen in Settings once the app has left the screen (default: one minute). A locked app opens the fingerprint prompt again when it comes back to the front. No screenshots. Rootvault marks copied secrets as sensitive to hide the Android clipboard preview on supported versions, and clears them after the time chosen in Settings (default 30 seconds, any number of seconds, or never) and when the vault locks. While Rootvault is on the screen it clears only its own copy. Android lets an app read the clipboard only while it is in focus and has no call to clear a clip only if it is still the app's own, so in the background Rootvault clears whatever is on the clipboard at that moment; Settings says so. If Android closes Rootvault before the time is up, the secret stays until Android removes it.

## Build

Toolchain (outside the repository; `env.sh` points at it):

* a separate rustup in `~/.local/share/rootvault-android/{rustup,cargo}` with the targets `aarch64-linux-android` and `x86_64-linux-android`, and `cargo-ndk`
* Android SDK in `~/Android/Sdk` with `platforms;android-37.0`, `build-tools;36.0.0`, `ndk;29.0.14206865`, `cmdline-tools;latest`
* JDK 21 (`/usr/lib/jvm/java-21-openjdk`)

```sh
. android/env.sh
cd android
./gradlew :app:assembleRelease   # app/build/outputs/apk/release/app-arm64-v8a-release.apk (phones), -universal-, -x86_64-
./gradlew assembleDebug       # screenshots allowed, for the emulator
```

Gradle runs `build-rust.sh` first (the Rust library for arm64 and x86_64, and the Kotlin bindings); `ROOTVAULT_SKIP_RUST=1` skips it when only Kotlin changed.

Release builds use the key configured in `~/.local/share/rootvault-android/signing.properties` and are unsigned when it is absent. Use `assembleDebug` for local builds signed with the debug key. A phone accepts updates only with the same app signing key.

`tools/release/android.sh` builds signed release APKs of the current commit into `dist/` with a rising version code and checks their signatures. Set `ROOTVAULT_APK_SIGNER_SHA256` to your certificate's SHA-256 fingerprint to refuse any other signer. It uses `apksigner` from Android Build Tools 36.0.0; set `ROOTVAULT_APKSIGNER` for another installation.

## Install on a phone

Copy `app-arm64-v8a-release.apk` to the phone and open it (allow installing from that app once). Updates install over the old version and keep the data, as long as they are signed with the same key.

## Test on the emulator

Never on a real phone. The test rig in `tools/android-test/`:

* `ui.py` drives the app through `adb` and `uiautomator` (refuses anything that is not an emulator).
* `android/testform` is a tiny app with a login form and a sign-up form (`SignupActivity`: new password + repeat), for autofill tests (not shipped).
* `fake_nextcloud.py` fakes Nextcloud's browser login and proxies WebDAV to rclone.

```sh
. android/env.sh
emulator -avd rootvault-test -no-window -no-audio &
rclone serve webdav /tmp/dav --addr 127.0.0.1:8080 --user test --pass testpass &
adb -s emulator-5554 reverse tcp:8080 tcp:8080     # http is accepted only on loopback
tools/android-test/ui.py tap "Create a new vault"
```

Fingerprints on the emulator: `adb shell locksettings set-pin 1111`, enroll in Settings, and touch with `adb emu finger touch 1`.
