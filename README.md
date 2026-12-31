# Rootvault

> [!WARNING]
> **Experimental software. No human has reviewed the code.**
> We strongly advise against using Rootvault as your password manager at this stage.
> Bugs could expose your secrets or lock you out of your vault. Test only with made-up data.
> Do not import your existing vault or connect a real account.

Rootvault is an experimental password manager for Linux, Windows and Android. Devices sync through storage you choose, such as a local folder, WebDAV or an S3-compatible bucket. You can try it without running a dedicated Rootvault server.

See the [security policy](SECURITY.md) for testing guidance and how to report a vulnerability. The [design document](docs/design.md) describes the threat model and takes precedence over this README. The [format specification](docs/format.md) describes the bytes stored in a vault.

## Documentation

- [Try a disposable local vault](docs/testing.md) and check what data can leave the test environment.
- [Test two-device sync](docs/test-stores.md) with a dedicated remote store.
- [Contribute and report bugs](CONTRIBUTING.md) or [report a security issue privately](SECURITY.md).
- [How Rootvault was developed](DEVELOPMENT_HISTORY.md): by AI agents, in private until December 2026, with no human code review.

## Try the terminal UI with dummy data

With Rust, Cargo and TPM 2.0 development libraries installed, build just the terminal UI from the repository root. Start in an isolated test account and create a fresh vault in an empty local folder.

```sh
cargo build --locked --release -p rootvault-tui
./target/release/rootvault-tui
```

The TUI runs on its own. On the first start it sets up the device: create a vault, or join one through the shared folder, with request and sign-in files or with a paper backup, and choose whether Rootvault unlocks with the vault's master password or a separate passphrase (bound to the TPM when there is one). Later starts unlock and open the vault, with several vaults the one you had open last. In the vault view:

* `n` adds an item of a built-in or your own item type (create and edit types there too); `e` edits. In the form, **Ctrl+G** fills the selected field: the generator for passwords, usernames and email aliases, or a new Ed25519 key pair on SSH Key items. "+ Add field" adds custom fields of any kind (text, hidden, multiline, URL, email, date, yes/no, one-time code), **Ctrl+T** changes a custom field's kind, and the Tags row picks tags with autocomplete or creates new ones with a color. A title left empty is taken from the URL's host (`github.com`). Notes are edited in a wrapping multi-line editor (Enter new line, ↑↓ move between lines), and every input box has a movable cursor (←→, Home/End, Ctrl+←→ by word, Delete, Ctrl+W/U/K).
* `/` searches title, tags, username, email and URL; `type:login`, `t:note` or `type:"credit card"` in the query keep only items of that type.
* `p` generator (presets, cracking-time meter, synced history), `T` tags, `D` devices (approve pairing requests and request files; `p` makes a paper backup), `S` security (TPM binding, unlock secret, change the master password, Travel Mode), `K` sub-vault links, `W` Watchtower, `E`/`I` export and import, `B` browser extension, `V` switch vault, `f` copy any field, `?` all keys.

### Desktop apps (Linux)

```sh
cargo build --release
./target/release/rootvault gui      # the app that fits your desktop
./target/release/rootvault-gnome    # GTK 4 + libadwaita
./target/release/rootvault-kde      # Qt 6 + Kirigami
```

There are two native apps with the same features: `rootvault-gnome` (GTK 4 + libadwaita) for GNOME and the other GTK desktops, and `rootvault-kde` (Qt 6 + Kirigami) for KDE Plasma and LXQt. `rootvault gui` and the application menu start the one that fits your desktop; set `ROOTVAULT_GUI=gnome` or `ROOTVAULT_GUI=kde` to choose. Building the workspace needs the GTK 4 / libadwaita and the Qt 6 / Kirigami development files; the Arch package splits them into `rootvault-git` and `rootvault-kde-git`. Both apps work on the same installation as the CLI and TUI and support setup, unlocking, the vault picker, device pairing (also with QR codes), paper backups with the system's print dialog, item editing, the generator, tags, item types, import and export, Watchtower, security settings, sub-vaults, alerts and the browser extension. They also sync Wi-Fi networks with NetworkManager: Preferences → Wi-Fi switches on, per vault and per computer, "Save this computer's networks in the vault" and "Set up the vault's networks on this computer" (items of the built-in type Wi-Fi Network). A Wi-Fi QR code from the webcam, a picture or a copied screenshot fills in a new network. On Hyprland, Sway and other wlroots compositors either app runs; put `rootvault lock` in hypridle's `lock_cmd` (or swayidle's `lock` event) so Rootvault locks with the screen.

* **Locking:** it always locks when the computer goes to sleep and when its window is closed. In the preferences you choose whether it also locks after a time without input (default 15 minutes) and when the screen locks (default on).
* **Tray icon:** off by default. With it, closing the window keeps Rootvault in the tray, locked. GNOME shows tray icons only with the AppIndicator extension.
* **Hyprland, Sway and other wlroots compositors:** use the GTK app. Their screen lockers do not tell other apps that the screen locked, so add `rootvault lock` to your idle daemon, e.g. in `~/.config/hypr/hypridle.conf`: `lock_cmd = rootvault lock; pidof hyprlock || hyprlock`. The tray icon shows in bars with a tray module (waybar's `tray`).
* **Search and filters:** the search box looks at title, tags, username, email and URL. The filter button next to it (Ctrl+Shift+F) folds out a panel with chips for the item state (active, archive, trash), the item types and the tags (all or any of them); while the panel is folded in, a line under the search box names the active filters.
* **Clipboard:** copied secrets are cleared after 30 seconds (configurable) and marked so that clipboard histories (KDE's Klipper, and the data-control based ones on Hyprland and Sway) do not keep them.
* **Shortcuts:** Ctrl+N new login, Ctrl+E edit, Ctrl+F search, Ctrl+Shift+F filters, Ctrl+B copy username, Ctrl+Shift+C copy password, Ctrl+T copy one-time code, Ctrl+U open the website, Ctrl+G generator, Ctrl+L lock, Ctrl+, preferences.
* **Build needs** the GTK 4 and libadwaita development files for `rootvault-gnome` (`gtk4 libadwaita` on Arch, `libgtk-4-dev libadwaita-1-dev` on Debian/Ubuntu; libadwaita 1.6 or newer). Emoji pairing codes need a color emoji font (`noto-fonts-emoji`).
* **Install:** `packaging/install-local.sh` puts the app into your application menu, pointing at this checkout's release build (`--remove` undoes it). `packaging/arch/PKGBUILD` builds a package with the CLI, TUI, GTK desktop app and browser native host.

### Windows app

`windows/` holds a native app for Windows 10 (version 2004 or newer) and Windows 11: C# and WinUI 3 over the same Rust core. It does what the Linux desktop apps do, unlocks with Windows Hello if you want that, and saves the vault's Wi-Fi networks in Windows. [The installer](https://rootvault.sprei.cloud/windows/) is for one account and needs no administrator rights. It has no signature that Windows knows, so Windows warns about it. The terminal UI and the command line build and run on Windows too. [windows/README.md](windows/README.md) has the details, how to build it, and what was not tested.

### Browser extension

`browser/` holds a WebExtension for Firefox-based (Firefox, Zen, LibreWolf) and Chromium-based browsers. It fills and saves logins, fills a newly generated password into sign-up forms ("Generate a password for this page"), and can show your logins in a small menu when you click a login field (off by default), through the desktop app or the TUI, whichever runs: switch on Settings → **Browser extension** in the desktop app (or `B` in the TUI), load the extension (see [`browser/README.md`](browser/README.md)), and allow the browser once after comparing the emoji grid both show. Firefox-based browsers are set up through one shared manifest in `~/.mozilla/native-messaging-hosts`; a Chromium-based browser Rootvault does not know needs its `NativeMessagingHosts` folder added under Settings → Browser extension → Other Chromium-based browsers (TUI: `B`, then `a`). The extension keeps no vault data; the design is in `docs/design.md` §15. The extension guide covers both signed and temporary installs.

### Android app

`android/` holds the Android app (Kotlin + Jetpack Compose over the same Rust core): join or create a vault on Nextcloud (browser login), WebDAV or S3, unlock with the fingerprint, search with filters (archive, trash, item types, tags), copy (cleared from the clipboard after a time you choose), view and edit items with their history, trash and archive, the password generator (also offered in autofill on sign-up forms), SSH key generation, tags and item types, fill logins in other apps (autofill), approve and remove devices and see the device history, print paper backups and restore from them. Build and install instructions are in [`android/README.md`](android/README.md); the design is in `docs/design.md` §14. It is a first slice for testing, not ready for daily use yet.

### Command line

The workspace build also includes the CLI. Use a disposable test account for these examples.

```sh
rootvault setup                                    # create the local keystore
rootvault vault create ~/Sync/vault --name Personal --device Laptop
rootvault add login GitHub --set username=alice --secret password --tags work
rootvault add login --set url=https://gitlab.com --secret password   # title from the URL: gitlab
rootvault list --type note github                  # or: rootvault list "type:note github"
rootvault generate password --length 24 --save-preset Bank   # also passphrase, username, email, strength, history
rootvault ssh-keygen "Deploy key" --comment deploy@server   # --passphrase: encrypt the key with one and store both
rootvault template add Wifi --field SSID --field Password:secret
rootvault template check Wifi off                 # leave this type's passwords out of Watchtower (on: check them again)
rootvault template export Wifi -o wifi.json        # share item types as plain JSON; import with: rootvault template import wifi.json
rootvault autofill GitHub --match prefix --pattern https://github.com/login   # where a login is offered: domain, host, exact, prefix, regex, never
```

Adding a second device through the shared folder:

```sh
rootvault vault join ~/Sync/vault --device Phone   # on the new device: shows a 3×3 emoji code
rootvault device pending                           # on a member device: shows the same code
rootvault device approve <request>                 # compare, confirm, enter the master password
```

Without a shared folder use `rootvault vault join-file` / `device approve-file` / `vault finish-file`.

**Paper backup** (design.md §16): a printed sheet that adds a new device to the vault when all others are lost. It holds an encrypted device key and the way to the vault store, no entries, so the vault store must still exist.

```sh
rootvault paper create -o sheet.pdf                # asks for the master password; print the PDF, then delete it
rootvault paper create --split 2/3 -o sheets.pdf   # three sheets, any two of them restore the vault
rootvault paper list                               # the backups of this vault, and which should be made anew
rootvault paper restore scan.jpg --device Laptop   # without a file: type the code printed below the QR code
rootvault paper restore scan.jpg --device Laptop --copy-to ~/Sync/new   # current master password lost: copy into a new vault
```

In the apps: "Paper backup" in the device list (TUI: `D`, then `p`), and "Restore from a paper backup" on the first screen and when adding a vault. A key of 20 characters appears on the screen only; write it on the sheet by hand (`--key separate` or `none` to change that). By default the sheet also asks for the master password that was valid when it was made (`--no-password` turns this off). Remove a backup like any other device.

Run `cargo test --workspace` for the test suite, including multi-device scenarios (concurrent edits, revocation, rollback, forks, tampering, offline edits).

**Unlock secret:** setup asks whether Rootvault unlocks with the vault's master password (one password to remember) or with a separate passphrase. Without a TPM, the master password option means that whoever brute-forces the keystore file also gets the vault's signing ability. Switch later with `rootvault unlock --master` / `rootvault unlock`, or `S` in the TUI.

**TPM:** the default build binds the keystore to the TPM 2.0 and needs the tpm2-tss libraries (`tpm2-tss` on Arch, `libtss2-dev` on Debian/Ubuntu); build with `--no-default-features` without them. On Linux the TPM device belongs to the group `tss`: if you are not in it, `rootvault setup` (or the next start of the CLI/TUI) asks once whether to run `sudo usermod -aG tss $USER`. After logging in again, Rootvault offers once to bind the keystore; `rootvault unlock --tpm` / `--no-tpm` changes the binding at any time. On Windows it works without a library and without a group. If the TPM breaks or is cleared, pair the device again from another one or restore a paper backup.

**Offline:** when the vault store is not reachable, edits are kept on the device ("saved on this device only"), and the next sync uploads them.

**Watchtower** (design.md §12): `rootvault audit` lists reused, weak and old passwords, logins whose site offers one-time codes (2fa.directory list, bundled) and expired or expiring cards and keys, all offline. `rootvault audit --breaches` also asks Have I Been Pwned, sending only 5-character SHA-1 prefixes. `W` in the TUI, "Watchtower" in the desktop app's menu.

**Secret injection** (design.md §13): reference a field as `rv://ITEM/FIELD` or `rv://TAG/ITEM/FIELD` (`rootvault ref ITEM FIELD` prints it; `r` in the TUI's copy-field popup and the link button in the desktop app copy it). `DB_PASSWORD=rv://prod/Database/password rootvault run -- ./server` starts the command with the secret in its environment, `rootvault run --env-file .env -- …` reads references from a dotenv file, `rootvault inject -i app.tpl -o app.conf` fills `{{ rv://… }}` placeholders, and `rootvault read rv://…` prints one value.

**Import and export** (design.md §11): `rootvault export -o backup.rootvault` writes an encrypted container (asks for a passphrase); `-o items.json` / `-o items.csv` (or `--format`) write plaintext files with mode 0600. A search query or `--tag` limits the selection. `rootvault import FILE` reads Rootvault exports, Bitwarden JSON/CSV, KeePass 2 XML and KeePassXC CSV, recognizes the format itself and skips items that are already in the vault. In the TUI `E`/`I`, in the desktop app the menu entries "Import…"/"Export…".

**Travel Mode and sub-vaults** (design.md §6): a main vault can link to other vaults on the device (`rootvault --vault Main link add Family`, `K` in the TUI); every device of the main vault can then add itself to them (`link open`) without pairing, and the sub-vault holds nothing about the main vault. `rootvault --vault Main travel enter` takes the main vault off the device for a trip and changes the unlock secret; only a hidden sign-in remains, opened by the master password. `rootvault travel return LOCATION` (or "Return from Travel Mode" when adding a vault) reconnects without pairing.

```sh
rootvault travel checklist                        # ideas for before a trip
rootvault --vault Main travel enter               # master password, then a NEW unlock secret
rootvault travel return ~/Sync/vault              # back home: the store and the master password
```

**Cleanup:** once a day each device deletes items that have been in the trash for 30 days and old snapshots beyond the 10 newest and 10 milestones (1 day to 2 years old); `rootvault gc --dry-run` shows what it would do.

**Cloud storage:** wherever a folder path is asked for, a remote store works too (design.md §10). The provider only ever sees encrypted, content-addressed files; each device keeps its own login, encrypted on the device.

```sh
rootvault vault create https://cloud.example.com/remote.php/dav/files/alice/Rootvault --name Personal --device Laptop
rootvault vault create nextcloud://cloud.example.com/Rootvault --name Personal --device Laptop   # browser login, app password
rootvault vault create "s3://my-bucket/rootvault?endpoint=https://s3.eu-central-003.backblazeb2.com&region=eu-central-003" ...
rootvault vault create sftp://me@nas.local/~/rootvault ...   # uses your ssh keys / agent (no passphrase prompts)
rootvault store show                       # where the vault lives
rootvault store test <location>            # check a location without changing anything
rootvault store set <location>             # move the vault there (run on every device), or log in again
```

WebDAV and S3 ask for the user name / access key and the password / secret (or read `ROOTVAULT_STORE_USER` and `ROOTVAULT_STORE_SECRET`). In the TUI the store dialog is `L`; in the desktop app it is "Vault store" in the menu. Remote stores are polled (the desktop app every 30 s); OAuth providers (Dropbox, OneDrive, Google Drive) are not supported yet.

## Roadmap and design goals

The remaining sections mix implemented features with proposals, including passkeys and file attachments. They describe intended behavior. They make no guarantees about the current implementation. See [the project scope](docs/design.md#1-scope-of-the-first-milestone) for implementation notes.

### Core Capabilities & Serverless Architecture
* **Comprehensive Credential Support:** Store passwords, TOTP/HOTP 2FA codes (with built-in desktop screen QR capture), and Passkeys (FIDO2/WebAuthn).
* **Envelope-Encrypted File Store:** Attachments and sensitive files are encrypted once using a unique per-file symmetric key (AEAD). Only the file encryption key and integrity hash are stored inside the vault item, eliminating the need to re-upload large files across vault versions.
* **Serverless Sync & Versioned Snapshots:** Concurrent edits across offline or simultaneously used devices are resolved automatically on the client side using deterministic per-field merging (via item UUIDs and Hybrid Logical Clocks, with losing values kept in the item history). Vault updates are immutable, content-addressed snapshots forming a git-like history graph, preserving a two-tier backup history (the last 10 continuous versions plus 10 milestone historical snapshots) before automated garbage collection.
* **Sub-Vaults, Sharing & Travel Mode:** A device can belong to several fully independent vaults. Your main vault holds the credentials for its sub-vaults, while sub-vaults never reference the main vault. Sub-vaults can be shared with other people's devices. In Travel Mode, a device signs itself out of the main vault locally and keeps only a travel sub-vault, so an unlocked device handed over under coercion looks like an ordinary installation with a single vault.
* **Paper Backups (Printer-Safe & Fully Revocable)** (implemented, [design.md §16](docs/design.md#16-paper-backups)):
  * Treated natively by the blockchain as standard signed-in devices—users can maintain multiple paper backups, revoke them via remote sign-out at any time, or have none at all.
  * **Compromised Printer & Network Protection:** The Device Secret and cloud storage connection parameters encoded in the printed QR code are encrypted with a one-time key displayed exclusively on the device screen and never sent over the network or to the printer. The printed sheet provides a dedicated blank field to write this key down by hand after printing.
  * **Optional Shamir's Secret Sharing ($k$-of-$n$):** Any paper backup can optionally be split into multiple printed shares distributed across trusted contacts or locations.
* **Rootvault Send (Serverless Secure Sharing):**
  * Share a single item, multiple items, plain text, or files via end-to-end encrypted public links (available on storage backends that support public read-only links; file-based share exports are intentionally omitted).
  * The decryption key is embedded in the URL fragment (never exposed to the storage provider) and can be protected with an optional **passphrase**.
  * **Tamper-Proof Atomic Indexing:** Active shares are indexed inside the tamper-proof vault before the encrypted payload is uploaded to public storage. During client sync, Rootvault automatically purges expired shares as well as unindexed files without race conditions.
* **Flexible Import & Export:** Import and export vaults (in full, by search, or filtered by tag) as plaintext JSON or CSV, or as an Argon2id-encrypted `.rootvault` container (XChaCha20-Poly1305). Imports from Bitwarden (JSON/CSV) and KeePass (XML, KeePassXC CSV). YAML is not offered (design.md §11).

### Autofill, Quick Access & Desktop Integration
* **Smart Autofill & URI Matching:** Native browser and mobile OS autofill integration with configurable URI matching rules per item (Base Registrable Domain via Public Suffix List, Exact Host/Subdomain, Exact URI, Starts With, RegEx, or Never) to prevent subdomain phishing.
* **TOTP Auto-Copy:** Automatically copies the active 2FA token to the system clipboard immediately after autofilling a username and password, allowing seamless `Ctrl+V` / `Cmd+V` pasting on two-step login pages.
* **Global Quick Access & Universal Auto-Type:** A system-wide keyboard shortcut invokes a floating search overlay (spotlight-style) that detects the active window. For native desktop apps, terminals, or remote desktop sessions (RDP/VNC) where browser extensions cannot run, Rootvault supports customizable simulated keystroke sequences (`Auto-Type`).
* **Large Type Display & Wi-Fi QR Sharing:** Display complex passwords in a high-contrast, color-coded character grid with index numbers for easy manual typing on smart TVs, consoles, or air-gapped machines, and render Wi-Fi credentials as scannable system QR codes.

### Developer Tools
* **Built-in SSH Agent:** Use SSH keys stored in the vault directly with `git` and `ssh` clients (including Git commit signing) via local biometric/PIN confirmation, without ever writing unencrypted private keys to disk.
* **CLI & Secret Injection:** A companion command-line interface (`rootvault-cli`) and optional OS Secret Service integration allow developers to inject API keys and secrets stored in the vault directly into environment variables or process memory at runtime (e.g., `rv://tag/item/field`), eliminating plaintext `.env` files on disk.

### Templates & Item Structure
* **Customizable Item Templates:** Every item type is defined by a template. Rootvault ships with default templates and allows users to create custom templates for specialized workflows:
  * **Logins** (with separate fields for both **Username** and **Email**, configurable autofill priority, and automatic item naming using the website's base registrable domain label via the Public Suffix List, e.g., `login.myexample.co.uk` -> `myexample`, `app.service.com` -> `service`)
  * **API Keys** (including optional expiration dates, environment tags, and scope notes)
  * **Identities** (personal details and address fields for form filling)
  * **SSH Keys** (private/public key pairs with fingerprint display)
  * **Wi-Fi Networks** (SSID, password, security, hidden; synced with the system's network list by the desktop apps, handed to Android by the phone app, read from a QR code by all of them)
  * **Physical Devices** (PIN, model, location; for alarm systems, locks or phones, left out of the password checks)
  * **Credit Cards** (card details, PIN, and expiration reminders)
  * **Secure Notes** (with Markdown support)
* **Shareable Item Types:** Your own item types can be exported as a small plain JSON file (name, field labels, kinds and the password-check setting; never items or values) and imported into any vault: `rootvault template export/import`, `x`/`c`/`i` in the TUI's type picker, or the buttons in the desktop app's item types dialog. A type you have already is skipped; a different type with a taken name is added as "Name (2)".
* **Per-Item Custom Fields:** Add one-off text, hidden secret, multiline, URL, email, date, boolean (yes/no) or one-time-code fields, or linked autofill fields, to any individual item without modifying the global template.

### Organization & Lifecycle Management
* **Visual Tagging System:** Organize items using multiple tags (e.g., *Favorite*, *Work*, *Finance*), each customizable with a custom color and icon.
* **Smart Archiving:** Archive old items to exclude them from default search lists and disable autofill. To keep archived credentials accessible without extra navigation, archived items are automatically surfaced in search when no live item matches (clearly marked with an *Archived* badge).
* **Client-Side Trash & Garbage Collection:** Deleted items are moved to the Trash bin and permanently purged after 30 days during client sync, automatically deleting any orphaned encrypted blobs from the File Store.
* **Item & Password History:** Track previous versions of passwords and modified fields with timestamps on every item, newest first; "Restore" makes an earlier version current again (the replaced value stays in the history).

### Smart Field Dropdowns
When creating or editing an item, interactive dropdowns offer one-click credential generation and selection:
* **Email Field:**
  * Quickly select from user-defined primary email addresses.
  * Generate aliases on the fly via third-party **Hide-My-Email** API integrations (e.g., SimpleLogin, addy.io, Fastmail, Proton/DuckDuckGo).
  * Automatically generate **plus-addressed emails** using the item's domain name (e.g., `user+myexample@domain.com`).
  * Generate a **random local-part address** for a user-configured catch-all domain (e.g., `random849@userdomain.com`).
* **Username Field:**
  * Select from saved frequently used usernames.
  * Generate a random username on the fly.
* **Password Field:**
  * Quickly apply user-defined generator presets tailored to specific site restrictions.

### Credential Generator & Security Meter
* **Realistic Cracking-Time Meter:** Rates generated values by the exact entropy of their generator and typed values by Rootvault's own pattern estimator: the cheapest description of the password as common passwords, dictionary words and names (also reversed, in common case patterns or with look-alikes like `p@ssw0rd`), pronounceable made-up words, keyboard walks (QWERTY, QWERTZ, keypad), sequences, repeats and dates, plus random characters priced by their character class. It has no caps or thresholds, so the figure grows smoothly while typing, and an edited generated value stays anchored to the generator's entropy, so changing one character moves it by about one character's worth. It displays estimated offline cracking times comparing a fast hash (**SHA-256**) against a memory-hard KDF (**Argon2id**) across both **Consumer Hardware** (high-end GPU) and **Datacenter Compute** (large-scale cluster). The rating follows the fast-hash times: *very weak* falls to one GPU within an hour, *weak* within a year, *fair* to a 10,000-GPU datacenter within a year, *strong* within a million years; *very strong* takes longer.
* **Multi-Mode Generation:**
  * **Passwords:** Customizable length and character sets. Each set is off, on (in the mix and at least once in every password) or in there **exactly N times**, for sites that ask for, say, exactly one special character. Every password that fits the rules is equally likely, the same as drawing from the whole pool and drawing again until one fits.
  * **Passphrases:** Word-list-based generation with customizable separators, capitalization, numbers, and a **"Short Words Only"** toggle for easier typing on mobile devices.
  * **Usernames:** Memorable combinations (`Adjective + Noun` and any number of digits) or random strings.
  * **Emails:** Direct access to plus-addressing, catch-all domain randomizers, and alias provider APIs.
* **Editable value:** The generated value can be typed over: the meter rates what you typed, so the generator doubles as a strength test, and copying or using it puts it in the history.
* **Default preset:** One preset can be starred as the default; the generator opens with it on every device (and `rootvault item add --generate` uses it).
* **Generator History:** Keeps the last 50 generated passwords, passphrases, usernames, emails and SSH public keys with timestamps, so a value is not lost before the item is saved. The history is stored encrypted inside the vault and syncs to all devices; clearing it on one device clears it everywhere.

### Platform Security & Local Vault Health Audit
* **Hardware-Backed Key Sealing:** On desktop and mobile platforms, Rootvault leverages native hardware keystores (TPM 2.0, Apple Secure Enclave, Android Keystore) where available to seal the local Device Secret against biometric authentication, a local PIN, or the Master Password.
* **Clipboard Protection:** Automatically clears copied secrets after a configurable timeout and sets OS-level sensitive-clipboard flags to prevent passwords from being recorded in operating system clipboard histories or cloud clipboards.
* **Local Vault Health & Watchtower Audit:** Runs 100% local security checks to identify:
  * Reused, weak, or old passwords. Each of your own item types has a switch that leaves its passwords out, for PINs and codes of physical devices.
  * Accounts missing 2FA or Passkey support by cross-referencing domains offline against bundled open-source directories (`2fa.directory` and `passkeys.directory`).
  * Expiring API keys, SSH keys, or credit cards.
  * Optional privacy-preserving breach checks via k-Anonymity (HaveIBeenPwned range API, transmitting only the first 5 characters of the SHA-1 hash).

## Encryption

Every device generates a hybrid key-encapsulation key pair (X-Wing: X25519 + ML-KEM-768) and a 256-bit Device Secret on signup. The 32-byte private key seed is encrypted using the Device Secret and stored in its own key file inside the vault (`keys/<device id>.key`), while the Device Secret is sealed inside the device's local keystore (TPM 2.0 / Secure Enclave, or an Argon2id-encrypted file where no hardware keystore exists). Vault files are immutable and content-addressed; they are never overwritten, only deleted.

### Blockchain Architecture & Epoch Keys
To ensure device membership cannot be tampered with, an append-only blockchain is used. The blockchain changes **only** during security-critical events: adding a device, removing a device (sign-out), or changing the Master Password.

* **Epoch Keys & Snapshot Derivation:** Each block establishes an **epoch** by containing a fresh 256-bit **Block Secret**, wrapped for each authorized device using its X-Wing (X25519 + ML-KEM-768) public key. HKDF derives the vault key $K_{\text{vault}}$ and the Block Pepper from it. Daily vault edits and routine credential saves do **not** write new blocks or prompt for the Master Password; instead, each versioned vault snapshot derives a unique single-use encryption key via HKDF:

  $$\text{Snapshot Key} = \text{HKDF-Expand}(K_{\text{vault}}, \text{"rootvault-snapshot"} \parallel \text{Block Hash} \parallel \text{Snapshot Nonce})$$

  This eliminates nonce-reuse risks without requiring inter-device key synchronization or block writes for daily saves.
* **Block Signing & Chain Verification:** The Master Signing Key (a composite Ed25519 + ML-DSA-65 key; both signatures must verify) rotates with every block: it is derived via Argon2id from the Master Password, a salt, and the Block Pepper of the current block. Each new block is signed with the previous block's key and publishes the next public key, so a storage attacker cannot brute-force the Master Password offline and a revoked device cannot sign new blocks. Newly onboarded devices receive the latest verified block directly during the pairing handshake; devices verify the blockchain strictly in a forward-ratchet manner from their last known block hash, meaning the genesis block (Block 0) serves as an initial anchor rather than a required re-verification point on every sync.
* **Daily Unlock vs. Security Changes:** Daily vault access runs entirely offline and relies on the local hardware keystore (biometrics/PIN) unlocking the local Device Secret to decrypt cached vault data. The Master Password is required only to unseal the Master Signing Key when committing blockchain-level membership updates.
* **Deterministic Remote Sign-Out Kill-Switch:** When a device is signed out remotely from another device, its public key is omitted from the newest block and its key file is deleted. When the revoked device attempts its next sync, it discovers that it is no longer authorized in the latest block and zeroizes all cached vault data, keeping only its device key so that the vault can still be restored from storage history if all devices were revoked by an attacker. Revocation protects data written afterwards; history is not re-encrypted. If an attacker isolates a stolen device completely offline, local data remains secured by the device's hardware keystore (TPM PIN / Secure Enclave brute-force limits).
* **Rollback & Downgrade Protection:** Every device stores the hash of its last known block and the snapshot heads it has seen. Encrypted vault snapshots are cryptographically bound to the latest block hash, immediately exposing any rollback.
* **Security Alerts:** Every device notifies the user about each block it did not write. Two competing blocks (a chain fork) can only result from concurrent or attacker use of the Master Password; the device then goes read-only and lets the user keep either branch, merge them with revocations winning, or treat the fork as a compromise.

### Sub-Vaults & Travel Mode
Rootvault achieves deniability through absence rather than hidden data:
* **Independent Sub-Vaults:** Each sub-vault is a standalone vault with its own blockchain, members, and storage folder. The main vault stores the sub-vault credentials; sub-vaults contain no reference to the main vault.
* **Travel Mode:** Before a trip, the device locally signs out of the main vault. All main-vault caches, settings, and the storage location are crypto-erased, leaving only the travel sub-vault. No network request or block update is made.
* **Re-Entry Slot:** Every installation creates a fixed-size, random-filled slot in its keystore at first launch and reseals it on every launch. On entering Travel Mode, the slot receives the device credential and rollback state, encrypted under an Argon2id key derived from the Master Password. The storage location is never stored. To return, add the vault store again and enter the Master Password; the device reconnects without re-pairing.
* **Limits:** Travel Mode protects against someone inspecting the handed-over device. It cannot hide the main vault from whoever already knows its storage location, and other apps (e.g. a logged-in sync client) must be signed out separately.

## Adding New Devices

Because Rootvault is serverless, device pairing uses zero-trust cryptographic handshakes. Across all workflows, the new device generates a 256-bit **Device Secret** (locked in its local hardware keystore) and a 32-byte device seed for its X-Wing key pair, which it encrypts with its Device Secret into a 72-byte encrypted private key payload (XChaCha20-Poly1305) for its key file.

For simplicity, the onboarding device is called the **new device**, and the authorized authorizing device is called the **old device**.

### 2-Way QR-Code
* Scan a QR code on the **new device** with the **old device**
* Enter your master password on the **old device**
* Scan a QR code on the **old device** using your **new device**

**How it works:**
The first QR code (rendered as an animated loop) transmits the new device's X-Wing public key, its 72-byte encrypted private key payload, and its device name. The old device unseals the Master Signing Key using the Master Password and writes and signs a new block containing the new device's public key. It displays a second QR code (animated as well) containing the hashes of the previous and the new block and the vault store's address and access credentials, all encrypted with the new device's X-Wing public key. The new device scans this code, reads both blocks from the store, verifies that the new block extends the chain and includes it, and completes the setup. Because the camera is the trusted channel, no Emoji grid needs to be compared.

### LAN / Bluetooth Coupling
* Connect the **new device** and **old device** over Bluetooth or the same Wi-Fi/LAN.
* Check if the **3×3 Emoji grid** (or 15-letter backup string) matches; if yes, confirm on both devices.
* Enter your master password on the **old device**.

### Vault Store as a Server
* Give your **new device** connection credentials to your vault storage backend.
* Check if the **3×3 Emoji grid** matches; if yes, confirm on both devices.
* Enter your master password on the **old device**.

**How it works:**
Both LAN/Bluetooth and Vault Store methods share the same underlying handshake:
1. The old device transmits the `Latest_Block_Hash` to the new device (or both read it directly from the storage backend).
2. The new device generates a 128-bit random **Salt** and responds with its X-Wing public key, its 72-byte encrypted private key payload, and the **Salt**.
3. Both devices compute an out-of-band verification hash using Argon2id over:

   $$\text{Argon2id}(\text{Latest Block Hash} \parallel \text{New Device Public Key}, \text{Salt})$$

   This hash is displayed as a matching 3×3 Emoji grid.
4. After visual confirmation and master password entry, the old device stores the new device's key file, writes and signs the new block, and updates the blockchain.

### File-Based Onboarding (Fallback / Emergency)
> [!NOTE]
> This workflow is an asynchronous emergency fallback for air-gapped environments or scenarios where cameras, local networks, and Bluetooth are unavailable. Because it requires manual file transfers, interactive pairing workflows are recommended.

* The **new device** generates a `rootvault-new-device.txt` file.
* Transfer and open the file on your **old device**.
* Verify that the **3×3 Emoji grid** matches, confirm, and enter your master password on the **old device**.
* The **old device** generates a `rootvault-signin.txt` file.
* Transfer and open the file on your **new device** to finalize authorization.

**How it works:**
`rootvault-new-device.txt` contains the new device's X-Wing public key, device name, 72-byte encrypted private key payload, and a 128-bit salt. `rootvault-signin.txt` is encrypted with the new device's X-Wing public key and contains the pre-signed block, latest block hash, and vault store credentials. Both files require visual Emoji grid verification before acceptance.

**Note on Emoji Grids:**
Emoji grids prevent man-in-the-middle (MitM) attacks across untrusted channels. They are rendered as **3×3 grids of 9 emojis** chosen from a visual palette, providing ~68.8 bits of entropy. As an accessible text alternative, a string of **15 uppercase letters** ($3 \times 5$ format, providing $\approx 70.5$ bits of entropy) is displayed alongside the grid.

### Paper Backup
* Scan the QR code of the sheet with the **new device**, open a picture of it, or type the printed code.
* Enter the handwritten key and, if the sheet asks for it, the master password that was valid when it was made.
* Enter the current master password.

**How it works:**
The sheet is itself a member of the vault. It takes the part of the old device: Rootvault opens its key from the sheet, verifies the chain from the block that added the sheet, and writes the block that adds the new device. No Emoji grid needs to be compared, because both sides are the same device. If the current master password is lost, the entries can be copied into a new vault instead.

## Vault Creation

1. **Master Password & Local Device Key:** On initial vault setup, you set your Master Password. Your device generates a random 256-bit Device Secret and seals it inside the hardware keystore (TPM / Secure Enclave). If no hardware keystore is present, it is sealed in an Argon2id-encrypted file. You choose the local unlock secret: the Master Password, a separate passphrase, or a TPM PIN.
2. **Device Keypair, Metadata & Paper Backups:** The device generates an X-Wing key pair. The private key seed is encrypted with the local Device Secret and written to the device's key file (and zeroized from memory). After the vault is created, the apps offer a paper backup. Paper backups are provisioned as full, revocable virtual devices, with their Device Secrets and encrypted cloud access parameters encoded onto the printed sheet.
3. **Genesis Block (Block 0):** A random 256-bit Block Secret is generated. HKDF derives the vault key $K_{\text{vault}}$ and the Block Pepper. Argon2id derives the first Master Signing Key pair (Ed25519 + ML-DSA-65) from your Master Password, a random salt, and the Block Pepper.
4. **Sealing the Vault:** The Block Secret is wrapped for your device's X-Wing public key and stored in Block 0 along with your device's registration, the Argon2id salt, and the public Master Signing Key. Block 0 is signed as the genesis root anchor, and the initial snapshot is encrypted with a snapshot key bound to Block 0's hash and written to the vault store.
