# Rootvault for Windows

A native Windows app: C# and WinUI 3 on the Rust core, through the same bridge as the Android app (`crates/rootvault-ffi`, UniFFI). **It is experimental, and no human has reviewed it.**

What it does:

* **Set up.** Creates the first vault or joins one, and more vaults later. Storage: a folder, Nextcloud (login in the browser or an app password), WebDAV, S3 and SFTP, where you compare the key of the server first.
* **Pair.** Joins through the storage or through files, with the emoji and the letters to compare on both devices, or with QR codes: the new device shows its request, and scans the answer.
* **Items.** Shows, copies, adds and changes items of all types with their own fields. It opens web addresses in the browser, only http and https. It has the archive, the trash, the history of earlier values, filters, one-time codes and the generator.
* **Dates** as Windows' regional settings write them, typed or picked from a calendar. The vault keeps them as `YYYY-MM-DD` for all apps.
* **Tags.** Chips in the color of the tag: in the list, below the title of an item, in the form and in the filter. A page of their own adds, renames, recolors and deletes them, with a palette or any other color, and shows the items of a tag.
* **Watchtower.** Weak, reused and old passwords and what else needs attention, with the way to the item. It asks Have I Been Pwned about data breaches only when you start that.
* **Item types of your own.** Made, changed and deleted, and shared as files that hold no items. The menu for new items leads there too.
* **SSH keys.** Makes a key pair, encrypted with the passphrase in the form if there is one. It asks before it saves a key and a passphrase that do not fit together.
* **Browser extension** (design.md §15). Switched on in the settings, it fills and saves logins from the open vault. You allow each browser once, after comparing a code, and can remove it again. While the terminal app serves the browsers, this one waits and takes over within about 5 seconds after that one is closed.
* **Devices.** The list and its history, requests to approve or to reject, removing a device.
* **Paper backups** (design.md §16). Makes one, prints it or saves it as a PDF, and lists it with the devices. You can check the key you wrote down; meanwhile it is hidden. Getting back in with one works on the first start too, with the camera, the PDF or a picture of the sheet, or by typing its code.
* **Wi-Fi networks** (design.md §9). A QR code fills in a new network: from the camera, a picture or a copied screenshot. Per vault you can switch on that its networks are saved in Windows, for your account only. The other way does not work, because Windows tells the passwords of saved networks only to administrators.
* **Security.** Alerts, settling a fork, the master password and the unlock secret of this computer.
* **TPM and Windows Hello.** Binds Rootvault to the computer's TPM, by default when you set it up. If you switch it on, the Windows PIN, face or finger unlocks it.
* **After unlocking** it opens the vault you used last.
* **Travel Mode** (design.md §6). Takes the open vault off this computer until you come back.
* **The vault.** Its storage and the login for it, linked vaults, import, export, and removing the vault from this computer.
* **System tray.** Off by default. With an icon there, closing the window hides and locks Rootvault, and "Quit" in the icon's menu ends it.
* **Settings** for locking, the clipboard and the icon, shared with the other desktop apps (`gui.json`).
* **Updates.** Installed with the installer, it looks for a new version once a day, offers it once and installs it when you want that.

## Keys

| Key | What |
| --- | --- |
| Ctrl+F, Down, Esc | search, go to the first item found, empty the search |
| Ctrl+Shift+F | filters: archive, trash, tags, types |
| Ctrl+N | new login (other types: the button next to the filters) |
| Ctrl+E, Ctrl+H | edit the item, its history |
| Ctrl+B, Ctrl+Shift+C, Ctrl+T | copy the user name, the password, the one-time code |
| Ctrl+U | open the web address |
| Del (in the list) | move to the trash; in the trash: delete for good, after a question |
| Ctrl+S, Ctrl+Enter, Esc (in a form) | save, close |
| F5 | sync now |
| Ctrl+G | generator |
| Ctrl+L | lock |

## Build

You need:

* Rust with the MSVC toolchain and the Visual Studio Build Tools (see [CONTRIBUTING.md](../CONTRIBUTING.md)); the app is linked with them too
* the .NET 10 SDK; Visual Studio itself is not needed. Without administrator rights: Microsoft's `dotnet-install.ps1 -Channel 10.0`
* the bindings generator, in the version that fits `uniffi` in `Cargo.lock`:

  ```
  cargo install uniffi-bindgen-cs --git https://github.com/NordSecurity/uniffi-bindgen-cs --tag v0.12.1+v0.32.2 --locked
  ```

Then:

```
powershell -ExecutionPolicy Bypass -File windows\build.ps1
```

`windows\out\app` is the finished app with everything it needs, including the Windows App SDK; start `rootvault-windows.exe` in it. Nothing gets installed. The app is compiled to native code (Native AOT), so it needs no .NET. The build also makes:

* the icon, drawn from the SVG in `packaging/icons` (`make-icon.ps1`),
* the version, `0.1.<build number>`, with the commit. The number comes from `tools/release/build-number.sh` and needs the whole history of the repository; without it the version is 0.1.0, which `installer.ps1` refuses,
* the folder `licenses` with the license texts of everything in the app, from the packages it was built from (`licenses.ps1`).

When `uniffi` is updated, update the generator's tag here and in `build.ps1` with it. The trim and AOT warnings of the compiler are errors. If an update of the Windows App SDK brings some, look at each one instead of switching them off.

### The installer

```
powershell -ExecutionPolicy Bypass -File windows\installer.ps1 -Iscc PATH\TO\ISCC.exe
```

This packs `windows\out\app` as it is, without building, into `windows\out\installer\rootvault-setup-<version>.exe` (about 25 MB) and writes its SHA-256 next to it. It needs Inno Setup 6.7 or newer; without `-Iscc` it looks on `PATH` and where Inno Setup installs itself. Tried with version 6.7.4: [innosetup-6.7.4.exe](https://github.com/jrsoftware/issrc/releases/tag/is-6_7_4), SHA-256 `a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c`. To have it in a folder of its own, without installing it: `innosetup-6.7.4.exe /PORTABLE=1 /CURRENTUSER /VERYSILENT /DIR=FOLDER`.

The installer is **not signed for Windows** (Authenticode). When it is one day: sign the programs in `out\app` before `installer.ps1` and the installer after it, then write its SHA-256 again. The manifest for updates comes last, because it names that SHA-256. To have the uninstaller signed as well, Inno Setup needs its `SignTool` directive.

### Publishing an update

```
cargo run --release -p rootvault-core --example update_sign -- manifest rootvault-setup-0.1.612.exe changes.txt > manifest.json
cargo run --release -p rootvault-core --example update_sign -- sign manifest.json latest.json KEYFILE
```

This runs on Linux too. In Windows PowerShell, `>` writes a file the tool does not read. `changes.txt` has one line for each change. Put the installer on the server first, then `latest.json` next to it. `keygen KEYFILE` makes the key and prints its public half for `crates/rootvault-core/keys/windows-update.json`. Without the key file, installed apps can never be updated again: keep a copy offline. To change it, add the new public key to the list, sign with both keys until everybody has that version, then remove the old one.

## Install

Download `rootvault-setup-<version>.exe` from [rootvault.sprei.cloud/windows](https://rootvault.sprei.cloud/windows/) and start it. It installs for your account only, into `%LOCALAPPDATA%\Programs\Rootvault`, and asks for no administrator rights. It needs Windows 10, version 2004 or newer, or Windows 11, for Intel and AMD processors. Rootvault does not start with Windows and takes over no file types.

**Windows warns about it.** The installer has no signature Windows knows, so for a file from the internet SmartScreen says "Windows protected your PC". "More info" shows the button "Run anyway". The warning means that Microsoft does not know the file, not that something was found in it, and it is no proof that the file is good either. Where Smart App Control is on, Windows can refuse it without such a button. This describes what Windows is known to do; it was not tried with this installer.

What you can check is that the file is the one that was published. In PowerShell:

```
Get-FileHash rootvault-setup-0.1.612.exe
```

The result has to be the same as on the download page. That finds a broken download. It does not help when somebody replaced both on the server.

You can also use the folder from `build.ps1` without installing it. Such a copy does not update itself.

**Installing over it** replaces an older version. Rootvault locks and closes for that; with unsaved changes it asks first, and the installer waits. A browser may go on using the connector it has started. If a file cannot be replaced, everything goes back to how it was. Without a window: `/VERYSILENT /SUPPRESSMSGBOXES`; another folder: `/DIR="…"`.

## Update

Settings → Updates shows the version and when the server last answered. Once a day, while it runs, Rootvault asks `https://rootvault.sprei.cloud/windows/` for the newest version; you can switch that off and use "Check now". The server sees your IP address and the time. The request names neither your version nor anything else about you or your computer.

A new version is offered once, after unlocking, with the list of changes. After that it is only in the settings. Nothing is downloaded or installed before you click. Then Rootvault downloads the installer, checks it, closes, and starts again, locked.

An update counts only with the signature of a key that is built into the app (design.md §9). That is another signature than the one Windows looks for: it protects updates, not the first installation.

## Uninstall

In Windows' settings under Apps. **Your vaults stay on this computer,** in `%LOCALAPPDATA%\rootvault` (or where the variable `ROOTVAULT_HOME` points). To delete them too, delete that folder, once you are sure that you can open your vaults on another device or with a paper backup.

It removes the files of the app, its icons, and what `rootvault-windows.exe --uninstall` removes: the value `rootvault-windows.exe` in the registry key `HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`, the registration for the browsers unless another copy of Rootvault has it, and the key at Windows Hello. After installing it again, switch Windows Hello on once more. Files that are not from Rootvault stay in the folder.

A copy that was not installed: run that command, then delete the folder.

## Test

```
powershell -ExecutionPolicy Bypass -File windows\build.ps1 -Checks -CrashTest
windows\out\bridge-check\bridge-check.exe
powershell -ExecutionPolicy Bypass -File windows\ui-test.ps1
powershell -ExecutionPolicy Bypass -File windows\ui-test-setup.ps1
powershell -ExecutionPolicy Bypass -File windows\installer-test.ps1 -Iscc PATH\TO\ISCC.exe
```

`bridge-check` tests the bridge from C#: text, errors, object lifetime, memory, callbacks from Rust threads, and the app's code for the clipboard (on a clipboard other than the user's), the idle lock, and dates in the formats of all countries Windows knows. It also changes a vault the way the app does and syncs it over a local folder with a second device: items of all types, changes on both sides, archive, trash, history, a store that is away, a lock during a sync, a rollback and a fork. And it does what the pages for setting up do: create, join and approve or reject, link, move, remove and export vaults, change the secrets, settle a fork. It checks which web addresses may be opened, what Watchtower and the item types return, and that after Travel Mode no file of Rootvault names the vault. It checks that the text on a tag is readable on any color, and that SSH keys fit their passphrase. It pairs two devices with QR codes, with pictures in place of the camera, and reads the codes of a Wi-Fi network and of a paper backup. It saves the vault's Wi-Fi networks into a list in a file, never into Windows. It makes, prints and reads paper backups; the print goes into a file through “Microsoft Print to PDF” and is left out where that printer is missing. For Windows Hello it checks when the app asks and what each answer leads to, with a stand-in: it never makes Windows ask. For WebDAV and the browser login of Nextcloud it starts a small server of its own that only this computer reaches. S3 and SFTP have no server in these tests; only the addresses, the form and the question about the key of an SFTP server are covered.

`bridge-check memory` prints how much memory the core and `VaultWorker` keep, with the key derivation at its normal cost. Measured on 2026-12-25: 18 MiB before the first unlock, 274 MiB at most while it runs, then 17, 12 after five minutes and 11 after 20 more locks and unlocks. Making a vault takes 1 GiB for a moment. The window is not part of this.

With the window, measured on the same day: 42 MiB after the start, 57 MiB unlocked (299 MiB peak commit), 58 MiB after 5 minutes, 64 MiB after 20 locks and unlocks, 157 MiB after 100 changes of the page and 151 MiB locked after that (private bytes).

`ui-test.ps1` drives the finished app through UI Automation and real key presses, with a made-up vault in a temporary folder and a second device that changes it. Four minutes of it are waiting for the idle lock (`-NoIdle` leaves that out). Both scripts stop and close their windows when somebody uses the mouse or the keyboard. If the browser extension is registered in your account, its part is left out and the registration stays.

* `-Shots FOLDER` saves pictures of the window.
* `-ClipboardText TEXT`: the clipboard part is skipped when something is in the clipboard. With this, it runs if that is exactly this text, and replaces it.
* `-Looks` also tries dark, high contrast and 150 % text. It changes these settings of Windows for a moment and puts them back.
* With `-CrashTest`, `build.ps1` also makes an app that crashes on purpose, in `windows\out\crash-test`. The test then crashes it 12 seconds after its start and looks for traces in the event log and in the user's folder for dumps. In the seconds before that a dump is possible, see "Crash reports" below.

Both scripts give the app a folder of pictures in place of the camera and a list in a file in place of Windows' Wi-Fi networks. They never switch on a camera, and never read or change the networks of your computer.

**Not tested (2026-12-30):** the installer on ARM, on Windows 10 and on a Windows that is too old; SmartScreen; updates from the real server; a real camera; saving networks in Windows itself, for which an ignored test waits for a computer with Wi-Fi (design.md §9); a paper backup on a real printer, and reading its QR code from that paper; the check for data breaches against the real service.

Tried by a person, not by the scripts: opening a web address, the system tray, Travel Mode, the offers for the TPM and Windows Hello, and the menu of the extension at a login field in Edge.

It leaves out `--uninstall` when the app is already in use in your account, and it does not start while the browser extension is registered for you.

`ui-test-setup.ps1` drives setting up, pairing, paper backups, devices, security, storage, import, export and Travel Mode, in the same way and with the same `-Shots`; `-Looks` takes each picture in dark too. It answers Windows' dialogs for files and folders as well. The browser login is left out, because it would open your browser, and Windows' print dialog is only opened and cancelled. For the same reasons `ui-test.ps1` opens no web address, and it stops at the question before the check for data breaches. For its pictures it gives the temporary folder a drive letter for a moment, so that they do not show your user name. It types wrong passwords, so it sets up without the TPM; `-Tpm` adds a part that binds a made-up installation to the TPM of your computer and releases it again, with the right secret only. Neither script turns Windows Hello on. Both share `ui-common.ps1`.

`installer-test.ps1` builds the app twice, with a name, an entry in Windows and a key of its own, and a server on this computer that it takes updates from. It installs the first version, lets it find, offer, download and install the second, and tries what can go wrong: a wrong signature, a changed installer, an old version from the server, a download that is stopped, unsaved changes, a file in use, an installer that is killed. Then it uninstalls it and looks for remains. An installed Rootvault, its vaults and its connection to the browsers stay as they are. Normal builds contain neither that key nor that address.

`node tools/browser-test/run.mjs desktop` tries the browser extension with the finished app, in browsers with new profiles; what it needs is described at its top. With `ROOTVAULT_TEST_VISIBLE=1` the browsers have windows, and it prints what is in front before and after "Unlock" in the extension: the app came to the front in both Firefox and Chrome.

## Layout

| Path | What |
| --- | --- |
| `Core/` | the generated bindings and `rootvault_ffi.dll` (both made by `build.ps1`, not in Git) |
| `App/` | the app, `rootvault-windows.exe`, the name the browser's native host starts. `build.ps1` puts that host, `rootvault-native-host.exe`, next to it |
| `installer.iss`, `installer.ps1` | the installer, for Inno Setup |
| `BridgeCheck/` | the bridge checks, and the test vault, the second device, the server and the memory search for the UI tests |

`VaultWorker` is the only way from the window to the core: calls run in the background one after another, and a lock discards the results of everything started before it. Only `Sync` runs beside that queue, so that a slow store holds up nothing. `VaultWorker.Aside` does too, for what may wait for a server before anything is set up, so that it can be given up, and for trying the passphrase of an SSH key, so that a lock does not wait for it. Requests of browsers wait in the core's own line. `VaultSync` decides when a sync runs and knows how the last one went.

`BrowserConnection` switches the connection of the browser extension on and off and tells the core on every lock and unlock what a browser may get. `TagColors` picks black or white for the text on a tag, whichever has more contrast; `Tags` has the chips and the choice of a color.

`MainWindow` holds what is open and when it locks, and shows one page at a time next to the pane on the left. `TrayIcon` is the icon in the system tray, with a hidden window of its own; `MessageHook` lets a class see the messages of a window. `Printer` shows Windows' print dialog and draws a PDF page by page on the printer.

A new page is a `UserControl`, an entry in `MainWindow.xaml` and a line in `ShowPage`. An entry is only there while it leads somewhere. What a page shows of a vault has to go on a lock, also while the page is not on screen (see `VaultPage.Forget`).

`VaultPage` shows the list and an item; the form (`ItemEditor`), the history (`HistoryView`) and, inside the form, the generator (`GeneratorView`) take its place while they are open. `Dialogs` asks questions, also for passwords, and `Files` opens Windows' dialogs for files; a lock closes both. Whether a form has changes is found by comparing its boxes with what they held at the start, not from their events, which WinUI reports late.

The pages for setting up and looking after a vault are made in code from the parts in `Ui`, on the base `Sheet` (one column, a message below, one task at a time): `AddVaultView` and `JoinView`, `WatchtowerPage`, `ItemTypesPage`, `DevicesPage`, `PaperPage`, `PaperRestoreView`, `SecurityPage`, `VaultSettingsPage`. `StoreForm` is the choice of the storage in all of them, and `CodeView` the code to compare, with the names of the emoji for screen readers. `QrCodeView` shows an animated QR code. `QrScan` is the dialog that reads one, with `Cameras` behind it: the real ones or the pictures of a test. `SecurityPage` lists what unlocks and protects this computer in rows.

`NoticeBar` is the message of every page: it knows which ones go by themselves and when. `Dates` turns the dates of the vault into the user's format and back, without WinUI, so that `bridge-check` can test it.

`Updater` looks for new versions and gets them; what counts as one is decided in the core (`update.rs`). `UpdateSettings` shows it. `Installation` knows whether the installer made this copy, and has what the installer calls: `--close` asks the running app to close and waits, `--uninstall` see above, and `--updated` and `--update-failed` start the app with a message.

`HelloUnlock` decides when Windows Hello is asked and what its answers lead to; `WindowsHello` is the real one behind it. The keys and the calls to Windows are in the core (`hello.rs`, `tpm/windows.rs`), and the key that unlocks never reaches C#. The offers after unlocking are in `MainWindow`.

## Security notes

The decisions are in [docs/design.md](../docs/design.md) §9, "The Windows app".

* **Secrets in memory.** The app overwrites its own copies of the master password and of shown values as soon as it can, and drops the rest on a lock. WinUI keeps copies of what was typed or shown that the app cannot reach. In a test with real key presses, after unlocking, showing one password and locking, one to a few copies each of the master password and the shown password were still in memory, and none of a value that was not shown. After many unlocks in one run it was up to 11 of the master password. `ui-test.ps1` prints the numbers.
* **Forms.** A form with changes asks before it closes. A lock does not: it drops what was not saved, as in the other desktop apps. A secret is hidden in a form until "Show". Text that is copied with Ctrl+C from a box with a secret is treated like the Copy button; that does not cover the hidden password boxes, where Windows allows no copying.
* **A lock during a sync** takes effect at once in the app. The sync uses keys of its own in the core, which stay in memory until the running access to the store ends; its result is thrown away.
* **The clipboard.** Copied values are marked so that Windows keeps them out of the clipboard history and the cloud clipboard. They are cleared after the time in the settings (default 30 s, 0 = never), and on lock and quit, unless something else was copied since. After a crash they stay. Any program of the same user can read the clipboard.
* **Locking.** With Lock in the pane (Ctrl+L), after the time without input in the settings (default 15 minutes, 0 = never), when Windows is locked (can be switched off), when the computer goes to sleep, and after an internal error (some errors outside of the app's own code close the app instead).
* **Crash reports.** The app tells Windows to write no dump and to send no report to Microsoft. A dump can hold secrets. **In the first seconds after the start it can fail for one kind of crash,** the fail-fast: functions of Windows that Direct3D and the graphics driver call replace the setting of the whole process for a moment, and when two of them overlap it can stay lost. The app sets it again every 10 seconds and before every unlock. Tested on a computer where dumps are switched on for all programs:

  | When | Access violation | C# exception | Fail-fast, native | Fail-fast, .NET |
  | --- | --- | --- | --- | --- |
  | at the start | 0 of 40 | 0 of 40 | 0 of 40 | 1 of 40 left a dump |
  | after 5 s, before it is set again | – | – | 6 of 50 | 4 of 50 |
  | after 12 s | – | – | 0 of 50 | 0 of 50 |

  Windows' dialogs for files and printing can lose the setting too: before 2026-12-30, each of 7 crashes right after such a dialog left a dump. The app now sets it again when one closes; after that, 0 of 3 did. A crash in the very moment of such a call can still leave a dump later. If .NET itself fails, it writes the reason and the names of the running methods into the event log, but no contents of memory. Reports about a window that does not respond are switched off with the documented setting for this user; that part is not tested.
* **The camera** is on only while the dialog for scanning is open. A lock, minimizing or hiding the window closes it. No picture is written to disk.
* **Wi-Fi networks in Windows.** Once saved there, their passwords are protected by Windows, not by Rootvault. They stay when you switch the sync off or take the vault off this computer; Travel Mode lists them.
* **The system tray.** With the icon there, closing the window locks as always, but the process goes on: without keys, with what WinUI keeps of shown text (see above).
* **Paper backups.** The key of a sheet is on the screen only, never in the PDF or the print job. Windows' print queue may keep the job on disk while it prints. After a lock the app keeps that key in memory to show it once more; it opens nothing without the sheet.
* **Updates and the installer.** Any program that runs as you can change the files of the app, as with every program installed for one account only. The signature protects the way from the publisher to your computer, not the computer.
* **Travel Mode** erases what Rootvault keeps about the vault. It cannot clean what Windows remembers, for example folders picked in its dialogs; the ideas for before the trip say so. A vault stored in a folder of this computer stays in that folder.
* **Exports.** The core writes the file you chose and nothing else, no temporary file. It never replaces a file. An export that is not encrypted asks for the master password and says so before.
* **Screenshots.** Other programs, screen sharing and Windows' own capture features can see what the window shows.
* **Light and dark.** Until 2026-12-31 the app sometimes crashed when Windows changed between the two. The reason is [an error in the Windows App SDK](https://github.com/microsoft/WindowsAppSDK/issues/7084) (2.7.2): when the title bar follows Windows by itself, it paints its buttons on two threads at once. Rootvault now paints them itself. In a test made for it, the app crashed 23 times in 248 changes before and 0 times in 384 after; it happened with and without UI Automation, which screen readers use too. A crash loses nothing that was saved, only a form that was open.
* **TPM and Windows Hello.** What they protect against, and what not, is in design.md §7 and §9: programs that run as you can get around both. If the TPM breaks or is cleared, you need another device or a paper backup.

  Tested with a real TPM (Infineon, one computer), in the core and the CLI: binding, unlocking, releasing, a wrong secret, a damaged keystore. Not tested: a TPM that is locked or was cleared, and other makers. The calls to Windows Hello were tried in a separate test program. Tried in the app by a person, on a computer with a PIN: switching Windows Hello on, unlocking with it, and saying no. Not tried: a face or a finger.
