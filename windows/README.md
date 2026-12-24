# Rootvault for Windows (in development)

A native Windows app: C# and WinUI 3 on the Rust core, through the same bridge as the Android app (`crates/rootvault-ffi`, UniFFI). **It is not finished, and no human has reviewed it.**

It opens a vault that is already set up on this computer, and syncs it. It shows, copies, adds and changes items of all types with their own fields and tags, has the archive, the trash, the history of earlier values, filters, one-time codes and the generator. The settings for locking and the clipboard are shared with the other desktop apps (`gui.json`).

Not there yet; use `rootvault-tui` or `rootvault` for it:

* create or join a vault, approve and remove devices, change passwords, vault settings
* resolve a security alert (a fork or a rollback). The app shows it, and the vault is read-only until then
* rename, color and delete tags, make item types of your own, import and export, Watchtower
* the browser extension, the tray icon, Wi-Fi sync

## Keys

| Key | What |
| --- | --- |
| Ctrl+F, Down, Esc | search, go to the first item found, empty the search |
| Ctrl+Shift+F | filters: archive, trash, tags, types |
| Ctrl+N | new login (other types: the button next to the filters) |
| Ctrl+E, Ctrl+H | edit the item, its history |
| Ctrl+B, Ctrl+Shift+C, Ctrl+T | copy the user name, the password, the one-time code |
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
* the version, from `Cargo.toml`, with the commit,
* the folder `licenses` with the license texts of everything in the app, from the packages it was built from (`licenses.ps1`).

When `uniffi` is updated, update the generator's tag here and in `build.ps1` with it. The trim and AOT warnings of the compiler are errors. If an update of the Windows App SDK brings some, look at each one instead of switching them off.

## Uninstall

Delete the folder. Before that, `rootvault-windows.exe --uninstall` removes the only thing the app leaves outside of it and the Rootvault home (`%LOCALAPPDATA%\rootvault`): the value `rootvault-windows.exe` in the registry key `HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`. An installer has to call it too.

## Test

```
powershell -ExecutionPolicy Bypass -File windows\build.ps1 -Checks -CrashTest
windows\out\bridge-check\bridge-check.exe
powershell -ExecutionPolicy Bypass -File windows\ui-test.ps1
```

`bridge-check` tests the bridge from C#: text, errors, object lifetime, memory, callbacks from Rust threads, and the app's code for the clipboard (on a clipboard other than the user's) and the idle lock. It also changes a vault the way the app does and syncs it over a local folder with a second device: items of all types, changes on both sides, archive, trash, history, a store that is away, a lock during a sync, a rollback and a fork.

`ui-test.ps1` drives the finished app through UI Automation and real key presses, with a made-up vault in a temporary folder and a second device that changes it. Four minutes of it are waiting for the idle lock (`-NoIdle` leaves that out).

* `-Shots FOLDER` saves pictures of the window.
* `-ClipboardText TEXT`: the clipboard part is skipped when something is in the clipboard. With this, it runs if that is exactly this text, and replaces it.
* `-Looks` also tries dark, high contrast and 150 % text. It changes these settings of Windows for a moment and puts them back.
* With `-CrashTest`, `build.ps1` also makes an app that crashes on purpose, in `windows\out\crash-test`. The test then looks for traces of the crashes in the event log and in the user's folder for dumps. This check fails now and then, see "Crash reports" below.

## Layout

| Path | What |
| --- | --- |
| `Core/` | the generated bindings and `rootvault_ffi.dll` (both made by `build.ps1`, not in Git) |
| `App/` | the app, `rootvault-windows.exe`, the name the browser's native host starts |
| `BridgeCheck/` | the bridge checks, and the test vault, the second device and the memory search for `ui-test.ps1` |

`VaultWorker` is the only way from the window to the core: calls run in the background one after another, and a lock discards the results of everything started before it. Only `Sync` runs beside that queue, so that a slow store holds up nothing. `VaultSync` decides when it runs and knows how the last one went.

`MainWindow` holds what is open and when it locks, and shows one page at a time next to the pane on the left. A new page is a `UserControl`, an entry in `MainWindow.xaml` and a line in `ShowPage`. An entry is only there while it leads somewhere. What a page shows of a vault has to go on a lock, also while the page is not on screen (see `VaultPage.Forget`).

`VaultPage` shows the list and an item; the form (`ItemEditor`), the history (`HistoryView`) and, inside the form, the generator (`GeneratorView`) take its place while they are open. `Dialogs` asks questions. Whether a form has changes is found by comparing its boxes with what they held at the start, not from their events, which WinUI reports late.

## Security notes

The decisions are in [docs/design.md](../docs/design.md) §9, "The Windows app".

* **Secrets in memory.** The app overwrites its own copies of the master password and of shown values as soon as it can, and drops the rest on a lock. WinUI keeps copies of what was typed or shown that the app cannot reach. In a test with real key presses, after unlocking, showing one password and locking, one to a few copies each of the master password and the shown password were still in memory, and none of a value that was not shown. After many unlocks in one run it was up to 8 of the master password. `ui-test.ps1` prints the numbers.
* **Forms.** A form with changes asks before it closes. A lock does not: it drops what was not saved, as in the other desktop apps. A secret is hidden in a form until "Show". Text that is copied with Ctrl+C from a box with a secret is treated like the Copy button; that does not cover the hidden password boxes, where Windows allows no copying.
* **A lock during a sync** takes effect at once in the app. The sync uses keys of its own in the core, which stay in memory until the running access to the store ends; its result is thrown away.
* **The clipboard.** Copied values are marked so that Windows keeps them out of the clipboard history and the cloud clipboard. They are cleared after the time in the settings (default 30 s, 0 = never), and on lock and quit, unless something else was copied since. After a crash they stay. Any program of the same user can read the clipboard.
* **Locking.** With Lock in the pane (Ctrl+L), after the time without input in the settings (default 15 minutes, 0 = never), when Windows is locked (can be switched off), when the computer goes to sleep, and after an internal error.
* **Crash reports.** The app tells Windows to write no dump and to send no report to Microsoft. **That does not always work:** in a test of 40 crashes at the start of the app, on a computer where dumps are switched on for all programs, 7 left a dump in the user's `CrashDumps` folder (native crashes and a fail-fast; none after an exception in C#). A dump can hold secrets. The cause is not known yet. If .NET itself fails, it writes the reason and the names of the running methods into the event log, but no contents of memory. Reports about a window that does not respond are switched off with the documented setting for this user; that part is not tested.
* **Screenshots.** Other programs, screen sharing and Windows' own capture features can see what the window shows.
* **No TPM and no Windows Hello yet.** The keystore on Windows is protected by the unlock secret alone.
