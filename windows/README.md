# Rootvault for Windows (in development)

A native Windows app: C# and WinUI 3 on the Rust core, through the same bridge as the Android app (`crates/rootvault-ffi`, UniFFI). **It is not finished, and no human has reviewed it.**

It opens a vault that is already set up on this computer, lists and searches its items, and shows and copies their values. It has the settings for locking and the clipboard, which it shares with the other desktop apps (`gui.json`). It changes nothing in a vault and does not sync yet: it shows this computer's copy as it is. Create or join a vault with `rootvault-tui` or `rootvault`.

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

`bridge-check` tests the bridge from C#: text, errors, object lifetime, memory, callbacks from Rust threads, and the app's code for the clipboard (on a clipboard other than the user's) and the idle lock.

`ui-test.ps1` drives the finished app through UI Automation and real key presses, with a made-up vault in a temporary folder. It takes about four minutes, two of them waiting for the idle lock (`-NoIdle` leaves that out).

* `-Shots FOLDER` saves pictures of the window.
* `-Looks` also tries dark, high contrast and 150 % text. It changes these settings of Windows for a moment and puts them back.
* With `-CrashTest`, `build.ps1` also makes an app that crashes on purpose, in `windows\out\crash-test`. The test then looks for traces of the crashes in the event log and in the user's folder for dumps.

## Layout

| Path | What |
| --- | --- |
| `Core/` | the generated bindings and `rootvault_ffi.dll` (both made by `build.ps1`, not in Git) |
| `App/` | the app, `rootvault-windows.exe`, the name the browser's native host starts |
| `BridgeCheck/` | the bridge checks, and the test vault and the memory search for `ui-test.ps1` |

`VaultWorker` is the only way from the window to the core: calls run in the background one after another, and a lock discards the results of everything started before it.

`MainWindow` holds what is open and when it locks, and shows one page at a time next to the pane on the left. A new page is a `UserControl`, an entry in `MainWindow.xaml` and a line in `ShowPage`. An entry is only there while it leads somewhere. What a page shows of a vault has to go on a lock, also while the page is not on screen (see `VaultPage.Forget`).

## Security notes

The decisions are in [docs/design.md](../docs/design.md) §9, "The Windows app".

* **Secrets in memory.** The app overwrites its own copies of the master password and of shown values as soon as it can, and drops the rest on a lock. WinUI keeps copies of what was typed or shown that the app cannot reach. In a test with real key presses, after unlocking, showing one password and locking, one to a few copies each of the master password and the shown password were still in memory, and none of a value that was not shown. `ui-test.ps1` prints the numbers.
* **The clipboard.** Copied values are marked so that Windows keeps them out of the clipboard history and the cloud clipboard. They are cleared after the time in the settings (default 30 s, 0 = never), and on lock and quit, unless something else was copied since. After a crash they stay. Any program of the same user can read the clipboard.
* **Locking.** With Lock in the pane (Ctrl+L), after the time without input in the settings (default 15 minutes, 0 = never), when Windows is locked (can be switched off), when the computer goes to sleep, and after an internal error.
* **Crash reports.** A crash writes no dump and sends no report to Microsoft. If .NET itself fails, it writes the reason and the names of the running methods into the event log, but no contents of memory. Reports about a window that does not respond are switched off with the documented setting for this user; that part is not tested.
* **Screenshots.** Other programs, screen sharing and Windows' own capture features can see what the window shows.
* **No TPM and no Windows Hello yet.** The keystore on Windows is protected by the unlock secret alone.
