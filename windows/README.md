# Rootvault for Windows (trial)

A trial of a native Windows app: C# and WinUI 3 on the Rust core, through the same bridge as the Android app (`crates/rootvault-ffi`, UniFFI). It is meant to answer whether this way works, and to be the start of the real app if it does. **It is not a finished app, and no human has reviewed it.**

It opens a vault that is already set up on this computer, lists and searches its items, and shows and copies their values. It changes nothing in a vault and does not sync: it shows this computer's copy as it is. Create or join a vault with `rootvault-tui` or `rootvault`.

## Build

You need:

* Rust with the MSVC toolchain (see [CONTRIBUTING.md](../CONTRIBUTING.md))
* the .NET 10 SDK; Visual Studio is not needed. Without administrator rights: Microsoft's `dotnet-install.ps1 -Channel 10.0`
* the bindings generator, in the version that fits `uniffi` in `Cargo.lock`:

  ```
  cargo install uniffi-bindgen-cs --git https://github.com/NordSecurity/uniffi-bindgen-cs --tag v0.12.1+v0.32.2 --locked
  ```

Then:

```
powershell -ExecutionPolicy Bypass -File windows\build.ps1
```

`windows\out\app` is the finished app with everything it needs, including .NET and the Windows App SDK; start `rootvault-windows.exe` in it. Nothing gets installed. When `uniffi` is updated, update the generator's tag here and in `build.ps1` with it.

## Test

```
powershell -ExecutionPolicy Bypass -File windows\build.ps1 -Checks
windows\out\bridge-check\bridge-check.exe
powershell -ExecutionPolicy Bypass -File windows\ui-test.ps1
```

`bridge-check` tests the bridge from C#: text, errors, object lifetime, memory, callbacks from Rust threads, and the app's clipboard code (on a clipboard other than the user's). `ui-test.ps1` drives the built app through UI Automation and real key presses, with a made-up vault in a temporary folder; `-Shots FOLDER` saves pictures of the window, `-Dark` also tries the dark theme.

## Layout

| Path | What |
| --- | --- |
| `Core/` | the generated bindings and `rootvault_ffi.dll` (both made by `build.ps1`, not in Git) |
| `App/` | the app, `rootvault-windows.exe`, the name the browser's native host starts |
| `BridgeCheck/` | the bridge checks, and the test vault for `ui-test.ps1` |

`VaultWorker` is the only way from the window to the core: calls run in the background one after another, and a lock discards the results of everything started before it.

## Security notes

* **C# strings cannot be erased.** The password box hands out a string, and so does the bridge for a value that is shown or copied. The app asks for a secret only when the user shows or copies it, drops it on hide and lock, and runs the garbage collector after a lock. That does not get everything: in a test, after unlocking, showing one password and locking, one copy each of the master password and of the shown password was still in the memory of the app (as text of C# or WinUI), and none of values that were not shown. The bridge does not overwrite the buffers in which it moves values either (the same on Android).
* **The clipboard.** Copied values are marked so that Windows keeps them out of the clipboard history and the cloud clipboard. They are cleared after `clipboard_seconds` in `gui.json` (default 30, 0 = never), and on lock and quit, unless something else was copied since. After a crash they stay. Any program of the same user can read the clipboard.
* **Locking.** With the Lock button (Ctrl+L), when Windows is locked (unless `lock_on_screen_lock` is off), when the computer goes to sleep, and after an internal error. There is **no lock after a time without input yet**, whatever `gui.json` says.
* **Crash reports.** The app tells Windows to leave the heap out of its crash reports. A report still holds the threads' stacks, and Windows may send it to Microsoft, depending on the user's settings.
* **Screenshots.** Other programs, screen sharing and Windows' own capture features can see what the window shows.
* **No TPM and no Windows Hello yet.** The keystore on Windows is protected by the unlock secret alone.
