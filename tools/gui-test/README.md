# GUI test rig for the desktop app

Runs `rootvault-gnome` (or `rootvault-kde`, with `--app`) in a hidden KWin, sends it real mouse and keyboard input, and takes
full-screen screenshots. Nothing appears on your desktop and no input reaches it.

Why real input: driving the UI from inside the app (the debug-only
`ROOTVAULT_GTK_SCRIPT`) calls actions and selects rows directly. That skips GTK's event
handling, so it misses whole classes of bugs. One example: the UI object was freed
after unlock, so every click did nothing; the in-app script did not notice because it
held a reference itself.

## Parts

- `run.sh` starts a private D-Bus session with `kwin_wayland --virtual` in it, runs the
  app on that compositor and feeds a steps file to the input driver. It builds the
  driver into `target/gui-test/` on first use.
- `eidrive.c`, the input driver. It gets an input socket from KWin
  (`org.kde.KWin.EIS.RemoteDesktop`) and sends pointer and keyboard events through
  libei; its `shot` step calls Spectacle. The step syntax is at the top of the file.
- `smoke.steps` is an example: unlock, select an item, open the `+` menu, the
  generator, the editor and the preferences, with a screenshot of each.

Needs: `kwin_wayland`, `libei` (headers), `glib2`, `spectacle`, `dbus-run-session`, a C
compiler. On Arch these are `kwin`, `libei`, `spectacle`, `dbus` and `gcc`.

## Use

```sh
# A demo vault (unlock secret "demo", master password "master", cheap KDF):
ROOTVAULT_DEMO_DIR=/tmp/rv-demo cargo test -p rootvault-desktop make_demo_vault -- --ignored
cargo build -p rootvault-gnome

tools/gui-test/run.sh --home /tmp/rv-demo/home tools/gui-test/smoke.steps
# → target/gui-test/out/*.png and app.log
```

Copy the demo directory before each run if the steps change the vault.

Options (see the head of `run.sh`):

- `--portal` lets the app read the real theme settings (dark style, accent color, font)
  from your session's portal. The compositor stays hidden; only the app's D-Bus traffic
  uses the real session bus.
- `--env K=V` sets an environment variable for the app (for example
  `ROOTVAULT_CAMERA_SOURCE=videotestsrc` for a test picture in the QR scanner).
- `--secure` drops `ROOTVAULT_INSECURE_TEST`, for the real KDF cost and the TPM.
- `--app target/release/rootvault-gnome` tests the release build. The in-app script
  exists only in debug builds; the steps file works with either.
- `--script 'wait:3000;pick:200,100;dialog'` adds in-app steps (debug builds) that
  print what is under a window point or which dialog is open. They print to `app.log`.

The script refuses a `--home` inside your real Rootvault data directory.

## Coordinates

Steps use screen pixels. KWin centers the window, so with the default 1100×760 screen
and the default 1000×680 window, window point (x, y) is screen point (x + 50, y + 40).
A first `shot` shows where things are. The app's own `shot:` script step captures only
the window and no popups such as menus.
