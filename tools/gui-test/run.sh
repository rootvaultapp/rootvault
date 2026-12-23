#!/bin/sh
# Run the desktop app in a hidden KWin and drive it with real input. Nothing appears on
# the real desktop. See README.md.
#
# usage: tools/gui-test/run.sh [options] STEPS-FILE
#   --home DIR        ROOTVAULT_HOME for the app (required; never the real one)
#   --app PATH        binary (default: target/debug/rootvault-gnome)
#   --out DIR         screenshots and app.log (default: target/gui-test/out)
#   --size WxH        screen size (default 1100x760)
#   --script STEPS    ROOTVAULT_GTK_SCRIPT for the app (debug builds)
#   --portal          the app talks to the real session bus, so it reads the real
#                     theme settings (dark style, accent, font) through the portal
#   --secure          no ROOTVAULT_INSECURE_TEST: real KDF cost and the TPM
#   --env NAME=VALUE  extra environment for the app (repeatable)
#   --timeout SEC     stop the app after SEC seconds (default 60)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

if [ "${RV_GUI_INNER:-}" != 1 ]; then
    # Keep the caller's session bus for --portal, then start a private one so the test
    # KWin and everything it registers stay invisible to the real session.
    RV_GUI_REAL_BUS=${DBUS_SESSION_BUS_ADDRESS:-} RV_GUI_INNER=1 exec dbus-run-session -- "$0" "$@"
fi

home= app="$root/target/debug/rootvault-gnome" out="$root/target/gui-test/out" size=1100x760
script= portal= secure= timeout=60 extra=
while [ $# -gt 1 ]; do
    case "$1" in
        --home) home=$2; shift 2 ;;
        --app) app=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --script) script=$2; shift 2 ;;
        --portal) portal=1; shift ;;
        --secure) secure=1; shift ;;
        --env) extra="$extra $2"; shift 2 ;;
        --timeout) timeout=$2; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
steps=${1:?steps file missing}
[ -n "$home" ] || { echo "--home is required" >&2; exit 2; }
case "$(cd "$home" 2>/dev/null && pwd)" in
    "${XDG_DATA_HOME:-$HOME/.local/share}/rootvault"*) echo "refusing to use the real Rootvault home" >&2; exit 2 ;;
esac
mkdir -p "$out"

# Build the input driver when needed (target/ is not tracked).
driver="$root/target/gui-test/eidrive"
if [ ! -x "$driver" ] || [ "$here/eidrive.c" -nt "$driver" ]; then
    mkdir -p "$(dirname "$driver")"
    cc -O1 -Wall -o "$driver" "$here/eidrive.c" $(pkg-config --cflags --libs gio-unix-2.0 libei-1.0)
fi

sock="rv-gui-$$"
kwin_wayland --virtual --no-lockscreen --no-global-shortcuts --socket "$sock" \
    --width "${size%x*}" --height "${size#*x}" >"$out/kwin.log" 2>&1 &
kwin=$!
trap 'kill $kwin 2>/dev/null || true' EXIT
i=0
while [ ! -e "$XDG_RUNTIME_DIR/$sock" ] && [ $i -lt 40 ]; do sleep 0.25; i=$((i + 1)); done
# KWin owns its D-Bus name (needed for the input socket) only some seconds after the
# Wayland socket appears.
i=0
while ! busctl --user status org.kde.KWin >/dev/null 2>&1 && [ $i -lt 120 ]; do sleep 0.25; i=$((i + 1)); done
sleep 1

bus=$DBUS_SESSION_BUS_ADDRESS
[ -n "$portal" ] && bus=$RV_GUI_REAL_BUS
insecure=ROOTVAULT_INSECURE_TEST=1
[ -n "$secure" ] && insecure=
# shellcheck disable=SC2086 # $extra and $insecure are word lists on purpose
env -u DISPLAY $insecure $extra DBUS_SESSION_BUS_ADDRESS="$bus" WAYLAND_DISPLAY="$sock" GDK_BACKEND=wayland \
    ROOTVAULT_HOME="$home" ROOTVAULT_GTK_SCRIPT="$script" QT_FORCE_STDERR_LOGGING=1 \
    timeout "$timeout" "$app" >"$out/app.log" 2>&1 &
app_pid=$!

status=0
WAYLAND_DISPLAY="$sock" RV_GUI_OUT="$out" "$driver" <"$steps" || status=$?
# The steps are done: stop the app unless it already quit.
kill $app_pid 2>/dev/null || true
wait $app_pid 2>/dev/null || true
if grep -q "panicked" "$out/app.log"; then
    echo "the app panicked, see $out/app.log" >&2
    status=1
fi
echo "done (driver exit $status); screenshots and app.log in $out"
exit $status
