#!/usr/bin/env bash
# Emulator check: a vault folder on removable storage that goes away and comes back
# (USB stick unplugged, folder renamed, permission dropped). Never on a real phone.
#
# Before: the debug app is unlocked and shows a vault whose folder FOLDER is on the
# emulator's virtual SD card, made once with
#     adb shell sm set-virtual-disk true; adb shell sm list-disks
#     adb shell sm partition disk:7,432 public     # the disk id list-disks printed
# Usage: removable-folder.sh FOLDER [UNLOCK_PASSWORD]
#   With UNLOCK_PASSWORD, also drops the folder permission (debug hook), restarts the
#   app and checks that it asks to choose the folder again.
set -euo pipefail
export ANDROID_SERIAL=${ADB_SERIAL:-emulator-5554}
[[ $ANDROID_SERIAL == emulator-* ]] || { echo "refusing: not an emulator"; exit 1; }
folder=$1
ui() { python3 "$(dirname "$0")/ui.py" "$@"; }
vol=$(adb shell sm list-volumes public | awk '$2=="mounted"{print $1; exit}')
uuid=$(adb shell sm list-volumes public | awk '$2=="mounted"{print $3; exit}')
[[ -n $vol ]] || { echo "no mounted virtual SD card"; exit 1; }
sync_now() { ui tap "More"; sleep 1; ui tap "Sync now"; }
ok() { echo "ok: $*"; }

adb shell sm unmount "$vol"
sync_now
ui wait "USB stick or memory card that is not connected" 20
ok "unplugged: calm hint, list still there"
ui wait "Search" 5
adb shell sm mount "$vol"
ui gone "USB stick or memory card" 30
ok "plugged in again: synced by itself"

adb shell mv "/storage/$uuid/$folder" "/storage/$uuid/$folder.moved"
sync_now
ui wait "can't find the vault folder" 20
adb shell mv "/storage/$uuid/$folder.moved" "/storage/$uuid/$folder"
ui gone "can't find the vault folder" 30
ok "folder renamed and back"

if [[ $# -ge 2 ]]; then
    adb shell am broadcast -a io.github.rootvaultapp.rootvault.DEBUG_RELEASE_FOLDERS -n io.github.rootvaultapp.rootvault/.DebugReceiver >/dev/null
    adb shell am force-stop io.github.rootvaultapp.rootvault
    adb shell am start -n io.github.rootvaultapp.rootvault/.MainActivity >/dev/null
    ui wait "Unlock" 20
    ui field "Unlock passphrase" "$2" 2>/dev/null || ui field "Master password" "$2"
    ui tap "Unlock"
    ui wait "no longer allowed to open the vault folder" 30
    ok "permission dropped: asks to choose the folder again"
    ui tap "Tap here"
    ui wait "USE THIS FOLDER" 10
    ui tap "USE THIS FOLDER"
    sleep 2
    ui tap "ALLOW" || true
    ui gone "no longer allowed" 30
    ok "folder chosen again: vault back"
fi
echo "all checks passed"
