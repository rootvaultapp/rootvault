#!/bin/sh
# Development install for the current user: the desktop app in the application menu,
# pointing at this checkout's release build (like the rootvault / rootvault-tui symlinks).
# The menu entry runs `rootvault gui`, which starts rootvault-kde on KDE Plasma and LXQt
# and rootvault-gnome elsewhere (both are built by the workspace).
#   packaging/install-local.sh            install
#   packaging/install-local.sh --remove   undo
set -eu
id=io.github.rootvaultapp.Rootvault
here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
bins="$HOME/.local/bin"
apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
icons="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"

# rootvault-gtk is the old name of rootvault-gnome.
if [ "${1:-}" = "--remove" ]; then
  rm -f "$bins/rootvault-gnome" "$bins/rootvault-gtk" "$apps/$id.desktop" "$icons/$id.svg"
  if [ -L "$bins/rootvault-kde" ] && [ "$(readlink "$bins/rootvault-kde")" = "$repo/target/release/rootvault-kde" ]; then
    rm -- "$bins/rootvault-kde"
  fi
  echo "Removed."
else
  mkdir -p "$bins" "$apps" "$icons"
  rm -f "$bins/rootvault-gtk"
  ln -sfn "$repo/target/release/rootvault-gnome" "$bins/rootvault-gnome"
  ln -sfn "$repo/target/release/rootvault-kde" "$bins/rootvault-kde"
  # An absolute Exec: ~/.local/bin is not in every desktop session's PATH.
  sed "s|^Exec=.*|Exec=$repo/target/release/rootvault gui|" "$here/$id.desktop" > "$apps/$id.desktop"
  cp "$here/icons/hicolor/scalable/apps/$id.svg" "$icons/$id.svg"
  echo "Installed: $bins/rootvault-gnome, $bins/rootvault-kde, $apps/$id.desktop, $icons/$id.svg"
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$apps" || true
command -v gtk4-update-icon-cache >/dev/null 2>&1 && gtk4-update-icon-cache -q -t "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor" 2>/dev/null || true
