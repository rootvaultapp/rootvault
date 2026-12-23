#!/bin/sh
# Build the browser extension from the current commit.
#   tools/release/browser.sh [output directory]      (default: dist/)
#
# Writes rootvault-firefox-<version>.zip, rootvault-chromium-<version>.zip and
# rootvault-extension-source-<version>.zip (what Mozilla's reviewers get). The zips are
# not signed: Firefox-based browsers install only add-ons signed by Mozilla, which
# needs the developer account that owns the add-on id. The unpacked builds are in
# browser/dist/. Uncommitted changes in browser/ are refused.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$root/dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"
dirty=$(git status --porcelain -- browser tools/release)
if [ -n "$dirty" ]; then
    printf '%s\n' "uncommitted changes to the extension; commit first:" "$dirty" >&2
    exit 1
fi
version=0.1.$("$root/tools/release/build-number.sh")
cd browser
[ -d node_modules ] || npm ci --silent
ROOTVAULT_EXT_VERSION=$version node build.mjs --zip
mv -- dist/rootvault-firefox-"$version".zip dist/rootvault-chromium-"$version".zip "$out/"
git -C "$root" archive --format=zip -o "$out/rootvault-extension-source-$version.zip" HEAD:browser
echo "extension $version: $out/rootvault-*-$version.zip"
