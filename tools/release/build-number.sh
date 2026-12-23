#!/bin/sh
# Print the build number of the checked-out commit: the versionCode of the Android
# app and the last part of the browser extension's version (0.1.<number>).
#
# Installed copies only update to a higher number. The project's first 258 commits
# were made in a private repository (DEVELOPMENT_HISTORY.md), and test builds up to
# number 256 came from there, so counting continues from that point.
set -eu
private_commits=258
cd "$(dirname "$0")"
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
    echo "a shallow clone gives a wrong build number; run: git fetch --unshallow" >&2
    exit 1
fi
echo $((private_commits + $(git rev-list --count HEAD)))
