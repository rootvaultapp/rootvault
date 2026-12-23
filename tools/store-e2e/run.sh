#!/usr/bin/env bash
# Run the two-device sync test (e2e.sh) against the test stores in docs/test-stores.md.
# Usage: tools/store-e2e/run.sh [sftp] [b2] [koofr] [nextcloud]   (default: all four, in parallel)
# Credentials come from $ROOTVAULT_TEST_STORES (default ~/.local/share/rootvault-test/credentials.env).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
CREDS=${ROOTVAULT_TEST_STORES:-$HOME/.local/share/rootvault-test/credentials.env}
(cd "$HERE/../.." && cargo build -q -p rootvault-cli) || exit 1
[ -f "$CREDS" ] && { set -a; . "$CREDS"; set +a; }
TS=$(date +%Y%m%d-%H%M%S)
with_sub() { # put the run folder in front of the query string
  case $1 in *\?*) echo "${1%%\?*}/e2e-$TS?${1#*\?}" ;; *) echo "$1/e2e-$TS" ;; esac
}
pids=()
for s in "${@:-sftp b2 koofr nextcloud}"; do for s in $s; do case $s in
  sftp) "$HERE/e2e.sh" sftp "$(with_sub "${SFTP_LOCATOR:?SFTP_LOCATOR missing in $CREDS}")" & pids+=($!) ;;
  b2) "$HERE/e2e.sh" b2 "$(with_sub "${B2_LOCATOR:?B2_LOCATOR missing in $CREDS}")" "$B2_KEY_ID" "$B2_APP_KEY" & pids+=($!) ;;
  koofr) "$HERE/e2e.sh" koofr "$(with_sub "${KOOFR_LOCATOR:?KOOFR_LOCATOR missing in $CREDS}")" "$KOOFR_USER" "$KOOFR_APP_PASSWORD" & pids+=($!) ;;
  nextcloud) "$HERE/e2e.sh" nextcloud "$(with_sub "${NEXTCLOUD_LOCATOR:?NEXTCLOUD_LOCATOR missing in $CREDS}")" "$NEXTCLOUD_USER" "$NEXTCLOUD_APP_PASSWORD" & pids+=($!) ;;
  *) echo "unknown store $s"; exit 2 ;;
esac; done; done
rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done
exit $rc
