#!/usr/bin/env bash
# Two isolated test devices (A, B) sync one vault through a remote store.
# Usage: tools/store-e2e/e2e.sh <name> <locator> [user] [secret]
set -uo pipefail
NAME=$1 LOC=$2 USER_=${3:-} SECRET=${4:-}
BIN=$(cd "$(dirname "$0")/../.." && pwd)/target/debug/rootvault
ROOT=$(mktemp -d "${TMPDIR:-/tmp}/rv-e2e-$NAME.XXXX")
fail() { echo "FAIL [$NAME] $*"; exit 1; }
rv() { # rv <device> args...
  local d=$1; shift
  local -a command=(env -i PATH="$PATH" HOME="$HOME" SSH_AUTH_SOCK="${SSH_AUTH_SOCK:-}" \
    XDG_DATA_HOME="$ROOT/$d/data" XDG_CONFIG_HOME="$ROOT/$d/config" XDG_RUNTIME_DIR="$ROOT/$d/run" \
    ROOTVAULT_HOME="$ROOT/$d/rootvault" ROOTVAULT_INSECURE_TEST=1 \
    ROOTVAULT_TEST_UNLOCK="unlock $d" ROOTVAULT_TEST_MASTER="master password e2e 1" \
    ROOTVAULT_TEST_NEW_MASTER="master password e2e 1" ROOTVAULT_TEST_VALUE=value \
    ROOTVAULT_STORE_USER="$USER_" ROOTVAULT_STORE_SECRET="$SECRET" \
    "${RV_TIMEOUT[@]}" "$BIN" "$@")
  if [ "${#RV_TIMEOUT[@]}" -ne 0 ]; then
    # The background PID must be timeout itself so the EXIT trap can stop the join.
    exec "${command[@]}"
  fi
  "${command[@]}"
}
RV_TIMEOUT=()
JOIN=
trap 'if [ -n "$JOIN" ]; then kill "$JOIN" 2>/dev/null; wait "$JOIN" 2>/dev/null; fi' EXIT
mkdir -p "$ROOT"/{A,B}/run && chmod 700 "$ROOT"/{A,B}/run
T0=$(date +%s)
rv A setup >/dev/null || fail "setup A"
rv A vault create "$LOC" --name "E2E-$NAME" --device DevA >/dev/null 2>"$ROOT/err" || { cat "$ROOT/err"; fail "create"; }
rv A add login "From A" --set username=alice --set password=pw-from-a >/dev/null || fail "add on A"
echo "[$NAME] A created vault + item ($(( $(date +%s)-T0 ))s)"

rv B setup >/dev/null || fail "setup B"
RV_TIMEOUT=(timeout --kill-after=5s 240s)
rv B vault join "$LOC" --device DevB >"$ROOT/join.log" 2>&1 &
JOIN=$!
RV_TIMEOUT=()
for i in $(seq 60); do
  REQ=$(rv A device pending 2>/dev/null | awk '/^Request / && !found {print $2; found=1}')
  [ -n "$REQ" ] && break; sleep 2
done
[ -n "${REQ:-}" ] || { cat "$ROOT/join.log"; fail "no pairing request seen on A"; }
echo y | rv A device approve "$REQ" >/dev/null 2>"$ROOT/err" || { cat "$ROOT/err"; fail "approve"; }
wait "$JOIN"
join_status=$?
JOIN=
case $join_status in
  0) ;;
  124|137) cat "$ROOT/join.log"; fail "join timed out" ;;
  *) cat "$ROOT/join.log"; fail "join (exit $join_status)" ;;
esac
grep -q "Approved" "$ROOT/join.log" || { cat "$ROOT/join.log"; fail "join not approved"; }
echo "[$NAME] B joined ($(( $(date +%s)-T0 ))s)"

[ "$(rv B get "From A")" = pw-from-a ] || fail "B does not see A's item"
rv B add note "From B" >/dev/null || fail "add on B"
rv A sync >/dev/null 2>&1 || fail "sync A"
rv A list >"$ROOT/list" || fail "list on A"
grep -q "From B" "$ROOT/list" || fail "A does not see B's item"
echo "[$NAME] items synced both ways ($(( $(date +%s)-T0 ))s)"

# Concurrent edits: both edit before syncing, then both sync.
rv A edit "From A" --set username=alice-A >/dev/null || fail "edit A"
rv B edit "From B" --title "From B edited" >/dev/null || fail "edit B"
rv A sync >/dev/null || fail "sync A after edits"
rv B sync >/dev/null || fail "sync B after edits"
rv A sync >/dev/null || fail "sync A after B"
rv A list >"$ROOT/list" || fail "list on A"
grep -q "From B edited" "$ROOT/list" || fail "A misses B's concurrent edit"
rv B show "From A" >"$ROOT/show" || fail "show on B"
grep -q "alice-A" "$ROOT/show" || fail "B misses A's concurrent edit"
echo "[$NAME] concurrent edits merged ($(( $(date +%s)-T0 ))s)"

rv A status >"$ROOT/status" 2>&1 || { cat "$ROOT/status"; fail "status"; }
grep -qi "alert" "$ROOT/status" && grep -i alert "$ROOT/status"
rv A gc --dry-run >/dev/null 2>&1 || fail "gc dry-run"
echo "PASS [$NAME] in $(( $(date +%s)-T0 ))s (devices in $ROOT)"
