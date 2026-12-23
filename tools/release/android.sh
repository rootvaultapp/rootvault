#!/bin/sh
# Build the signed Android release APKs from the current commit.
#   tools/release/android.sh [output directory]      (default: dist/)
#
# Writes rootvault-<build number>-<abi>.apk for arm64-v8a (phones), x86_64 (the
# emulator) and universal. Needs the toolchain described in android/README.md and a
# release key in $ROOTVAULT_ANDROID_TOOLS/signing.properties. Phones accept an update
# only when it is signed with the same key as the installed app: set
# ROOTVAULT_APK_SIGNER_SHA256 to the certificate's SHA-256 fingerprint to refuse any
# other signer. Uncommitted changes to what the app is built from are refused.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$root/dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"
dirty=$(git status --porcelain -- android crates/rootvault-core crates/rootvault-ffi Cargo.toml Cargo.lock tools/release)
if [ -n "$dirty" ]; then
    printf '%s\n' "uncommitted changes to files the app is built from; commit first:" "$dirty" >&2
    exit 1
fi
expected=$(printf '%s' "${ROOTVAULT_APK_SIGNER_SHA256:-}" | tr -d '[:space:]:' | tr '[:upper:]' '[:lower:]')
case "$expected" in
    '') ;;
    *[!0-9a-f]*) echo "ROOTVAULT_APK_SIGNER_SHA256 is not a SHA-256 fingerprint" >&2; exit 1 ;;
    *) [ "${#expected}" -eq 64 ] || { echo "ROOTVAULT_APK_SIGNER_SHA256 is not a SHA-256 fingerprint" >&2; exit 1; } ;;
esac
. "$root/android/env.sh"
apksigner=${ROOTVAULT_APKSIGNER:-$ANDROID_HOME/build-tools/36.0.0/apksigner}
code=$("$root/tools/release/build-number.sh")
name="0.1.0-$code-$(git rev-parse --short HEAD)"

(cd android && ./gradlew -q :app:assembleRelease -Prootvault.requireReleaseSigning=true \
    -Prootvault.versionCode="$code" -Prootvault.versionName="$name")

for abi in arm64-v8a x86_64 universal; do
    built=android/app/build/outputs/apk/release/app-$abi-release.apk
    report=$(LC_ALL=C "$apksigner" verify --min-sdk-version 30 --print-certs "$built") || {
        echo "APK signature verification failed for $built" >&2
        exit 1
    }
    signer=$(printf '%s\n' "$report" | sed -n 's/^Signer #[0-9][0-9]* certificate SHA-256 digest: //p' | tr '[:upper:]' '[:lower:]')
    if [ -n "$expected" ] && [ "$signer" != "$expected" ]; then
        echo "unexpected APK signer for $built: $signer" >&2
        exit 1
    fi
    cp "$built" "$out/rootvault-$code-$abi.apk"
done
echo "built $name, signed by $signer"
echo "APKs: $out/rootvault-$code-*.apk"
