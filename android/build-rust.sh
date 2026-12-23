#!/bin/sh
# Build the Rust core for Android and generate its Kotlin bindings.
#   android/build-rust.sh [release|debug]   (default: release)
# Output: android/app/src/main/jniLibs/<abi>/librootvault_ffi.so and
#         android/app/src/main/java/io/github/rootvaultapp/rootvault/core/ (both ignored by git).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
. "$here/env.sh"
profile=${1:-release}
flag=""; [ "$profile" = release ] && flag="--release"
export CARGO_TARGET_DIR="$root/target/android"
cd "$root"
cargo ndk -t arm64-v8a -t x86_64 -P 30 -o "$here/app/src/main/jniLibs" build -p rootvault-ffi $flag
out="$here/app/src/main/java"
rm -rf "$out/io/github/rootvaultapp/rootvault/core"
cargo run -q -p rootvault-ffi --features bindgen --bin uniffi-bindgen -- \
    generate --library "$CARGO_TARGET_DIR/aarch64-linux-android/$profile/librootvault_ffi.so" \
    --language kotlin --out-dir "$out" --no-format
