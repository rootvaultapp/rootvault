# Environment for building the Android app. Source it: `. android/env.sh`
# The Android Rust targets come from a separate rustup installation, so the system
# toolchain that builds the desktop apps stays untouched. Override any variable before
# sourcing to use other locations.
: "${ROOTVAULT_ANDROID_TOOLS:=$HOME/.local/share/rootvault-android}"
export RUSTUP_HOME="${RUSTUP_HOME_ANDROID:-$ROOTVAULT_ANDROID_TOOLS/rustup}"
export CARGO_HOME="${CARGO_HOME_ANDROID:-$ROOTVAULT_ANDROID_TOOLS/cargo}"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/29.0.14206865}"
export JAVA_HOME="${JAVA_HOME_ANDROID:-/usr/lib/jvm/java-21-openjdk}"
export PATH="$CARGO_HOME/bin:$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
