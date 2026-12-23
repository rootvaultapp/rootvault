# UniFFI bindings call into the Rust library through JNA, which needs its classes and the
# generated structures by name.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-keep class io.github.rootvaultapp.rootvault.core.** { *; }
-dontwarn java.awt.**
# JNI entry point of the TLS verifier setup, and the verifier's Kotlin part.
-keep class io.github.rootvaultapp.rootvault.NativeTls { *; }
-keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
