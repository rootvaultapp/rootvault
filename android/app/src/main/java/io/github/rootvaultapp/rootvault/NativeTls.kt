package io.github.rootvaultapp.rootvault

import android.content.Context

/** Hands the app context to the Rust TLS verifier (design.md §14). */
object NativeTls {
    init {
        System.loadLibrary("rootvault_ffi")
    }

    @JvmStatic
    external fun init(context: Context): Boolean
}
