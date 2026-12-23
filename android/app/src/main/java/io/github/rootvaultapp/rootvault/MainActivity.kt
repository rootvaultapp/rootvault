package io.github.rootvaultapp.rootvault

import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import io.github.rootvaultapp.rootvault.ui.RootvaultTheme
import io.github.rootvaultapp.rootvault.ui.RootvaultUi

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots, a blank thumbnail in the recent apps (design.md §14). Debug
        // builds allow screenshots for UI tests on the emulator.
        val debuggable = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (!debuggable) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
            if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        }
        enableEdgeToEdge()
        val controller = (application as RootvaultApp).controller
        setContent {
            RootvaultTheme {
                RootvaultUi(controller, this)
            }
        }
    }
}
