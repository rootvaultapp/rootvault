package io.github.rootvaultapp.rootvault

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.SystemClock
import android.os.Looper
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import io.github.rootvaultapp.rootvault.core.Engine
import io.github.rootvaultapp.rootvault.core.installPlatformFolder
import io.github.rootvaultapp.rootvault.core.installPlatformSealer
import io.github.rootvaultapp.rootvault.security.KeystoreSealer
import io.github.rootvaultapp.rootvault.security.QuickUnlock
import io.github.rootvaultapp.rootvault.ui.clearShared
import io.github.rootvaultapp.rootvault.security.SafFolder
import io.github.rootvaultapp.rootvault.autofill.PendingSave
import java.io.File

class RootvaultApp : Application() {
    lateinit var controller: Controller
        private set

    /** A login the autofill service offered to save; read once by [autofill.SaveLoginActivity]. */
    @Volatile
    var pendingSave: PendingSave? = null

    private val handler = Handler(Looper.getMainLooper())
    private val lockLater = Runnable { controller.lock() }

    override fun onCreate() {
        super.onCreate()
        NativeTls.init(this)
        installPlatformSealer(KeystoreSealer(this))
        installPlatformFolder(SafFolder(this))
        // noBackupFilesDir: never part of a backup (design.md §14).
        val home = File(noBackupFilesDir, "rootvault")
        clearShared(this)
        controller = Controller(Engine(home.path, false), QuickUnlock(this), Clipboard(this), WifiNetworks(this), getSharedPreferences("app", MODE_PRIVATE))

        // Lock after the time chosen in Settings once the app has left the screen, and at once
        // when the screen turns off (unless turned off in Settings).
        ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) {
                handler.removeCallbacks(lockLater)
                // The user is back from the app an export was shared with.
                clearShared(this@RootvaultApp)
                controller.foreground(true)
            }

            override fun onStop(owner: LifecycleOwner) {
                controller.foreground(false)
                val d = controller.lockDelay
                // The Handler adds the delay to the uptime; keep the sum inside a Long.
                if (!d.manual) handler.postDelayed(lockLater, minOf(d.ms, Long.MAX_VALUE - SystemClock.uptimeMillis()))
            }
        })
        registerReceiver(object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (controller.lockOnScreenOff) controller.lock()
            }
        }, IntentFilter(Intent.ACTION_SCREEN_OFF))
    }

}
