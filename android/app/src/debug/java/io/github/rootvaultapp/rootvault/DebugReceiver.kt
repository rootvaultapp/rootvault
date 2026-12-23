package io.github.rootvaultapp.rootvault

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * Debug builds only. `am broadcast -a io.github.rootvaultapp.rootvault.DEBUG_RELEASE_FOLDERS
 * -n io.github.rootvaultapp.rootvault/.DebugReceiver` drops every folder permission, as
 * Android does when the user revokes it, so the emulator can test "choose the folder again".
 * Force-stop the app afterwards: the picker's temporary grant lasts as long as the activity.
 */
class DebugReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val resolver = context.contentResolver
        for (p in resolver.persistedUriPermissions) {
            resolver.releasePersistableUriPermission(p.uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            Log.i("Rootvault", "debug: released ${p.uri}")
        }
    }
}
