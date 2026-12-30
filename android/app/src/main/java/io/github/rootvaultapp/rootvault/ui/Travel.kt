package io.github.rootvaultapp.rootvault.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.core.travelChecklist

/** Travel Mode (design.md §6): take the open vault off the phone until the user returns. */
@Composable
fun TravelScreen(c: Controller) {
    val ctx = LocalContext.current
    val name = c.view?.name ?: "this vault"
    var master by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf(false) }
    Page(c, "Travel Mode", onBack = { c.goBack() }) {
        Text(
            "Travel Mode takes $name off this phone until you come back, for example before crossing a border. " +
                "Its items, settings and store location are erased here; only a hidden sign-in stays, which nothing but its master password opens. " +
                "Other vaults on this phone stay. To come back: Join your vault → Coming back from Travel Mode.",
            modifier = Modifier.padding(16.dp),
        )
        Text("Some ideas for before the trip, all optional", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(horizontal = 16.dp))
        travelChecklist().forEach { line ->
            Text("• $line", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp))
        }
        Text(
            "If you copied a vault secret, it may still be on the clipboard. You could clear it in your keyboard or the system clipboard.",
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
        )
        val savedWifi = c.wifi?.savedSsids.orEmpty()
        if (savedWifi.isNotEmpty()) {
            Text(
                "Rootvault saved these Wi-Fi networks of $name in this phone's Wi-Fi settings, and they stay there: ${savedWifi.joinToString(", ")}. You could remove them there if they should not be seen.",
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
            )
            TextButton(
                onClick = { runCatching { ctx.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS)) } },
                modifier = Modifier.padding(horizontal = 8.dp),
            ) { Text("Open the Wi-Fi settings") }
        }
        Text(
            "The fingerprint unlock is turned off, and the unlock secret changes now. One you have never used for Rootvault protects best, because older copies of its data still open with the old one.",
            modifier = Modifier.padding(16.dp),
        )
        Field(master, { master = it }, "Master password of $name", secret = true)
        Field(new, { new = it }, "New unlock secret", secret = true, supporting = "This phone opens with it from now on")
        Field(repeat, { repeat = it }, "Repeat the new unlock secret", secret = true)
        Button(
            enabled = c.busy == null && master.isNotEmpty() && new.isNotEmpty(),
            onClick = { if (new != repeat) c.error = "The new unlock secrets differ." else confirm = true },
            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
            modifier = Modifier.fillMaxWidth().padding(16.dp),
        ) { Text(c.busy ?: "Take $name off this phone") }
    }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text("Take $name off this phone?") },
            text = { Text("Until you come back, this phone cannot show its items. You need the master password of $name to come back.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = false
                    c.enterTravel(master, new, repeat) { location ->
                        // A phone folder: drop the folder grant too, so the system's list of
                        // granted folders does not name it.
                        if (location.startsWith("content://")) {
                            runCatching {
                                ctx.contentResolver.releasePersistableUriPermission(
                                    Uri.parse(location), Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                                )
                            }
                        }
                    }
                }) { Text("Take it off") }
            },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } },
        )
    }
}
