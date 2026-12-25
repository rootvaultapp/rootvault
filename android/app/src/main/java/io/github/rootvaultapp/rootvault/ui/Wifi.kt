package io.github.rootvaultapp.rootvault.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.WifiNetworks
import io.github.rootvaultapp.rootvault.core.WifiNetwork
import io.github.rootvaultapp.rootvault.core.WifiQr
import io.github.rootvaultapp.rootvault.core.WifiSaved
import io.github.rootvaultapp.rootvault.core.parseWifiQr
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The item type of Wi-Fi networks (the core's `wifi::TEMPLATE`). */
const val WIFI_TYPE = "wifi"

fun networkCount(n: Int) = if (n == 1) "1 network" else "$n networks"

/** The vault's Wi-Fi networks on this phone: suggestions, and saving them for good. */
@Composable
fun WifiScreen(c: Controller) {
    val ctx = LocalContext.current
    val writable = c.view?.readOnly == false
    LifecycleResumeEffect(Unit) {
        c.retryWifi()
        onPauseOrDispose { }
    }
    Page(
        c, "Wi-Fi networks", onBack = { c.goBack() },
        actions = {
            if (writable) IconButton(onClick = { c.newWifi(scan = true) }) { Icon(Icons.Default.QrCodeScanner, "Add from a QR code") }
        },
        fab = {
            if (writable) FloatingActionButton(onClick = { c.newWifi(scan = false) }) { Icon(Icons.Default.Add, "Add a network") }
        },
    ) {
        val w = c.wifi ?: return@Page
        ListItem(
            headlineContent = { Text("Suggest these networks to Android") },
            supportingContent = {
                Text(
                    "Android then joins them by itself when they are in range. New networks and changed passwords arrive when Rootvault syncs. " +
                        "Android asks once whether Rootvault may do this.",
                )
            },
            trailingContent = { Switch(checked = w.suggest, onCheckedChange = null) },
            modifier = Modifier.toggleable(value = w.suggest, role = Role.Switch) { c.suggestWifi(it) },
        )
        c.wifiProblem?.let { p ->
            Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                Text(p, color = MaterialTheme.colorScheme.error)
                if (p == WifiNetworks.DISALLOWED) {
                    TextButton(onClick = {
                        runCatching { ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null))) }
                    }) { Text("Open Android's settings") }
                }
            }
        }
        HorizontalDivider()
        val open = c.wifiUnsaved(w)
        Text("Saved on this phone", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 16.dp, end = 16.dp))
        Text(
            "Networks saved in Android's own list stay on this phone, even without Rootvault. Android asks you to confirm, up to ${WifiNetworks.DIALOG_MAX} at a time. " +
                "Rootvault cannot change or remove them there later.",
            style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        if (open.isNotEmpty()) {
            Button(enabled = c.busy == null, onClick = { c.saveWifi(open.map { it.id }) }, modifier = Modifier.fillMaxWidth().padding(16.dp)) {
                Text("Save ${networkCount(open.size)} on this phone")
            }
        }
        if (w.networks.isEmpty()) {
            Text("No Wi-Fi networks in this vault yet.", modifier = Modifier.padding(16.dp))
        }
        w.networks.forEach { n ->
            ListItem(
                headlineContent = { Text(n.name) },
                supportingContent = { Text(c.wifiState(n)) },
                modifier = Modifier.clickable { c.navigate(Screen.Item(n.id)) },
            )
            HorizontalDivider()
        }
        // Keeps the last row clear of the + button.
        Spacer(Modifier.height(88.dp))
    }
}

/** What the phone did with a network, in a few words. */
private fun Controller.wifiState(n: WifiNetwork): String {
    val problem = n.problem ?: wifiNetworks.unsupported(n.security)
    val ssid = if (n.ssid.isNotEmpty() && n.ssid != n.name) "${n.ssid} · " else ""
    return ssid + when {
        problem != null -> "Not usable here: $problem"
        n.saved == WifiSaved.YES -> "Saved on this phone"
        n.saved == WifiSaved.OUTDATED -> "Changed since it was saved on this phone"
        else -> "Not saved on this phone"
    }
}

/** On the item screen of a Wi-Fi network. */
@Composable
fun WifiItemSection(c: Controller, id: String) {
    val n = c.wifi?.networks?.firstOrNull { it.id == id } ?: return
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(c.wifiState(n), style = MaterialTheme.typography.bodyMedium)
        if (n.problem == null && c.wifiNetworks.unsupported(n.security) == null) {
            OutlinedButton(enabled = c.busy == null, onClick = { c.saveWifi(listOf(id)) }) {
                Text(if (n.saved == WifiSaved.YES) "Save on this phone again" else "Save on this phone")
            }
        }
    }
}

/**
 * Over every screen: the question about new networks, and Android's dialog for the
 * networks being saved.
 */
@Composable
fun WifiHost(c: Controller, mayAsk: Boolean) {
    val save = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        c.wifiBatchDone(WifiNetworks.savedOf(r.data))
    }
    val batch = c.wifiBatch
    LaunchedEffect(batch) {
        // The screen may be built again (rotation) while Android's dialog is open.
        if (batch == null || batch.shown) return@LaunchedEffect
        batch.shown = true
        try {
            save.launch(WifiNetworks.saveIntent(batch.logins))
        } catch (_: android.content.ActivityNotFoundException) {
            c.wifiBatchDone(null)
        }
    }
    val new = c.wifi?.let { w -> c.wifiUnsaved(w).filter { it.ask } }.orEmpty()
    if (!mayAsk || batch != null || new.isEmpty()) return
    val changed = new.all { it.saved == WifiSaved.OUTDATED }
    val ids = new.map { it.id }
    AlertDialog(
        onDismissRequest = { c.wifiAsked(ids) },
        // It can open while the user is about to tap something else.
        properties = DialogProperties(dismissOnClickOutside = false),
        title = { Text((if (changed) "Changed Wi-Fi network" else "New Wi-Fi network") + if (new.size == 1) "" else "s") },
        text = {
            Column(Modifier.heightIn(max = 320.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(if (new.size == 1) "Save it in this phone's Wi-Fi settings?" else "Save them in this phone's Wi-Fi settings?")
                new.forEach { Text("• ${it.name}") }
            }
        },
        confirmButton = { TextButton(onClick = { c.wifiAsked(ids); c.saveWifi(ids) }) { Text("Save") } },
        dismissButton = {
            TextButton(onClick = { c.wifiAsked(ids) }) { Text("Not now") }
            TextButton(onClick = { c.wifiAsked(ids); c.navigate(Screen.Wifi) }) { Text("Show") }
        },
    )
}

/** In the form of a Wi-Fi network: fill it from a QR code, seen by the camera or in a picture. */
@Composable
fun WifiQrButtons(c: Controller, scanNow: Boolean, onRead: (WifiQr) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var scanning by rememberSaveable { mutableStateOf(scanNow) }
    fun read(text: String) {
        try {
            onRead(parseWifiQr(text))
            c.error = null
        } catch (e: Exception) {
            c.error = e.userMessage()
        }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri != null) scope.launch {
            val text = withContext(Dispatchers.Default) { runCatching { readQrPicture(ctx, uri) }.getOrNull() }
            if (text == null) c.error = "No QR code found in this picture." else read(text)
        }
    }
    Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
        OutlinedButton(onClick = { scanning = true }, modifier = Modifier.fillMaxWidth()) { Text("Scan a Wi-Fi QR code") }
        OutlinedButton(
            onClick = { pick.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Read a QR code from a picture") }
        Text(
            "Android shows the code of a saved network under Settings → Internet → (network) → Share. Take a screenshot of it, or scan it from another phone.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
    if (scanning) {
        QrScanDialog(
            "Point the camera at the Wi-Fi QR code: on another phone's share screen, a router or a sign.",
            onResult = { text -> scanning = false; read(text) },
            onDismiss = { scanning = false },
        )
    }
}
