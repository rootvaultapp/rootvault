package io.github.rootvaultapp.rootvault.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Composable
import io.github.rootvaultapp.rootvault.security.QuickUnlock
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.ClipboardClear
import io.github.rootvaultapp.rootvault.LockDelay
import io.github.rootvaultapp.rootvault.core.SecurityChange

/** [newAt]: the field with the new password, which gets a strength note and a one-time warning when weak. */
private data class Ask(val change: SecurityChange, val title: String, val text: String, val labels: List<String>, val action: String, val newAt: Int? = null, val newWhat: String = "password")

@Composable
fun SettingsScreen(c: Controller, activity: FragmentActivity) {
    val info = c.unlockInfo
    val ctx = LocalContext.current
    var ask by remember { mutableStateOf<Ask?>(null) }
    var lockDialog by remember { mutableStateOf(false) }
    var clipboardDialog by remember { mutableStateOf(false) }
    var daysDialog by remember { mutableStateOf(false) }
    var storeSecretDialog by remember { mutableStateOf(false) }
    var passwordDays by remember { mutableIntStateOf(c.quick.passwordDays) }
    val vaultName = c.view?.name ?: "this vault"
    Page(c, "Settings", onBack = { c.goBack() }) {
        Text("Unlocking", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
        if (info?.outdated == true) {
            Card(Modifier.padding(horizontal = 16.dp)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("The master password of ${info.masterVault} was changed on another device. This phone still unlocks with the old one.")
                    OutlinedButton(onClick = {
                        ask = Ask(SecurityChange.LINK_MASTER, "Unlock with the new master password", "Enter the new master password of $vaultName.", listOf("New master password"), "Use it")
                    }) { Text("Unlock with the new master password") }
                }
            }
        }
        ListItem(
            headlineContent = { Text(if (info?.linked == true) "Master password" else "Separate passphrase") },
            supportingContent = {
                Text(
                    if (info?.linked == true) "This phone unlocks with the master password of ${info.masterVault}." else
                        "This phone unlocks with its own passphrase, not with a master password.",
                )
            },
        )
        Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (info?.linked == true) {
                OutlinedButton(onClick = {
                    ask = Ask(
                        SecurityChange.NEW_UNLOCK, "Use a separate passphrase",
                        "This phone will unlock with a passphrase of its own. The master password stays the same.",
                        listOf("Current master password", "New passphrase", "Repeat the passphrase"), "Change", newAt = 1, newWhat = "passphrase",
                    )
                }) { Text("Use a separate passphrase") }
            } else {
                OutlinedButton(onClick = {
                    ask = Ask(SecurityChange.NEW_UNLOCK, "Change the passphrase", "", listOf("Current passphrase", "New passphrase", "Repeat the passphrase"), "Change", newAt = 1, newWhat = "passphrase")
                }) { Text("Change the passphrase") }
                OutlinedButton(onClick = {
                    ask = Ask(SecurityChange.LINK_MASTER, "Unlock with the master password", "One password less to remember.", listOf("Master password of $vaultName"), "Use it")
                }) { Text("Unlock with the master password") }
            }
        }
        val bio = c.quick.available()
        val enrolled = c.quickEnrolled()
        ListItem(
            headlineContent = { Text("Fingerprint unlock") },
            supportingContent = { Text(if (bio) "Opens Rootvault without typing the password." else "This phone has no fingerprint or face unlock set up.") },
            trailingContent = { Switch(checked = enrolled, enabled = bio, onCheckedChange = null) },
            modifier = Modifier.toggleable(value = enrolled, enabled = bio, role = Role.Switch) { on ->
                if (on) c.enrollQuickUnlock(activity) else c.disableQuickUnlock()
            },
        )
        if (bio) {
            ListItem(
                headlineContent = { Text("Ask for the password") },
                supportingContent = {
                    Text(
                        if (passwordDays == QuickUnlock.NEVER) "Never. You may forget the password you need for new devices and security changes."
                        else "Every ${days(passwordDays)} instead of the fingerprint, so you keep it in mind.",
                    )
                },
                modifier = Modifier.clickable { daysDialog = true },
            )
        }
        Text("Locking", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
        ListItem(
            headlineContent = { Text("Lock the vault") },
            supportingContent = { Text(c.lockDelay.description + ".") },
            modifier = Modifier.clickable { lockDialog = true },
        )
        ListItem(
            headlineContent = { Text("Lock with the phone") },
            supportingContent = {
                Text(
                    if (c.lockOnScreenOff) "Locks at once when the screen turns off or the phone locks."
                    else "Off: turning off the screen does not lock the vault; the time above still applies.",
                )
            },
            trailingContent = { Switch(checked = c.lockOnScreenOff, onCheckedChange = null) },
            modifier = Modifier.toggleable(value = c.lockOnScreenOff, role = Role.Switch) { c.pickLockOnScreenOff(it) },
        )
        HorizontalDivider()
        Text("Clipboard", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
        ListItem(
            headlineContent = { Text("Clear copied secrets") },
            supportingContent = { Text(c.clipboardClear.description + ".") },
            modifier = Modifier.clickable { clipboardDialog = true },
        )
        HorizontalDivider()
        Text("Vault", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
        Column(Modifier.padding(horizontal = 16.dp)) {
            OutlinedButton(onClick = {
                ask = Ask(
                    SecurityChange.CHANGE_MASTER, "Change the master password",
                    "The new master password applies to all devices of $vaultName. They are told about the change.",
                    listOf("Current master password", "New master password", "Repeat the new master password"), "Change", newAt = 1, newWhat = "master password",
                )
            }) { Text("Change the master password") }
            OutlinedButton(enabled = c.view?.readOnly == false, onClick = { c.navigate(Screen.Travel) }) { Text("Travel Mode…") }
        }
        HorizontalDivider(Modifier.padding(top = 16.dp))
        LaunchedEffect(c.view?.name) { c.loadStoreLogin() }
        c.storeLogin?.let { login ->
            Text("Storage", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
            ListItem(
                headlineContent = { Text(login.location) },
                supportingContent = { if (login.user.isNotEmpty()) Text("Logged in as ${login.user}") },
            )
            if (login.hostKey != null) {
                ListItem(
                    headlineContent = { Text("Server key") },
                    supportingContent = { Text(login.hostKey!!, fontFamily = FontFamily.Monospace) },
                    trailingContent = { TextButton(enabled = c.busy == null, onClick = { c.checkStoreKey() }) { Text("Check") } },
                )
            }
            if (login.hasSecret) {
                OutlinedButton(
                    enabled = c.busy == null && c.view?.readOnly == false,
                    onClick = { storeSecretDialog = true },
                    modifier = Modifier.padding(horizontal = 16.dp),
                ) { Text("Change the storage password") }
            }
            HorizontalDivider(Modifier.padding(top = 16.dp))
        }
        val afm = ctx.getSystemService(AutofillManager::class.java)
        val autofillOn = afm?.hasEnabledAutofillServices() == true
        ListItem(
            headlineContent = { Text("Fill passwords in other apps") },
            supportingContent = { Text(if (autofillOn) "Rootvault is the autofill service." else "Off. Tap to choose Rootvault as the autofill service.") },
            modifier = Modifier.padding(0.dp),
            trailingContent = {
                if (!autofillOn && afm?.isAutofillSupported == true) {
                    TextButton(onClick = {
                        runCatching { ctx.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${ctx.packageName}"))) }
                    }) { Text("Turn on") }
                }
            },
        )
        HorizontalDivider()
        val version = runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: ""
        Text("Rootvault $version", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(16.dp))
    }
    ask?.let { a ->
        SecretsDialog(a.title, a.text, a.labels, a.action, onDismiss = { ask = null }, newAt = a.newAt, newWhat = a.newWhat) { v ->
            ask = null
            c.changeSecurity(a.change, v[0], v.getOrElse(1) { "" }, v.getOrElse(2) { "" })
        }
    }
    if (storeSecretDialog) {
        SecretsDialog(
            "Change the storage password",
            "Enter the password or secret key your storage now expects. It is checked before it is kept, and only this phone uses it.",
            listOf("New password"), "Change", onDismiss = { storeSecretDialog = false },
        ) { v ->
            storeSecretDialog = false
            c.changeStoreSecret(v[0])
        }
    }
    c.hostKeyCheck?.let { HostKeyDialog(it.key, it.previous, onAnswer = { ok -> c.trustHostKey(ok) }) }
    if (daysDialog) {
        PasswordDaysDialog(passwordDays, onDismiss = { daysDialog = false }) { d ->
            daysDialog = false
            passwordDays = d
            c.quick.passwordDays = d
        }
    }
    if (clipboardDialog) {
        ClipboardClearDialog(c.clipboardClear, onDismiss = { clipboardDialog = false }) { d ->
            clipboardDialog = false
            c.pickClipboardClear(d)
        }
    }
    if (lockDialog) {
        LockDelayDialog(c.lockDelay, onDismiss = { lockDialog = false }) { d ->
            lockDialog = false
            c.pickLockDelay(d)
        }
    }
}

/** When the vault locks after the app left the screen: presets, any number of minutes, or only by hand (with a warning). */
@Composable
private fun LockDelayDialog(current: LockDelay, onDismiss: () -> Unit, onPick: (LockDelay) -> Unit) {
    var custom by remember {
        mutableStateOf(if (!current.manual && current !in LockDelay.PRESETS) (current.ms / 60_000).toString() else "")
    }
    var confirmManual by remember { mutableStateOf(false) }
    val customMinutes = custom.trim().toLongOrNull()?.takeIf { it <= LockDelay.MAX_MINUTES }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Lock the vault") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("When the app has left the screen, the vault locks:")
                LockDelay.PRESETS.forEach { d ->
                    ListItem(
                        headlineContent = { Text(d.label + if (d == LockDelay.DEFAULT) " (default)" else "") },
                        leadingContent = { RadioButton(selected = current == d, onClick = null) },
                        modifier = Modifier.selectable(selected = current == d, role = Role.RadioButton) { onPick(d) },
                    )
                }
                ListItem(
                    headlineContent = { Text(LockDelay.MANUAL.label) },
                    leadingContent = { RadioButton(selected = current.manual, onClick = null) },
                    modifier = Modifier.selectable(selected = current.manual, role = Role.RadioButton) { confirmManual = true },
                )
                OutlinedTextField(
                    value = custom,
                    onValueChange = { custom = it.filter(Char::isDigit) },
                    label = { Text("Other number of minutes") },
                    singleLine = true,
                    isError = custom.isNotBlank() && customMinutes == null,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    trailingIcon = {
                        TextButton(enabled = customMinutes != null, onClick = { customMinutes?.let { onPick(LockDelay.minutes(it)) } }) { Text("Use") }
                    },
                )
                Text("The screen turning off always locks at once.", style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
    if (confirmManual) {
        AlertDialog(
            onDismissRequest = { confirmManual = false },
            title = { Text("Lock only by hand?") },
            text = {
                Text(
                    "The vault then stays open while Rootvault is in the background, as long as the screen stays on. " +
                        "Anyone who picks up your unlocked phone can open all your passwords without the fingerprint. " +
                        "It still locks when the screen turns off, when you tap Lock, and when Android closes the app.",
                )
            },
            confirmButton = { TextButton(onClick = { confirmManual = false; onPick(LockDelay.MANUAL) }) { Text("Lock only by hand") } },
            dismissButton = { TextButton(onClick = { confirmManual = false }) { Text("Cancel") } },
        )
    }
}

/** When copied secrets are cleared: presets, any number of seconds, or never (with a warning). */
@Composable
private fun ClipboardClearDialog(current: ClipboardClear, onDismiss: () -> Unit, onPick: (ClipboardClear) -> Unit) {
    var custom by remember {
        mutableStateOf(if (!current.never && current !in ClipboardClear.PRESETS) current.seconds.toString() else "")
    }
    var confirmNever by remember { mutableStateOf(false) }
    val customSeconds = custom.trim().toLongOrNull()?.takeIf { it in 1..ClipboardClear.MAX_SECONDS }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Clear copied secrets") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("A copied password, one-time code or other secret is removed from the clipboard:")
                ClipboardClear.PRESETS.forEach { d ->
                    ListItem(
                        headlineContent = { Text(d.label + if (d == ClipboardClear.DEFAULT) " (default)" else "") },
                        leadingContent = { RadioButton(selected = current == d, onClick = null) },
                        modifier = Modifier.selectable(selected = current == d, role = Role.RadioButton) { onPick(d) },
                    )
                }
                ListItem(
                    headlineContent = { Text(ClipboardClear.NEVER.label) },
                    leadingContent = { RadioButton(selected = current.never, onClick = null) },
                    modifier = Modifier.selectable(selected = current.never, role = Role.RadioButton) { confirmNever = true },
                )
                OutlinedTextField(
                    value = custom,
                    onValueChange = { custom = it.filter(Char::isDigit) },
                    label = { Text("Other number of seconds") },
                    singleLine = true,
                    isError = custom.isNotBlank() && customSeconds == null,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    trailingIcon = {
                        TextButton(enabled = customSeconds != null, onClick = { customSeconds?.let { onPick(ClipboardClear(it)) } }) { Text("Use") }
                    },
                )
                Text(
                    "Locking the vault clears it too. Android lets Rootvault look at the clipboard only while Rootvault is on the screen: " +
                        "in the background it clears whatever is on the clipboard then, even if you copied something else in the meantime.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
    if (confirmNever) {
        AlertDialog(
            onDismissRequest = { confirmNever = false },
            title = { Text("Never clear copied secrets?") },
            text = {
                Text(
                    "Copied passwords then stay on the clipboard until you copy something else or Android removes them. " +
                        "Other apps you open and your keyboard's clipboard history may see them.",
                )
            },
            confirmButton = { TextButton(onClick = { confirmNever = false; onPick(ClipboardClear.NEVER) }) { Text("Never clear") } },
            dismissButton = { TextButton(onClick = { confirmNever = false }) { Text("Cancel") } },
        )
    }
}

private fun days(n: Int) = if (n == 1) "day" else "$n days"

/** How often the password is asked instead of the fingerprint: a few presets, any number of days, or never (with a warning). */
@Composable
private fun PasswordDaysDialog(current: Int, onDismiss: () -> Unit, onPick: (Int) -> Unit) {
    val presets = listOf(7, 14, QuickUnlock.DEFAULT_PASSWORD_DAYS, 90)
    var custom by remember { mutableStateOf(if (current != QuickUnlock.NEVER && current !in presets) current.toString() else "") }
    var confirmNever by remember { mutableStateOf(false) }
    // At least one day: a period of 0 would ask at every unlock, which is the fingerprint switched off.
    val customDays = custom.trim().toIntOrNull()?.takeIf { it >= 1 }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Ask for the password") },
        text = {
            Column {
                Text("Instead of the fingerprint, Rootvault asks for the password:")
                presets.forEach { d ->
                    ListItem(
                        headlineContent = { Text("Every ${days(d)}" + if (d == QuickUnlock.DEFAULT_PASSWORD_DAYS) " (default)" else "") },
                        leadingContent = { RadioButton(selected = current == d, onClick = null) },
                        modifier = Modifier.selectable(selected = current == d, role = Role.RadioButton) { onPick(d) },
                    )
                }
                ListItem(
                    headlineContent = { Text("Never") },
                    leadingContent = { RadioButton(selected = current == QuickUnlock.NEVER, onClick = null) },
                    modifier = Modifier.selectable(selected = current == QuickUnlock.NEVER, role = Role.RadioButton) { confirmNever = true },
                )
                OutlinedTextField(
                    value = custom,
                    onValueChange = { custom = it.filter(Char::isDigit) },
                    label = { Text("Other number of days") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    trailingIcon = { TextButton(enabled = customDays != null, onClick = { customDays?.let(onPick) }) { Text("Use") } },
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
    if (confirmNever) {
        AlertDialog(
            onDismissRequest = { confirmNever = false },
            title = { Text("Never ask for the password?") },
            text = {
                Text(
                    "If you only use the fingerprint, you may forget the password. You need it to add a new device, " +
                        "to change security settings, and to open Rootvault when the fingerprint stops working " +
                        "(for example after you add a new fingerprint). Without it, the vault cannot be opened.",
                )
            },
            confirmButton = { TextButton(onClick = { confirmNever = false; onPick(QuickUnlock.NEVER) }) { Text("Never ask") } },
            dismissButton = { TextButton(onClick = { confirmNever = false }) { Text("Cancel") } },
        )
    }
}
