package io.github.rootvaultapp.rootvault.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import io.github.rootvaultapp.rootvault.core.MasterCheck
import io.github.rootvaultapp.rootvault.core.SshHostKey
import io.github.rootvaultapp.rootvault.core.masterPasswordCheck
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.ListItem
import androidx.compose.material3.Checkbox
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.storeLoginLabels

@Composable
fun WelcomeScreen(c: Controller, firstRun: Boolean) {
    Page(c, "Rootvault") {
        Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Icon(Icons.Default.Lock, null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.primary)
            Text("Your passwords, in storage you choose", style = MaterialTheme.typography.headlineSmall)
            Text(
                "Rootvault keeps your vault encrypted in your own storage (Nextcloud, WebDAV, S3, or a folder that Syncthing syncs). " +
                    "Only your devices can open it.",
            )
            Spacer(Modifier.height(8.dp))
            Button(onClick = { c.navigate(Screen.AddVault(join = true, firstRun = firstRun)) }, Modifier.fillMaxWidth()) {
                Text(if (firstRun) "I already use Rootvault on another device" else "Join your vault")
            }
            OutlinedButton(onClick = { c.navigate(Screen.AddVault(join = false, firstRun = firstRun)) }, Modifier.fillMaxWidth()) {
                Text("Create a new vault")
            }
            TextButton(onClick = { c.navigate(Screen.PaperRestore(firstRun)) }, Modifier.fillMaxWidth()) {
                Text("Restore from a paper backup")
            }
        }
    }
}

internal enum class StoreKind(val label: String) { Nextcloud("Nextcloud"), WebDav("WebDAV"), S3("S3"), Sftp("SFTP"), Folder("Folder on this phone") }

/** `sftp://user@host:port/folder`; a folder without a leading `/` starts in the login directory. */
private fun sftpAddress(server: String, port: String, user: String, folder: String): String {
    val host = server.trim().removePrefix("sftp://").trimEnd('/')
    if (host.isEmpty() || user.isBlank()) return ""
    val h = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
    val p = port.trim().let { if (it.isEmpty() || it == "22") "" else ":$it" }
    val f = folder.trim().trimEnd('/').ifEmpty { "Rootvault" }
    val path = if (f.startsWith("/")) f.split('/').joinToString("/") { Uri.encode(it) } else "/~/" + f.split('/').joinToString("/") { Uri.encode(it) }
    return "sftp://${Uri.encode(user.trim())}@$h$p$path"
}

private fun nextcloudAddress(server: String, user: String, folder: String): String {
    var host = server.trim().trimEnd('/')
    if (host.isEmpty()) return ""
    if (!host.startsWith("https://") && !host.startsWith("http://")) host = "https://$host"
    val f = folder.trim().trim('/').ifEmpty { "Rootvault" }
    return "$host/remote.php/dav/files/${Uri.encode(user.trim())}/${f.split('/').joinToString("/") { Uri.encode(it) }}"
}

/** A WebDAV address typed or pasted without a scheme (`cloud.example.com/dav/…`) means https. */
private fun webDavAddress(input: String): String {
    val a = input.trim()
    return if (a.isEmpty() || a.contains("://")) a else "https://${a.trimStart('/')}"
}

/** What the user enters about where a vault is stored ([StoreFields]). */
internal class StoreForm(
    kind: MutableState<StoreKind>,
    server: MutableState<String>,
    folder: MutableState<String>,
    address: MutableState<String>,
    user: MutableState<String>,
    secret: MutableState<String>,
    manualNc: MutableState<Boolean>,
    folderUri: MutableState<String>,
    sftpPort: MutableState<String>,
) {
    var kind by kind
    var server by server
    var folder by folder
    var address by address
    var user by user
    var secret by secret
    /** Nextcloud with an app password instead of the login in the browser. */
    var manualNc by manualNc
    var folderUri by folderUri
    var sftpPort by sftpPort

    val location: String
        get() = when (kind) {
            StoreKind.Nextcloud -> nextcloudAddress(server, user, folder)
            StoreKind.Folder -> folderUri
            StoreKind.WebDav -> webDavAddress(address)
            StoreKind.Sftp -> sftpAddress(server, sftpPort, user, folder)
            StoreKind.S3 -> address.trim()
        }

    /** The folder for the Nextcloud account the user logged in to, or null for other stores. */
    val ncFolder: String?
        get() = if (kind == StoreKind.Nextcloud && !manualNc) folder.trim().trim('/').ifEmpty { "Rootvault" } else null

    /** Run [go]; for an SFTP server the user checks its key first ([HostKeyDialog]). */
    fun submit(c: Controller, go: () -> Unit) {
        if (kind != StoreKind.Sftp) go()
        else if (location.isEmpty()) c.error = "Enter the SSH server and the user name."
        else if (secret.isEmpty()) c.error = "Enter the SSH password."
        else c.checkHostKey(location, go)
    }

    /** Fill in what an address already says. */
    fun prefill(location: String) {
        val nc = Regex("^(https?://.+)/remote\\.php/dav/files/([^/]+)/(.+)$").find(location)
        val uri = Uri.parse(location)
        when {
            nc != null -> {
                kind = StoreKind.Nextcloud
                server = nc.groupValues[1].removePrefix("https://")
                user = Uri.decode(nc.groupValues[2])
                folder = Uri.decode(nc.groupValues[3])
            }
            uri.scheme == "sftp" -> {
                kind = StoreKind.Sftp
                server = uri.host.orEmpty()
                sftpPort = uri.port.takeIf { it > 0 }?.toString().orEmpty()
                user = uri.userInfo.orEmpty()
                folder = uri.path.orEmpty().removePrefix("/~/")
            }
            uri.scheme == "s3" -> {
                kind = StoreKind.S3
                address = location
            }
            uri.scheme == "https" || uri.scheme == "http" -> {
                kind = StoreKind.WebDav
                address = location
            }
            // A folder of another device: this phone has its own copy of it, if any.
            location.isNotEmpty() -> kind = StoreKind.Folder
        }
    }
}

@Composable
internal fun rememberStoreForm(): StoreForm {
    val kind = rememberSaveable { mutableStateOf(StoreKind.Nextcloud) }
    val server = rememberSaveable { mutableStateOf("") }
    val folder = rememberSaveable { mutableStateOf("Rootvault") }
    val address = rememberSaveable { mutableStateOf("") }
    val user = rememberSaveable { mutableStateOf("") }
    val secret = remember { mutableStateOf("") }
    val manualNc = rememberSaveable { mutableStateOf(false) }
    val folderUri = rememberSaveable { mutableStateOf("") }
    val sftpPort = rememberSaveable { mutableStateOf("") }
    return remember { StoreForm(kind, server, folder, address, user, secret, manualNc, folderUri, sftpPort) }
}

/** The kind of storage and its fields. [folderNote]: which folder to pick on the phone. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun StoreFields(c: Controller, f: StoreForm, folderNote: String) {
    val ctx = LocalContext.current
    val labels = storeLoginLabels(f.location)
    // FlowRow: in one Row the last chips ("Folder on this phone") fell off a phone-wide screen.
    FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        StoreKind.entries.forEach { k ->
            FilterChip(selected = f.kind == k, onClick = { f.kind = k }, label = { Text(k.label) })
        }
    }
    when (f.kind) {
        StoreKind.Nextcloud -> {
            Field(f.server, { f.server = it; c.forgetNextcloudLogin() }, "Nextcloud server", keyboard = KeyboardType.Uri, supporting = "For example cloud.example.com")
            if (!f.manualNc) {
                val acc = c.ncAccount
                if (acc != null) {
                    Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.CheckCircle, null, tint = MaterialTheme.colorScheme.primary)
                        Text("  Logged in as $acc")
                    }
                } else {
                    Button(
                        enabled = f.server.isNotBlank() && c.busy == null,
                        onClick = {
                            c.startNextcloudLogin(f.server) { url ->
                                runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
                            }
                        },
                        modifier = Modifier.fillMaxWidth().padding(FormPadding),
                    ) { Text(if (c.ncLogin != null) "Log in again" else "Log in with Nextcloud") }
                    if (c.ncLogin != null) {
                        Text(
                            "Approve Rootvault in the browser, then come back here.",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(horizontal = 16.dp),
                        )
                    }
                }
                TextButton(onClick = { f.manualNc = true; c.forgetNextcloudLogin() }, modifier = Modifier.padding(horizontal = 8.dp)) {
                    Text("Use an app password instead")
                }
            } else {
                Field(f.user, { f.user = it }, "Nextcloud user name")
                Field(
                    f.secret, { f.secret = it }, "App password", secret = true,
                    supporting = "Create one in Nextcloud: Settings → Security → Devices & sessions",
                )
                TextButton(onClick = { f.manualNc = false }, modifier = Modifier.padding(horizontal = 8.dp)) { Text("Log in with the browser instead") }
            }
            Field(f.folder, { f.folder = it }, "Folder")
        }
        StoreKind.WebDav -> {
            Field(f.address, { f.address = it }, "WebDAV address", keyboard = KeyboardType.Uri, supporting = "For example cloud.example.com/dav/folder")
            Field(f.user, { f.user = it }, labels?.user ?: "User name")
            Field(f.secret, { f.secret = it }, labels?.secret ?: "Password", secret = true)
        }
        StoreKind.Folder -> {
            val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
                if (uri != null) {
                    runCatching {
                        ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                    }
                    f.folderUri = uri.toString()
                }
            }
            Text(
                "A folder on this phone. A sync app, such as Syncthing, can keep it in step with your other devices; " +
                    "without one the vault stays on this phone only. " + folderNote,
                Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
            )
            OutlinedButton(onClick = { pick.launch(null) }, modifier = Modifier.padding(horizontal = 16.dp)) {
                Text(if (f.folderUri.isEmpty()) "Choose folder" else "Choose another folder")
            }
            if (f.folderUri.isNotEmpty()) {
                Text(
                    Uri.parse(f.folderUri).lastPathSegment?.substringAfter(':') ?: f.folderUri,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                )
            }
        }
        StoreKind.Sftp -> {
            Field(f.server, { f.server = it }, "SSH server", keyboard = KeyboardType.Uri, supporting = "For example nas.example.com")
            Field(f.sftpPort, { f.sftpPort = it.filter(Char::isDigit) }, "Port", keyboard = KeyboardType.Number, supporting = "Empty: 22")
            Field(f.user, { f.user = it }, "User name")
            Field(
                f.secret, { f.secret = it }, "SSH password", secret = true,
                supporting = "Kept in the vault on this phone, like other storage logins",
            )
            Field(f.folder, { f.folder = it }, "Folder", supporting = "In the home folder; start with / for a full path")
        }
        StoreKind.S3 -> {
            Field(
                f.address, { f.address = it }, "S3 address", keyboard = KeyboardType.Uri,
                supporting = "s3://bucket/folder?endpoint=https://…&region=…",
            )
            Field(f.user, { f.user = it }, labels?.user ?: "Access key")
            Field(f.secret, { f.secret = it }, labels?.secret ?: "Secret key", secret = true)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AddVaultScreen(c: Controller, s: Screen.AddVault) {
    val store = rememberStoreForm()
    var vaultName by rememberSaveable { mutableStateOf("Personal") }
    var device by rememberSaveable { mutableStateOf(Build.MODEL ?: "Phone") }
    var master by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    // Coming back from Travel Mode: the hidden sign-in on this phone reconnects it, no pairing.
    var travel by rememberSaveable { mutableStateOf(false) }
    // Join with QR codes or files instead of through the store (README "Adding New Devices").
    var viaQr by rememberSaveable { mutableStateOf(false) }
    val needsMaster = !s.join || s.firstRun || travel
    val title = if (s.join) "Join your vault" else "New vault"

    c.hostKeyCheck?.let { HostKeyDialog(it.key, it.previous, onAnswer = { ok -> c.trustHostKey(ok) }) }
    Page(c, title, onBack = { c.goBack() }) {
        Text(
            if (s.join && viaQr && !travel) {
                "Your other device will be asked to let this phone in."
            } else if (s.join) {
                "Enter where your vault is stored. Your other device will be asked to let this phone in."
            } else {
                "Choose where the new vault is stored: an empty folder in your cloud storage or on this phone."
            },
            Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
        )
        if (s.join && !travel) {
            FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = !viaQr, onClick = { viaQr = false }, label = { Text("Through the storage") })
                FilterChip(selected = viaQr, onClick = { viaQr = true }, label = { Text("With QR codes or a file") })
            }
        }
        if (viaQr && s.join && !travel) {
            Text(
                "This phone shows a QR code for your other device to scan, and then scans its answer, which brings the storage login. " +
                    "Without a camera, the two devices swap files instead.",
                Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
            )
        } else {
            StoreFields(c, store, if (s.join) "Choose the folder that holds the vault." else "Choose an empty folder.")
        }
        if (!s.join) Field(vaultName, { vaultName = it }, "Vault name")
        if (s.join && !s.firstRun) {
            ListItem(
                headlineContent = { Text("Coming back from Travel Mode") },
                supportingContent = { Text("This phone left this vault for Travel Mode; it reconnects with the master password, without pairing.") },
                leadingContent = { Checkbox(checked = travel, onCheckedChange = null) },
                modifier = Modifier.toggleable(value = travel, role = Role.Checkbox) { travel = it },
            )
        }
        if (!travel) Field(device, { device = it }, "Name of this phone", supporting = "Shown on your other devices")
        // Only a new vault chooses its master password; joining types an existing one.
        val check = if (needsMaster && !s.join) rememberMasterCheck(master) else null
        if (needsMaster) {
            Field(
                master, { master = it }, "Master password", secret = true,
                supporting = if (travel) "The master password of the vault you took off this phone." else if (s.join) "The master password of your vault. This phone unlocks with it." else
                    "Protects your vault. Choose a long one you can remember: it cannot be recovered." + (check?.let { "\n" + it.note() } ?: ""),
                warn = check?.weak == true,
            )
            if (!s.join) Field(repeat, { repeat = it }, "Repeat the master password", secret = true)
        }
        var weak by remember { mutableStateOf<MasterCheck?>(null) }
        val proceed = {
            val go = {
                if (travel) c.returnFromTravel(store.location, store.user, store.secret, master, store.ncFolder)
                else c.addVault(s.join, store.location, store.user, store.secret, vaultName, device, master, store.ncFolder)
            }
            if (viaQr && s.join && !travel) c.joinWithoutStore(device, master) else store.submit(c, go)
        }
        Button(
            enabled = c.busy == null,
            onClick = {
                if (!s.join && master != repeat) {
                    c.error = "The two master passwords differ."
                } else {
                    val rating = if (!s.join && needsMaster && master.isNotEmpty()) masterPasswordCheck(master) else null
                    if (rating?.weak == true) weak = rating else proceed()
                }
            },
            modifier = Modifier.fillMaxWidth().padding(16.dp),
        ) { Text(c.busy ?: if (travel) "Come back" else if (s.join && viaQr) "Show the QR code" else if (s.join) "Ask to join" else "Create vault") }
        weak?.let { w ->
            WeakSecretDialog("master password", w, onUse = { weak = null; proceed() }, onDismiss = { weak = null })
        }
    }
}

@Composable
fun UnlockScreen(c: Controller, activity: FragmentActivity) {
    var secret by remember(c.lockGeneration) { mutableStateOf("") }
    val bio = c.biometricReady()
    // The fingerprint opens by itself whenever this screen is in front: at the start, after a
    // lock with the app open, and when the app comes back while it is locked. A lock that
    // happened in the background (or with the screen off) waits for the resume, because a
    // prompt cannot open for an activity that is not resumed.
    val owner = LocalLifecycleOwner.current
    val idle = c.busy == null
    val power = activity.getSystemService(android.os.PowerManager::class.java)
    DisposableEffect(owner, idle) {
        fun openFingerprint() {
            if (idle && power.isInteractive && owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) && c.biometricReady() && c.autoBiometric) {
                c.unlockWithBiometric(activity)
            }
        }
        openFingerprint()
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_RESUME) openFingerprint() }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    Page(c, "Rootvault") {
        Column(
            Modifier.fillMaxSize().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Spacer(Modifier.height(24.dp))
            Icon(Icons.Default.Lock, null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.primary)
            Text("Locked", style = MaterialTheme.typography.headlineSmall)
            if (c.quickEnrolled() && c.quick.passwordDue()) {
                Text(
                    "Enter your password this time, so you keep it in mind. The fingerprint works again afterwards.",
                    textAlign = TextAlign.Center,
                )
            }
            OutlinedTextField(
                value = secret,
                onValueChange = { secret = it },
                label = { Text(c.unlockLabel) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { if (secret.isNotEmpty()) c.unlockWithPassword(secret) }),
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                enabled = secret.isNotEmpty() && c.busy == null,
                onClick = { c.unlockWithPassword(secret) },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(c.busy ?: "Unlock") }
            if (bio) {
                TextButton(enabled = idle, onClick = { c.unlockWithBiometric(activity) }) {
                    Icon(Icons.Default.Fingerprint, null)
                    Text("  Use fingerprint")
                }
            }
        }
    }
}

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun JoiningScreen(c: Controller, s: Screen.Joining) {
    val code = s.code
    Page(c, if (code == null) "Waiting for vault data" else "Waiting for approval", scroll = false) {
        androidx.compose.material3.pulltorefresh.PullToRefreshBox(
            isRefreshing = c.checkingJoin,
            onRefresh = { c.checkJoinNow() },
            modifier = Modifier.fillMaxSize(),
        ) {
        Column(
            Modifier.fillMaxSize().verticalScroll(androidx.compose.foundation.rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (code != null) {
                Text(
                    "On a device that already uses this vault, open Devices and approve this phone. " +
                        "Check that it shows exactly these symbols:",
                )
                PairingCodeView(c, code, 44.sp)
            } else {
                Text("This phone was approved and is waiting for its first copy of the vault.")
            }
            Text(
                "This screen continues automatically. Pull down to check right away.",
                style = MaterialTheme.typography.bodySmall,
            )
            // Outside the `if`: the picker's result must arrive even when the hint went away meanwhile.
            val chooseAgain = rememberChooseFolderAgain(c)
            val hint = c.joinHint
            if (hint != null) {
                StoreHint(hint, if (c.joinProblem?.canChooseAgain == true) chooseAgain else null)
            }
            OutlinedButton(onClick = { c.cancelJoin() }, Modifier.fillMaxWidth()) { Text("Cancel") }
        }
        }
    }
}

/**
 * The user compares an SSH server's key before it is pinned: on the first connection, or
 * (with [previous], the pinned fingerprint) when the server shows another key.
 */
@Composable
fun HostKeyDialog(key: SshHostKey, previous: String?, onAnswer: (Boolean) -> Unit) {
    AlertDialog(
        onDismissRequest = { onAnswer(false) },
        title = { Text("Check the server's key") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (previous == null) {
                    Text("This phone has not connected to this server before. Its key fingerprint is:")
                } else {
                    Text("The server shows another key than the one this phone remembers.")
                    Text("Remembered:", style = MaterialTheme.typography.bodySmall)
                    Text(previous, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    Text("Now:")
                }
                SelectionContainer {
                    Text(key.fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
                }
                Text(
                    "Compare it with the server's own, for example with ssh-keygen -lf on its host key file, " +
                        "or with the fingerprint your computer showed when it first connected. " +
                        "If they differ, someone may be intercepting the connection: do not continue.",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    if (previous == null) "Rootvault remembers this key. A different key later stops the sync with a warning."
                    else "Only continue if you know the server got a new key, for example because it was reinstalled.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = { TextButton(onClick = { onAnswer(true) }) { Text("It matches") } },
        dismissButton = { TextButton(onClick = { onAnswer(false) }) { Text("Cancel") } },
    )
}
