package io.github.rootvaultapp.rootvault.ui

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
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
import androidx.core.content.FileProvider
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.core.MasterCheck
import io.github.rootvaultapp.rootvault.core.masterPasswordCheck
import io.github.rootvaultapp.rootvault.core.ExportKind
import io.github.rootvaultapp.rootvault.core.ExportResult
import io.github.rootvaultapp.rootvault.core.TagView
import io.github.rootvaultapp.rootvault.core.isEncryptedExport
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException
import io.github.rootvaultapp.rootvault.security.STORE_FILE_LIMIT
import io.github.rootvaultapp.rootvault.security.readDocument
import io.github.rootvaultapp.rootvault.security.writeDocument
import kotlinx.coroutines.launch
import java.io.File
import java.time.LocalDate

/** Exports handed to the share sheet live here until Rootvault is in front again. */
private fun shareDir(ctx: Context) = File(ctx.cacheDir, "share")

/** Delete exports that were shared: called when the app starts and when it comes back to the front. */
fun clearShared(ctx: Context) {
    shareDir(ctx).listFiles()?.forEach { f ->
        // Overwrite first: cache files are plain files on the phone's storage.
        runCatching { f.writeBytes(ByteArray(f.length().toInt())) }
        f.delete()
    }
}

/** Hand [bytes] to the share sheet as a file [name]; Rootvault deletes its copy when it is in front again. */
fun shareBytes(ctx: Context, name: String, mime: String, bytes: ByteArray, title: String) {
    val dir = shareDir(ctx).apply { mkdirs() }
    val f = File(dir, name)
    f.writeBytes(bytes)
    val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".share", f)
    val send = Intent(Intent.ACTION_SEND).apply {
        type = mime
        putExtra(Intent.EXTRA_STREAM, uri)
        clipData = ClipData.newRawUri(name, uri)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    ctx.startActivity(Intent.createChooser(send, title).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
}

private enum class Target { FILE, SHARE }

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ExportScreen(c: Controller) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var kind by rememberSaveable { mutableStateOf(ExportKind.ENCRYPTED) }
    var query by rememberSaveable { mutableStateOf("") }
    var tag by rememberSaveable { mutableStateOf<String?>(null) }
    var pass by remember { mutableStateOf("") }
    var pass2 by remember { mutableStateOf("") }
    var tags by remember { mutableStateOf<List<TagView>>(emptyList()) }
    var target by remember { mutableStateOf<Target?>(null) }
    var warnShare by remember { mutableStateOf(false) }
    var askMaster by remember { mutableStateOf(false) }
    // The finished export waits here while the system's "save as" screen is open.
    var pending by remember { mutableStateOf<ExportResult?>(null) }
    var done by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { tags = runCatching { c.tags() }.getOrDefault(emptyList()) }

    fun report(r: ExportResult, where: String): String {
        var m = "${r.items} item(s) $where."
        if (r.droppedFields > 0u) m += "\n\n${r.droppedFields} value(s) do not fit into CSV and were left out. Use Rootvault JSON or the encrypted file to keep everything."
        if (r.formulaCells > 0u) m += "\n\n${r.formulaCells} value(s) start with = + - or @. A spreadsheet may run them as formulas: import the file with all columns as text."
        if (kind != ExportKind.ENCRYPTED) m += "\n\nThis file is NOT encrypted. Delete it when you no longer need it."
        return m
    }

    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri: Uri? ->
        val r = pending ?: return@rememberLauncherForActivityResult
        pending = null
        if (uri == null) {
            r.bytes.fill(0)
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            try {
                ctx.contentResolver.writeDocument(uri, r.bytes)
                done = report(r, "written to the file")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = "The file could not be written: ${e.message}"
            } finally {
                r.bytes.fill(0)
            }
        }
    }

    fun share(r: ExportResult) {
        try {
            shareBytes(ctx, r.fileName, r.mimeType, r.bytes, "Share the export")
            done = report(r, "handed to the share menu") + "\n\nRootvault deletes its own copy when you close this message or come back to Rootvault."
        } catch (e: Exception) {
            c.error = "The export could not be shared: ${e.message}"
        } finally {
            r.bytes.fill(0)
        }
    }

    var weakPass by remember { mutableStateOf<Pair<Target, MasterCheck>?>(null) }
    fun go(t: Target) {
        c.error = null
        target = t
        if (t == Target.SHARE && kind != ExportKind.ENCRYPTED) warnShare = true else askMaster = true
    }
    fun start(t: Target) {
        if (kind == ExportKind.ENCRYPTED) {
            if (pass.isEmpty()) return run { c.error = "Choose a passphrase for the file." }
            if (pass != pass2) return run { c.error = "The passphrases differ." }
            val rating = masterPasswordCheck(pass)
            if (rating.weak) return run { weakPass = t to rating }
        }
        go(t)
    }

    Page(c, "Export", onBack = { c.goBack() }) {
        Text("Format", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
        listOf(
            ExportKind.ENCRYPTED to ("Encrypted Rootvault file (.rootvault)" to "Everything, sealed with a passphrase you choose. Safe to store or send."),
            ExportKind.JSON to ("Rootvault JSON" to "Everything, NOT encrypted."),
            ExportKind.CSV to ("CSV" to "For spreadsheets and other password managers, NOT encrypted. Fields that do not fit a column are left out."),
        ).forEach { (k, t) ->
            ListItem(
                headlineContent = { Text(t.first) },
                supportingContent = { Text(t.second) },
                leadingContent = { RadioButton(selected = kind == k, onClick = null) },
                modifier = Modifier.selectable(selected = kind == k, role = Role.RadioButton) { kind = k },
            )
        }
        if (kind == ExportKind.ENCRYPTED) {
            val check = rememberMasterCheck(pass)
            Field(pass, { pass = it }, "Passphrase for the file", secret = true, supporting = check?.note(), warn = check?.weak == true)
            Field(pass2, { pass2 = it }, "Repeat the passphrase", secret = true, supporting = "Without it, nobody can open the file, you included.")
        } else {
            Text(
                "This file is NOT encrypted: it holds your passwords in plain text. Anyone and any app that gets it can read them. Delete it when you no longer need it.",
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(16.dp),
            )
        }
        Text("Items", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
        Field(query, { query = it }, "Only items matching (empty = all)", supporting = "Same as the search box, e.g. type:login")
        if (tags.isNotEmpty()) {
            FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                tags.forEach { t ->
                    FilterChip(selected = tag == t.name, onClick = { tag = if (tag == t.name) null else t.name }, label = { Text(t.name) })
                }
            }
            Text(
                if (tag == null) "All tags" else "Only items with the tag ${tag}",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(enabled = c.busy == null, onClick = { start(Target.FILE) }, modifier = Modifier.fillMaxWidth()) { Text(c.busy ?: "Save to a file…") }
            OutlinedButton(enabled = c.busy == null, onClick = { start(Target.SHARE) }, modifier = Modifier.fillMaxWidth()) { Text("Share…") }
        }
    }
    weakPass?.let { (t, w) ->
        WeakSecretDialog("passphrase", w, onUse = { weakPass = null; go(t) }, onDismiss = { weakPass = null }, target = "the export file")
    }
    if (warnShare) {
        AlertDialog(
            onDismissRequest = { warnShare = false },
            title = { Text("Share your passwords unencrypted?") },
            text = {
                Text(
                    "The app you share with gets every password in plain text. Mail and chat apps keep copies on their servers, " +
                        "often for good, and anyone who reads the message can use them. Prefer the encrypted file.",
                )
            },
            confirmButton = { TextButton(onClick = { warnShare = false; askMaster = true }) { Text("Share unencrypted") } },
            dismissButton = { TextButton(onClick = { warnShare = false; kind = ExportKind.ENCRYPTED }) { Text("Use the encrypted file") } },
        )
    }
    if (askMaster) {
        SecretsDialog(
            "Confirm with the master password",
            "The export holds every password of the vault, so it needs the master password, not the fingerprint.",
            listOf("Master password"), "Export",
            onDismiss = { askMaster = false },
        ) { v ->
            askMaster = false
            val t = target ?: return@SecretsDialog
            c.export(v[0], query, tag, kind, if (kind == ExportKind.ENCRYPTED) pass else null, LocalDate.now().toString()) { r ->
                when (t) {
                    Target.FILE -> {
                        pending = r
                        save.launch(r.fileName)
                    }
                    Target.SHARE -> share(r)
                }
            }
        }
    }
    done?.let { m ->
        // Closing the message also deletes a shared copy: the user is back from the share target.
        val close: () -> Unit = { done = null; clearShared(ctx); c.goBack() }
        AlertDialog(
            onDismissRequest = close,
            title = { Text("Exported") },
            text = { Text(m) },
            confirmButton = { TextButton(onClick = close) { Text("OK") } },
        )
    }
}

/** "Import" in the vault menu: pick a file, ask for its passphrase if it is encrypted, import. */
@Composable
fun rememberImport(c: Controller): () -> Unit {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var encrypted by remember { mutableStateOf<ByteArray?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val bytes = ctx.contentResolver.readDocument(uri, STORE_FILE_LIMIT)
                if (isEncryptedExport(bytes)) encrypted = bytes else c.importFile(bytes, null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    encrypted?.let { bytes ->
        SecretsDialog(
            "Import an encrypted export", "Enter the passphrase this export was made with.", listOf("Passphrase"), "Import",
            onDismiss = { encrypted = null; bytes.fill(0) },
        ) { v ->
            encrypted = null
            c.importFile(bytes, v[0])
        }
    }
    return { pick.launch(arrayOf("*/*")) }
}
