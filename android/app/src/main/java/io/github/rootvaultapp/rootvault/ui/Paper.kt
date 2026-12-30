package io.github.rootvaultapp.rootvault.ui

import android.app.Activity
import android.content.Context
import android.net.Uri
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.DateStyle
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.MasterCheck
import io.github.rootvaultapp.rootvault.core.PaperForm
import io.github.rootvaultapp.rootvault.core.PaperKey
import io.github.rootvaultapp.rootvault.core.PaperNext
import io.github.rootvaultapp.rootvault.core.PaperSplit
import io.github.rootvaultapp.rootvault.core.RvException
import io.github.rootvaultapp.rootvault.core.isPaperCode
import io.github.rootvaultapp.rootvault.core.masterPasswordCheck
import io.github.rootvaultapp.rootvault.core.paperRisk
import io.github.rootvaultapp.rootvault.core.paperTyping
import io.github.rootvaultapp.rootvault.security.STORE_FILE_LIMIT
import io.github.rootvaultapp.rootvault.security.readDocument
import io.github.rootvaultapp.rootvault.security.writeDocument
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
private fun Note(text: String, warn: Boolean = false) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = if (warn) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
    )
}

@Composable
private fun Heading(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 4.dp))
}

@Composable
private fun SwitchRow(title: String, text: String?, on: Boolean, onChange: (Boolean) -> Unit) {
    ListItem(
        headlineContent = { Text(title) },
        supportingContent = text?.let { { Text(it) } },
        trailingContent = { Switch(checked = on, onCheckedChange = null) },
        modifier = Modifier.toggleable(value = on, role = Role.Switch, onValueChange = onChange),
    )
}

@Composable
private fun Wide(text: String, enabled: Boolean, onClick: () -> Unit) {
    Button(enabled = enabled, onClick = onClick, modifier = Modifier.fillMaxWidth().padding(16.dp)) { Text(text) }
}

/** Make a paper backup: the form, then printing it and writing down its key. */
@Composable
fun PaperScreen(c: Controller, activity: Activity) {
    val sheet = c.paper
    if (sheet == null) PaperFormScreen(c) else PaperDoneScreen(c, activity, sheet)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PaperFormScreen(c: Controller) {
    var name by rememberSaveable { mutableStateOf("") }
    var note by remember { mutableStateOf<String?>(null) }
    var protect by rememberSaveable { mutableStateOf(true) }
    var place by rememberSaveable { mutableStateOf(PaperKey.SHEET) }
    var split by rememberSaveable { mutableStateOf(false) }
    var of by rememberSaveable { mutableStateOf("3") }
    var need by rememberSaveable { mutableStateOf("2") }
    var master by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        runCatching { c.paperDefaults() }.onSuccess {
            if (name.isEmpty()) name = it.name
            note = it.note
        }
    }
    BackHandler(enabled = c.busy != null) {}
    val numbers = need.toUByteOrNull() to of.toUByteOrNull()
    val form = PaperForm(name, place, protect, if (split) PaperSplit(numbers.first ?: 0u, numbers.second ?: 0u) else null)
    val risk = remember(form) { paperRisk(form) }
    val badNumber = split && (numbers.first == null || numbers.second == null)
    Page(c, "Paper backup", onBack = { if (c.busy == null) c.goBack() }) {
        Note("A printed sheet with a QR code that can add a new device when all others are lost. It holds no entries, only the way to them.")
        SwitchRow(
            "Protect with the current master password",
            "Restoring asks for the master password as it is today, also after you change it.",
            protect,
        ) { protect = it }
        Heading("Handwritten key")
        FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(PaperKey.SHEET to "On the sheet", PaperKey.SEPARATE to "On a page of its own", PaperKey.NONE to "None").forEach { (k, label) ->
                FilterChip(selected = place == k, onClick = { place = k }, label = { Text(label) })
            }
        }
        if (place != PaperKey.NONE) Note("You write it down; the printer never gets it.")
        SwitchRow("Split over several sheets", "Only some of the sheets together restore the vault.", split) { split = it }
        if (split) {
            Field(of, { of = it.filter(Char::isDigit) }, "Sheets to print", keyboard = KeyboardType.Number)
            Field(need, { need = it.filter(Char::isDigit) }, "Sheets needed to restore", keyboard = KeyboardType.Number)
        }
        Field(name, { name = it }, "Name in the device list")
        Card(Modifier.fillMaxWidth().padding(16.dp)) {
            Text(
                if (badNumber) "Enter how many sheets to print and how many of them are needed (at most 255)." else risk.text.replaceFirstChar { it.uppercase() },
                color = if (badNumber || !risk.ok) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.padding(16.dp),
            )
        }
        note?.let { Note(it, warn = true) }
        Field(master, { master = it }, "Master password", secret = true)
        Wide(c.busy ?: "Create", c.busy == null && risk.ok && !badNumber && master.isNotEmpty()) {
            c.createPaper(form, master) { master = "" }
        }
    }
}

@Composable
private fun PaperDoneScreen(c: Controller, activity: Activity, sheet: Controller.PaperSheet) {
    val made = sheet.made
    val ctx = LocalContext.current
    val view = LocalView.current
    val scope = rememberCoroutineScope()
    var typed by remember { mutableStateOf("") }
    var wrong by remember { mutableStateOf<String?>(null) }
    // Typing the key from the paper; the key is hidden meanwhile.
    var checking by remember { mutableStateOf(false) }
    var leaving by remember { mutableStateOf(false) }
    // The user copies the key by hand: the screen must not go dark (and lock) meanwhile.
    DisposableEffect(view) {
        view.keepScreenOn = true
        onDispose { view.keepScreenOn = false }
    }
    fun leave() {
        if (c.busy != null) return
        if (sheet.out && (made.key == null || sheet.keyChecked)) c.leavePaper(discard = false) else leaving = true
    }
    BackHandler { leave() }

    fun attempt(what: String, f: suspend () -> Unit) {
        scope.launch {
            c.error = null
            try {
                f()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = "$what: ${e.userMessage()}"
            }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pdf")) { uri: Uri? ->
        if (uri != null) attempt("The PDF could not be saved") {
            val pdf = c.paperPdf(usesLetter())
            try {
                ctx.contentResolver.writeDocument(uri, pdf)
            } finally {
                pdf.fill(0)
            }
            sheet.out = true
            c.toast = "Saved. Delete the file once it is printed."
        }
    }

    Page(c, "Paper backup", onBack = { leave() }) {
        val pages = made.pages.toInt()
        Heading(if (pages == 1) "1. Print the sheet" else "1. Print the $pages pages, each on its own paper")
        Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Button(enabled = c.busy == null, modifier = Modifier.fillMaxWidth(), onClick = {
                attempt("The backup could not be printed") {
                    val job = printPaper(activity, made.fileName, pages, c.paperPdf(false), c.paperPdf(true))
                        ?: throw RvException.Invalid("This phone has no print service. Save the PDF and print it elsewhere.")
                    c.followPrint(sheet, job)
                }
            }) { Text("Print") }
            OutlinedButton(enabled = c.busy == null, modifier = Modifier.fillMaxWidth(), onClick = {
                attempt("The PDF could not be saved") { save.launch(made.fileName) }
            }) { Text("Save as PDF") }
        }
        made.key?.let { key ->
            Heading("2. Write down this key. It is shown only now.")
            Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
                if (checking) {
                    Text("Hidden while you check it", textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(16.dp))
                } else Text(
                    // Whole groups of four per line, however narrow the screen.
                    key.split('-').chunked(3).joinToString("-\n") { it.joinToString("-") },
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.headlineSmall,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                )
            }
        }
        val dates = remember { DateStyle.ofRegion() }
        made.steps.forEach { Note("• ${dates.inText(it)}") }
        // With the key in view, typing it would only copy it from the screen.
        if (made.key != null && !checking) {
            OutlinedButton(onClick = { checking = true }, modifier = Modifier.padding(horizontal = 16.dp)) { Text("Check what I wrote… (optional)") }
        }
        if (made.key != null && checking) {
            Field(
                typed, { typed = it; wrong = null }, "Type the key from the paper", keyboard = KeyboardType.Password,
                supporting = if (sheet.keyChecked) "Correct." else wrong,
                warn = wrong != null && !sheet.keyChecked,
            )
            FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    enabled = typed.isNotBlank() && !sheet.keyChecked,
                    onClick = { scope.launch { wrong = c.checkPaperKey(typed) } },
                ) { Text("Check") }
                TextButton(onClick = { checking = false; typed = ""; wrong = null }) { Text("Show the key again") }
            }
        }
        Wide(c.busy ?: "Done", c.busy == null) { leave() }
    }
    if (leaving) {
        AlertDialog(
            onDismissRequest = { leaving = false },
            title = { Text("Is the paper backup finished?") },
            text = {
                Text(
                    if (!sheet.out) "The backup was not printed or saved yet, and it cannot be shown again."
                    else if (made.key != null) "The key is never shown again. Without it the backup is worthless."
                    else "The backup cannot be printed again.",
                )
            },
            confirmButton = {
                Column(horizontalAlignment = Alignment.End) {
                    if (sheet.out) TextButton(onClick = { leaving = false; c.leavePaper(discard = false) }) { Text("It is finished") }
                    TextButton(onClick = { leaving = false }) { Text("Go back") }
                    TextButton(onClick = { leaving = false; c.leavePaper(discard = true) }) { Text("Discard the backup") }
                }
            },
        )
    }
}

/** Get into a vault with a paper backup: read the sheet, unlock it, find the vault, then join or copy it. */
@Composable
fun PaperRestoreScreen(c: Controller, s: Screen.PaperRestore) {
    val now = c.restore
    var device by rememberSaveable { mutableStateOf(Build.MODEL ?: "Phone") }
    // The last master password entered, offered again where the same one is likely.
    var password by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    // Only a phone that was never set up asks for a password first.
    LaunchedEffect(Unit) { if (!s.firstRun && now == null) c.startRestore("") }
    BackHandler(enabled = c.busy != null) {}
    // A new step starts at its top.
    key(now?.javaClass) {
        c.hostKeyCheck?.let { HostKeyDialog(it.key, it.previous, onAnswer = { ok -> c.trustHostKey(ok) }) }
        Page(c, "Restore from paper", onBack = { if (c.busy == null) c.goBack() }) {
            when (now) {
                null -> if (s.firstRun) {
                    Note("A paper backup adds this phone to your vault when no other device can. You need the sheet, its handwritten key if it has one, and usually the vault's master password.")
                    Field(
                        password, { password = it }, "Master password", secret = true,
                        supporting = "The current master password of your vault. This phone unlocks with it. If it is lost, enter the new one you want to use.",
                    )
                    Wide(c.busy ?: "Continue", c.busy == null && password.isNotEmpty()) { c.startRestore(password) }
                }
                is PaperNext.Sheets -> ReadSheet(c, now.status)
                is PaperNext.Unlock -> UnlockSheet(c, now, key, { key = it }, password) { password = it }
                is PaperNext.Store -> FindVault(c, now) { c.restoreStep("Opening the vault…") { c.engine.paperUnlock(key, password) } }
                is PaperNext.Found -> JoinOrCopy(c, now, device, { device = it }, password)
            }
        }
    }
}

@Composable
private fun ColumnScope.ReadSheet(c: Controller, status: String) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var scanning by remember { mutableStateOf(false) }
    var typed by remember(status) { mutableStateOf("") }
    val check = remember(typed) { paperTyping(typed) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        scope.launch { uris.forEach { readPaperFile(c, ctx, it) } }
    }
    Heading(status.ifEmpty { "Read the sheet" })
    Note("Rootvault reads the QR code of the paper backup.")
    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Button(enabled = c.busy == null, modifier = Modifier.fillMaxWidth(), onClick = { scanning = true }) { Text("Scan with the camera") }
        OutlinedButton(enabled = c.busy == null, modifier = Modifier.fillMaxWidth(), onClick = { pick.launch(arrayOf("image/*", "application/pdf")) }) {
            Text("Open a photo or the PDF")
        }
    }
    Heading("Or type the code")
    Note(
        if (status.isNotEmpty()) "Lines 7 to 9 of the next sheet are enough."
        else "The lines under the QR code. Capitals and spaces do not matter, and mistakes show at once.",
    )
    Field(
        typed, { typed = it }, "Code from the sheet", keyboard = KeyboardType.Password, singleLine = false,
        supporting = check.text.ifEmpty { null }?.replaceFirstChar { it.uppercase() }, warn = !check.ok,
    )
    Wide(c.busy ?: "Continue", c.busy == null && check.complete) {
        c.restoreStep("Reading…") { c.engine.paperTyped(typed) }
    }
    if (scanning) {
        QrScanDialog(
            "Hold the camera over the QR code of the paper backup, flat and in good light.",
            onResult = { text -> scanning = false; c.restoreStep("Reading…") { c.engine.paperScan(text) } },
            onDismiss = { scanning = false },
            dense = true,
            accept = ::isPaperCode,
        )
    }
}

/** A photo, scan or screenshot of a sheet, or a PDF of it. */
private suspend fun readPaperFile(c: Controller, ctx: Context, uri: Uri) = c.restoreFile {
    val bytes = ctx.contentResolver.readDocument(uri, STORE_FILE_LIMIT)
    if (bytes.decodeToString(0, minOf(5, bytes.size)) != "%PDF-") {
        val text = runCatching { readQrPicture(ctx, uri) }.getOrNull()
            ?: throw RvException.Invalid("No QR code found in this picture. Try a sharper photo, straight from above, or type the code.")
        return@restoreFile c.engine.paperScan(text)
    }
    try {
        c.engine.paperReadPdf(bytes)
    } catch (e: RvException) {
        // Not as Rootvault wrote it, for example saved by the print dialog or a scanner app.
        val texts = runCatching { readQrPdf(ctx, uri) }.getOrNull()?.filter(::isPaperCode).orEmpty()
        texts.map { c.engine.paperScan(it) }.lastOrNull() ?: throw e
    }
}

@Composable
private fun UnlockSheet(c: Controller, now: PaperNext.Unlock, key: String, onKey: (String) -> Unit, password: String, onPassword: (String) -> Unit) {
    Heading("Open the paper backup")
    Note(
        if (now.key && now.password) "It asks for its handwritten key and for the master password from the day it was printed."
        else if (now.key) "It asks for its handwritten key."
        else "It asks for the master password from the day it was printed.",
    )
    if (now.key) Field(key, onKey, "Handwritten key", keyboard = KeyboardType.Password)
    if (now.password) Field(password, onPassword, "Master password from that day", secret = true)
    Wide(c.busy ?: "Open", c.busy == null && (!now.key || key.isNotBlank()) && (!now.password || password.isNotEmpty())) {
        c.restoreStep("Opening the paper backup…") { c.engine.paperUnlock(key, if (now.password) password else "") }
    }
}

@Composable
private fun FindVault(c: Controller, now: PaperNext.Store, again: () -> Unit) {
    val store = rememberStoreForm()
    LaunchedEffect(now.hint) { store.prefill(now.hint) }
    Heading("Where is the vault?")
    Note("The storage the vault's other devices use, or a copy of the vault folder.")
    if (now.hint.isNotEmpty()) Note("The sheet names ${now.hint}")
    if (now.error != null) {
        OutlinedButton(enabled = c.busy == null, onClick = again, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            Text("Try the address on the sheet again")
        }
    }
    StoreFields(c, store, "Choose the folder that holds the vault.")
    Wide(c.busy ?: "Continue", c.busy == null) {
        store.submit(c) { c.restoreReach(store.location, store.user, store.secret, store.ncFolder) }
    }
}

@Composable
private fun JoinOrCopy(c: Controller, now: PaperNext.Found, device: String, onDevice: (String) -> Unit, password: String) {
    var copying by rememberSaveable { mutableStateOf(now.problem != null) }
    var current by remember { mutableStateOf(password) }
    var name by rememberSaveable { mutableStateOf(now.name) }
    var master by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    var weak by remember { mutableStateOf<MasterCheck?>(null) }
    val store = rememberStoreForm()
    Heading("Vault found: ${now.name}")
    Note("${if (now.items == 1u) "1 entry" else "${now.items} entries"} · ${DateStyle.ofRegion().inText(now.lastChange)}")
    val problem = now.problem
    if (problem != null) Note(problem, warn = true)
    else Note("If you know of newer changes, the storage holds an old copy. Do not continue then.")
    listOf(
        false to ("Add this phone to the vault" to "Needs the vault's current master password."),
        true to ("Copy into a new vault" to "For when the current master password is lost. The entries go into a new vault with a new master password; the old vault stays as it is."),
    ).forEach { (value, text) ->
        ListItem(
            headlineContent = { Text(text.first) },
            supportingContent = { Text(text.second) },
            leadingContent = { RadioButton(selected = copying == value, onClick = null) },
            modifier = Modifier.selectable(selected = copying == value, role = Role.RadioButton) { copying = value },
        )
    }
    if (copying) {
        Heading("Where to put the new vault")
        StoreFields(c, store, "Choose an empty folder.")
        Field(name, { name = it }, "Vault name")
    }
    Field(device, onDevice, "Name of this phone", supporting = "Shown on your other devices")
    if (copying) {
        val check = rememberMasterCheck(master)
        Field(
            master, { master = it }, "New master password", secret = true,
            supporting = "Protects the new vault. Choose a long one you can remember: it cannot be recovered." + (check?.let { "\n" + it.note() } ?: ""),
            warn = check?.weak == true,
        )
        Field(repeat, { repeat = it }, "Repeat the master password", secret = true)
    } else {
        Field(current, { current = it }, "Current master password", secret = true)
    }
    val copy = { store.submit(c) { c.restoreCopy(store.location, store.user, store.secret, store.ncFolder, name, device, master) } }
    Wide(c.busy ?: if (copying) "Copy into a new vault" else "Add this phone", c.busy == null && (if (copying) master else current).isNotEmpty()) {
        if (!copying) c.restoreJoin(device, current)
        else if (master != repeat) c.error = "The two master passwords differ."
        else {
            val rating = masterPasswordCheck(master)
            if (rating.weak) weak = rating else copy()
        }
    }
    weak?.let { w ->
        WeakSecretDialog("master password", w, onUse = { weak = null; copy() }, onDismiss = { weak = null })
    }
}
