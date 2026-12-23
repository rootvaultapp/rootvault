package io.github.rootvaultapp.rootvault.ui

import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.core.MasterCheck
import io.github.rootvaultapp.rootvault.core.masterPasswordCheck
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch

/** A screen with a top bar, the busy bar, the error line and the toast snackbar. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Page(
    c: Controller,
    title: String,
    onBack: (() -> Unit)? = null,
    actions: @Composable () -> Unit = {},
    fab: @Composable () -> Unit = {},
    bottomBar: @Composable () -> Unit = {},
    scroll: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    val snack = remember { SnackbarHostState() }
    val toast = c.toast
    LaunchedEffect(toast) {
        if (toast != null) {
            snack.showSnackbar(toast)
            c.toast = null
        }
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title, maxLines = 1) },
                navigationIcon = {
                    if (onBack != null) {
                        IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                    }
                },
                actions = { actions() },
            )
        },
        floatingActionButton = fab,
        bottomBar = bottomBar,
        snackbarHost = { SnackbarHost(snack) },
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize().imePadding()) {
            if (c.busy != null) LinearProgressIndicator(Modifier.fillMaxWidth())
            val err = c.error
            if (err != null) {
                SelectionContainer {
                    Text(
                        err,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                    )
                }
            }
            val inner = if (scroll) Modifier.verticalScroll(rememberScrollState()) else Modifier
            Column(
                inner.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(0.dp),
                content = content,
            )
        }
    }
}

val FormPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp)

/**
 * A change is saved on the phone but has not reached the vault store yet (design.md §14
 * "Edits"): shows upload progress or why the change is still pending.
 */
@Composable
fun UploadBanner(c: Controller) {
    val v = c.view ?: return
    if (!v.unsynced) return
    val reason = c.folderProblem?.message ?: v.syncError
    val text = when {
        c.syncing && !v.readOnly -> "Saved on this phone. Uploading it to your vault…"
        reason != null -> "Saved on this phone. Upload pending. $reason"
        else -> "Saved on this phone. Not uploaded to your vault yet."
    }
    Row(
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.secondaryContainer).padding(horizontal = 16.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        if (c.syncing) CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onSecondaryContainer)
        Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSecondaryContainer)
    }
}

@Composable
fun Field(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    secret: Boolean = false,
    keyboard: KeyboardType = KeyboardType.Text,
    singleLine: Boolean = true,
    supporting: String? = null,
    trailing: @Composable (() -> Unit)? = null,
    warn: Boolean = false,
) {
    var shown by rememberSaveable { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = singleLine,
        minLines = if (singleLine) 1 else 3,
        visualTransformation = if (secret && !shown) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(
            keyboardType = if (secret) KeyboardType.Password else keyboard,
            imeAction = if (singleLine) ImeAction.Next else ImeAction.Default,
            autoCorrectEnabled = !secret && keyboard == KeyboardType.Text,
        ),
        supportingText = supporting?.let { { Text(it, color = if (warn) MaterialTheme.colorScheme.error else Color.Unspecified) } },
        // A secret field always has the show/hide eye; a custom icon (password generator,
        // QR scanner) sits beside it instead of replacing it.
        trailingIcon = if (!secret && trailing == null) null else {
            {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    trailing?.invoke()
                    if (secret) {
                        IconButton(onClick = { shown = !shown }) {
                            Icon(if (shown) Icons.Default.VisibilityOff else Icons.Default.Visibility, if (shown) "Hide" else "Show")
                        }
                    }
                }
            }
        },
        modifier = Modifier.fillMaxWidth().padding(FormPadding),
    )
}

/**
 * A dialog with one or more password fields; [onConfirm] gets the entries in order.
 * [newAt]: the field that takes a new master password or passphrase (a repeat field may
 * follow it); it gets a strength note, and a weak one asks once before [onConfirm].
 */
@Composable
fun SecretsDialog(
    title: String, text: String, labels: List<String>, action: String, onDismiss: () -> Unit,
    newAt: Int? = null, newWhat: String = "password", onConfirm: (List<String>) -> Unit,
) {
    val values = remember(labels) { mutableStateListOf(*Array(labels.size) { "" }) }
    var weak by remember { mutableStateOf<MasterCheck?>(null) }
    val check = newAt?.let { rememberMasterCheck(values[it]) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (text.isNotEmpty()) Text(text)
                labels.forEachIndexed { i, label ->
                    OutlinedTextField(
                        value = values[i], onValueChange = { values[i] = it }, label = { Text(label) },
                        singleLine = true, visualTransformation = PasswordVisualTransformation(),
                        supportingText = if (i == newAt && check != null) {
                            { Text(check.note(), color = if (check.weak) MaterialTheme.colorScheme.error else Color.Unspecified) }
                        } else null,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(enabled = values.all { it.isNotEmpty() }, onClick = {
                // A repeat that differs is reported by the change itself; warn only about what would be kept.
                val repeatDiffers = newAt != null && newAt + 1 < values.size && values[newAt] != values[newAt + 1]
                val c = newAt?.takeIf { !repeatDiffers }?.let { masterPasswordCheck(values[it]) }
                if (c?.weak == true) weak = c else onConfirm(values.toList())
            }) { Text(action) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
    weak?.let { w ->
        WeakSecretDialog(
            newWhat, w, onUse = { weak = null; onConfirm(values.toList()) }, onDismiss = { weak = null },
            target = if (newWhat == "passphrase") "a copy of this phone's data" else "a copy of your vault (for example from your storage)",
        )
    }
}

/** Rating of a new master password or passphrase as it is typed; null while it is empty. */
@Composable
fun rememberMasterCheck(value: String): MasterCheck? {
    var check by remember { mutableStateOf<MasterCheck?>(null) }
    LaunchedEffect(value) {
        if (value.isEmpty()) {
            check = null
            return@LaunchedEffect
        }
        delay(150) // rate once typing pauses
        check = withContext(Dispatchers.Default) { masterPasswordCheck(value) }
    }
    return check
}

/** "Very weak · a large GPU cluster guesses it in 2 seconds · This is a commonly used password." */
fun MasterCheck.note(): String =
    label.replaceFirstChar { it.uppercase() } + " · " +
        (if (weak) "a large GPU cluster guesses it ${crackPhrase()}" else "${"%.0f".format(bits)} bits") +
        (warning?.let { " · $it" } ?: "")

/** "at once" or "in about 3 days". */
fun MasterCheck.crackPhrase(): String = if (crack == "instant") "at once" else "in about $crack"

/**
 * Shown once when a weak master password or passphrase is chosen. It explains the risk
 * and lets the user keep it (AGENTS.md §4: warn, don't forbid).
 */
@Composable
fun WeakSecretDialog(
    what: String, check: MasterCheck, onUse: () -> Unit, onDismiss: () -> Unit,
    target: String = "a copy of your vault (for example from your storage)",
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Use this weak $what?") },
        text = {
            Text(
                "Anyone who gets $target can try one password after another on it, without limit. " +
                    "A large GPU cluster would guess this one ${check.crackPhrase()}." +
                    (check.warning?.let { " $it" } ?: "") +
                    " Four or more random words are far harder to guess and still easy to remember.",
            )
        },
        confirmButton = { TextButton(onClick = onUse) { Text("Use it anyway") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Choose another") } },
    )
}

/**
 * Opens the system folder picker at the vault's folder, for choosing it again after
 * Android dropped the permission or the folder was moved; the controller takes it from
 * there. Returns the function that opens the picker.
 */
@Composable
fun rememberChooseFolderAgain(c: Controller): () -> Unit {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            runCatching {
                ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            }
            c.folderChosenAgain(uri.toString())
        }
    }
    return {
        scope.launch {
            val start = c.storeLocation()?.let { loc ->
                runCatching { Uri.parse(loc).let { DocumentsContract.buildDocumentUriUsingTree(it, DocumentsContract.getTreeDocumentId(it)) } }.getOrNull()
            }
            pick.launch(start)
        }
    }
}

/** A calm note (not an error): why the vault store is out of reach, and what to do. */
@Composable
fun StoreHint(text: String, chooseAgain: (() -> Unit)?) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
            .background(MaterialTheme.colorScheme.secondaryContainer, MaterialTheme.shapes.medium)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(text, color = MaterialTheme.colorScheme.onSecondaryContainer)
        if (chooseAgain != null) {
            OutlinedButton(onClick = chooseAgain) { Text("Choose the folder again") }
        }
    }
}

/**
 * The pairing code as an emoji grid and letters. The letters can be selected and copied, so
 * they can be sent to whoever looks at the other device (the code is not secret: it only
 * has to match).
 */
@Composable
fun PairingCodeView(c: Controller, code: io.github.rootvaultapp.rootvault.core.PairingCode, emojiSize: androidx.compose.ui.unit.TextUnit) {
    Column(Modifier.fillMaxWidth(), horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally) {
        code.emojis.chunked(3).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                row.forEach { Text(it, fontSize = emojiSize) }
            }
        }
        SelectionContainer {
            Text(
                code.letters,
                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(top = 12.dp),
            )
        }
        TextButton(onClick = { c.copyText("Code", code.letters) }) { Text("Copy code") }
    }
}
