package io.github.rootvaultapp.rootvault.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.RestoreFromTrash
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Unarchive
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.Alignment
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import io.github.rootvaultapp.rootvault.core.TagView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Casino
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.DateStyle
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.Draft
import io.github.rootvaultapp.rootvault.core.DraftChanges
import io.github.rootvaultapp.rootvault.core.DraftField
import io.github.rootvaultapp.rootvault.core.FieldType
import io.github.rootvaultapp.rootvault.core.FieldView
import io.github.rootvaultapp.rootvault.core.ItemDetail
import io.github.rootvaultapp.rootvault.core.ItemEditView
import io.github.rootvaultapp.rootvault.core.KeyWarning
import io.github.rootvaultapp.rootvault.core.TotpCode
import io.github.rootvaultapp.rootvault.core.UriMatch
import io.github.rootvaultapp.rootvault.core.EmailPrefs
import io.github.rootvaultapp.rootvault.core.catchAllAddress
import io.github.rootvaultapp.rootvault.core.passwordStrength
import io.github.rootvaultapp.rootvault.core.plusAddress
import io.github.rootvaultapp.rootvault.core.siteLabel
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun ItemScreen(c: Controller, id: String) {
    var detail by remember(id) { mutableStateOf<ItemDetail?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    // Reload when the app comes back (another screen, e.g. the autofill save screen, may
    // have changed the item) and after a change on this screen; revealed values hide again.
    var rev by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        rev++
        onPauseOrDispose {}
    }
    LaunchedEffect(id, c.view, rev) {
        try {
            detail = c.item(id)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
        }
    }
    val d = detail
    val writable = c.view?.readOnly == false
    Page(
        c, d?.title ?: "", onBack = { c.goBack() },
        actions = {
            if (d != null) {
                val trashed = d.trashNote != null
                if (writable && trashed) {
                    IconButton(onClick = { c.restore(d.id) }) { Icon(Icons.Default.RestoreFromTrash, "Restore") }
                }
                if (writable && !trashed) {
                    IconButton(onClick = { c.editItem(d) }) { Icon(Icons.Default.Edit, "Edit") }
                }
                IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, "More") }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text("History") },
                        enabled = d.hasHistory,
                        leadingIcon = { Icon(Icons.Default.History, null) },
                        onClick = { menu = false; c.navigate(Screen.History(d.id)) },
                    )
                    if (writable && !trashed) {
                        DropdownMenuItem(
                            text = { Text(if (d.archived) "Move out of the archive" else "Archive") },
                            leadingIcon = { Icon(if (d.archived) Icons.Default.Unarchive else Icons.Default.Archive, null) },
                            onClick = { menu = false; c.setArchived(d.id, !d.archived) },
                        )
                        DropdownMenuItem(
                            text = { Text("Move to trash") },
                            leadingIcon = { Icon(Icons.Default.Delete, null) },
                            onClick = { menu = false; confirmDelete = true },
                        )
                    }
                }
            }
        },
    ) {
        UploadBanner(c)
        if (d == null) return@Page
        Text(
            listOfNotNull(d.templateName, "archived".takeIf { d.archived }).joinToString(" · ") +
                if (d.tags.isNotEmpty()) " · " + d.tags.joinToString(", ") else "",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        d.trashNote?.let { note ->
            Notice("In the trash. It is deleted for good $note.") {
                if (writable) TextButton(onClick = { c.restore(d.id) }) { Text("Restore") }
            }
        }
        if (d.conflict) {
            Notice("This item was changed on two devices at once. The newer change was kept; the other one is in the history.") {
                TextButton(onClick = { c.navigate(Screen.History(d.id)) }) { Text("Show history") }
                if (writable) TextButton(onClick = { c.ackConflict(d.id) }) { Text("OK") }
            }
        }
        d.fields.forEach { f -> FieldRow(c, d.id, f, rev) }
        if (d.template == WIFI_TYPE && d.trashNote == null && !d.archived) WifiItemSection(c, d.id)
        if (d.autofillApps.isNotEmpty() || d.template != WIFI_TYPE && d.fields.any { it.key == "password" || it.key == "url" }) {
            AutofillSection(c, d, writable && d.trashNote == null, onChanged = { rev++ })
        }
    }
    if (confirmDelete && d != null) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Move \"${d.title}\" to the trash?") },
            text = { Text("You can restore it from the trash (menu ⋮ → Trash) for 30 days.") },
            confirmButton = { TextButton(onClick = { confirmDelete = false; c.delete(d.id) }) { Text("Move to trash") } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}

/** A highlighted note at the top of the item with its buttons. */
@Composable
private fun Notice(text: String, buttons: @Composable () -> Unit) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
            .clip(MaterialTheme.shapes.medium)
            .background(MaterialTheme.colorScheme.secondaryContainer)
            .padding(start = 16.dp, top = 12.dp, end = 8.dp, bottom = 4.dp),
    ) {
        Text(text, color = MaterialTheme.colorScheme.onSecondaryContainer)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) { buttons() }
    }
}

@Composable
private fun FieldRow(c: Controller, itemId: String, f: FieldView, rev: Int) {
    val sourceView = LocalView.current
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val dates = remember { DateStyle.ofRegion() }
    var revealed by remember(f.key, rev) { mutableStateOf<String?>(null) }
    var totp by remember(f.key) { mutableStateOf<TotpCode?>(null) }
    if (f.kind == FieldType.TOTP) {
        LaunchedEffect(f.key) {
            while (true) {
                totp = runCatching { c.totp(itemId, f.key) }.getOrNull()
                delay(1_000)
            }
        }
    }
    val shown = when {
        f.kind == FieldType.TOTP -> totp?.let { "${it.code.chunked(3).joinToString(" ")}   (${it.secondsLeft} s)" } ?: "…"
        f.sensitive -> revealed ?: "••••••••"
        f.kind == FieldType.BOOL -> if (isYes(f.value)) "Yes" else "No"
        f.kind == FieldType.DATE -> dates.show(f.value.orEmpty())
        else -> f.value ?: ""
    }
    ListItem(
        overlineContent = { Text(f.label) },
        headlineContent = {
            Text(shown, fontFamily = if (f.sensitive || f.kind == FieldType.TOTP) FontFamily.Monospace else null)
        },
        trailingContent = {
            Row {
                if (f.kind == FieldType.URL && !f.value.isNullOrBlank()) {
                    IconButton(onClick = {
                        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(f.value))) }
                    }) { Icon(Icons.AutoMirrored.Filled.OpenInNew, "Open") }
                }
                if (f.sensitive && f.kind != FieldType.TOTP) {
                    IconButton(onClick = {
                        if (revealed != null) {
                            revealed = null
                        } else {
                            scope.launch { revealed = runCatching { c.fieldValue(itemId, f.key) }.getOrNull() }
                        }
                    }) { Icon(if (revealed != null) Icons.Default.VisibilityOff else Icons.Default.Visibility, "Show") }
                }
                IconButton(onClick = {
                    when {
                        f.kind == FieldType.TOTP -> c.copyTotp(itemId, f.key, sourceView::hasWindowFocus)
                        f.sensitive -> c.copyField(itemId, f.key, f.label, true, sourceView::hasWindowFocus)
                        else -> c.copyText(f.label, if (f.kind == FieldType.DATE) shown else f.value ?: "")
                    }
                }) { Icon(Icons.Default.ContentCopy, "Copy") }
            }
        },
    )
    HorizontalDivider()
}

private fun isYes(v: String?) = (v ?: "").trim().lowercase() in setOf("yes", "true", "1", "on")

/** Kinds a new custom field can have, with the names the form shows. */
private val customKinds = listOf(
    FieldType.TEXT to "Text",
    FieldType.SECRET to "Hidden (password, PIN)",
    FieldType.URL to "Website",
    FieldType.EMAIL to "Email",
    FieldType.MULTILINE to "Multi-line text",
    FieldType.TOTP to "One-time code (TOTP)",
    FieldType.DATE to "Date",
)

/** A field row of the item form. `custom`: not part of the template, so it can be removed. */
private data class FormField(val key: String, val label: String, val kind: FieldType, val custom: Boolean, val new: Boolean = false)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EditScreen(c: Controller, s: Screen.Edit) {
    val existing = s.item
    var editedTitle by rememberSaveable { mutableStateOf<String?>(null) }
    var baseline by remember(s) { mutableStateOf<ItemEditView?>(null) }
    val title = editedTitle ?: baseline?.title.orEmpty()
    val values = remember(s) { mutableStateMapOf<String, String>() }
    val order = remember(s) { mutableStateListOf<FormField>() }
    val removed = remember(s) { mutableStateListOf<String>() }
    val selectedTags = remember(s) { mutableStateListOf<String>() }
    val newTags = remember(s) { mutableStateListOf<String>() }
    var allTags by remember(s) { mutableStateOf<List<TagView>>(emptyList()) }
    var loaded by remember(s) { mutableStateOf(false) }
    var loadFailed by remember(s) { mutableStateOf(false) }
    var loadAttempt by remember(s) { mutableStateOf(0) }
    var scanFor by remember { mutableStateOf<String?>(null) }
    var adding by remember { mutableStateOf(false) }
    var newTag by rememberSaveable { mutableStateOf("") }
    // The generator over the form, for one field.
    var gen by remember { mutableStateOf<Pair<String, GenKind>?>(null) }
    var replaceKey by remember { mutableStateOf(false) }
    // The question before saving a key and a passphrase that do not fit together.
    var keyWarning by remember(s) { mutableStateOf<Pair<KeyWarning, () -> Unit>?>(null) }
    val sshKeys = listOf("private_key", "public_key", "fingerprint")
    val formScope = rememberCoroutineScope()
    // A new Ed25519 key pair into the form's key fields, as the desktop apps do.
    fun generateSshKey() {
        formScope.launch {
            try {
                val k = c.generateSshKey(title, values["passphrase"].orEmpty())
                listOf(k.privateKey, k.publicKey, k.fingerprint).zip(sshKeys).forEach { (v, key) ->
                    if (order.any { it.key == key }) values[key] = v
                }
                c.toast = "New key pair in the form. Save to keep it."
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    // Generated values per field with their entropy, so the strength note rates an edit of
    // a generated value fairly (see the core's strength estimate).
    val origins = remember { mutableStateMapOf<String, Pair<String, Double>>() }
    LaunchedEffect(s, loadAttempt) {
        loadFailed = false
        try {
            val opening = existing?.let { withContext(Dispatchers.IO) { c.engine.itemForEdit(it.id) } }
            allTags = opening?.tags ?: c.tags()
            baseline = opening
            order.clear()
            values.clear()
            s.template.fields.forEach { order.add(FormField(it.key, it.label, it.kind, custom = false)) }
            opening?.fields?.forEach { f ->
                val field = FormField(f.key, f.label, f.kind, custom = order.none { it.key == f.key })
                val index = order.indexOfFirst { it.key == f.key }
                if (index >= 0) order[index] = field else order.add(field)
                values[f.key] = f.value.orEmpty()
            }
            selectedTags.clear()
            selectedTags.addAll(opening?.selectedTagIds.orEmpty())
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            loadFailed = true
            return@LaunchedEffect
        }
        loaded = true
    }
    Page(c, if (existing == null) "New ${s.template.name}" else "Edit", onBack = { c.goBack() }) {
        if (!loaded) {
            if (loadFailed) {
                Text("Could not load the item form.")
                TextButton(onClick = { loadAttempt++ }) { Text("Retry") }
            }
            return@Page
        }
        Field(title, { editedTitle = it.takeUnless { value -> value == baseline?.title.orEmpty() } }, "Title", supporting = if (order.any { it.key == "url" }) "Leave empty to use the website's name" else null)
        if (s.template.id == WIFI_TYPE) {
            WifiQrButtons(c, scanNow = s.scan) { qr ->
                values["ssid"] = qr.ssid
                values["password"] = qr.password
                values["security"] = qr.security
                values["hidden"] = if (qr.hidden) "yes" else "no"
                if (title.isBlank()) editedTitle = qr.ssid
                c.toast = "Read from the QR code. Save to keep it."
            }
        }
        val site = order.firstOrNull { it.key == "url" || it.kind == FieldType.URL }?.let { values[it.key] }?.let { siteLabel(it) }
        val known = listOf(title, values["username"] ?: "", values["email"] ?: "")
        order.forEach { f -> key(f.key) {
            val key = f.key
            val label = f.label
            val v = values[key] ?: ""
            val remove: (@Composable () -> Unit)? = if (f.custom) {
                {
                    IconButton(onClick = {
                        order.remove(f)
                        values.remove(key)
                        if (!f.new) removed.add(key)
                    }) { Icon(Icons.Default.Close, "Remove field") }
                }
            } else null
            when (f.kind) {
                FieldType.SECRET -> {
                    // An SSH private key or another multi-line secret is no password.
                    val password = key != "private_key" && !v.contains('\n')
                    Field(
                        v, { values[key] = it }, label, secret = true,
                        supporting = if (password) rememberStrengthNote(v, origins[key], known) else null,
                        trailing = {
                            Row {
                                if (password) IconButton(onClick = { gen = key to GenKind.PASSWORD }) { Icon(Icons.Default.Casino, "Generate") }
                                remove?.invoke()
                            }
                        },
                    )
                }
                FieldType.MULTILINE -> Field(v, { values[key] = it }, label, singleLine = false, trailing = remove)
                FieldType.URL -> Field(v, { values[key] = it }, label, keyboard = KeyboardType.Uri, trailing = remove)
                FieldType.EMAIL -> Field(
                    v, { values[key] = it }, label, keyboard = KeyboardType.Email,
                    trailing = {
                        Row {
                            EmailMenu(c, site, onPick = { values[key] = it }, onMore = { gen = key to GenKind.EMAIL })
                            remove?.invoke()
                        }
                    },
                )
                FieldType.TOTP -> Field(
                    v, { values[key] = it }, label, secret = true, supporting = "Scan the QR code, or paste the setup key",
                    trailing = {
                        Row {
                            IconButton(onClick = { scanFor = key }) { Icon(Icons.Default.QrCodeScanner, "Scan QR code") }
                            remove?.invoke()
                        }
                    },
                )
                FieldType.BOOL -> ListItem(
                    headlineContent = { Text(label) },
                    trailingContent = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Switch(checked = isYes(v), onCheckedChange = null)
                            remove?.invoke()
                        }
                    },
                    modifier = Modifier.toggleable(value = isYes(v), role = Role.Switch) { values[key] = if (it) "yes" else "no" },
                )
                FieldType.DATE -> DateField(v, { values[key] = it }, label, trailing = remove)
                else -> if (key == "username") {
                    Field(
                        v, { values[key] = it }, label,
                        trailing = {
                            Row {
                                UsernameMenu(c, onPick = { values[key] = it }, onMore = { gen = key to GenKind.USERNAME })
                                remove?.invoke()
                            }
                        },
                    )
                } else {
                    Field(v, { values[key] = it }, label, trailing = remove)
                }
            }
        } }
        if (order.any { it.key == "private_key" }) {
            TextButton(
                onClick = { if (sshKeys.any { !values[it].isNullOrBlank() }) replaceKey = true else generateSshKey() },
                modifier = Modifier.padding(horizontal = 8.dp),
            ) {
                Icon(Icons.Default.Refresh, null)
                Text("Generate a new key pair (Ed25519)", modifier = Modifier.padding(start = 8.dp))
            }
        }
        TextButton(onClick = { adding = true }, modifier = Modifier.padding(horizontal = 8.dp)) {
            Icon(Icons.Default.Add, null)
            Text("Add a field", modifier = Modifier.padding(start = 8.dp))
        }

        Text("Tags", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp))
        if (allTags.isNotEmpty() || newTags.isNotEmpty()) {
            FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                allTags.forEach { tag ->
                    val on = tag.id in selectedTags
                    FilterChip(
                        selected = on,
                        onClick = { if (on) selectedTags.remove(tag.id) else selectedTags.add(tag.id) },
                        label = { Text(tag.name) },
                        leadingIcon = { TagDot(tag.color) },
                    )
                }
                newTags.toList().forEach { name ->
                    FilterChip(
                        selected = true,
                        onClick = { newTags.remove(name) },
                        label = { Text(name) },
                        leadingIcon = { TagDot(null) },
                    )
                }
            }
        }
        fun addTag() {
            val name = newTag.trim()
            if (name.isEmpty()) return
            val tag = allTags.firstOrNull { it.name.equals(name, ignoreCase = true) }
            if (tag != null) {
                if (tag.id !in selectedTags) selectedTags.add(tag.id)
            } else if (newTags.none { it.equals(name, ignoreCase = true) }) {
                newTags.add(name)
            }
            newTag = ""
        }
        Field(
            newTag, { newTag = it }, "New tag",
            supporting = "Tap a tag to add it to the item or take it off",
            trailing = { IconButton(onClick = { addTag() }, enabled = newTag.isNotBlank()) { Icon(Icons.Default.Add, "Add tag") } },
        )

        Row(Modifier.fillMaxWidth().padding(16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                enabled = c.busy == null,
                onClick = {
                    addTag()
                    val opening = baseline
                    val originalValues = opening?.fields.orEmpty().associate { it.key to it.value.orEmpty() }
                    val originalTags = opening?.selectedTagIds.orEmpty()
                    val draft = Draft(
                        item = existing?.id,
                        template = s.template.id,
                        title = title,
                        fields = order.mapNotNull { field ->
                            val value = values[field.key].orEmpty()
                            if (value == originalValues[field.key].orEmpty()) null
                            else DraftField(field.key, value, if (field.new) field.kind else null)
                        },
                        tags = newTags.toList(),
                    )
                    val changes = DraftChanges(
                        originalTitle = opening?.title.orEmpty(),
                        removedFields = removed.toList(),
                        addedTagIds = selectedTags.filterNot { it in originalTags },
                        removedTagIds = originalTags.filterNot { it in selectedTags },
                    )
                    c.save(draft, changes) { warning -> keyWarning = warning to { c.save(draft, changes) } }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(c.busy ?: "Save") }
        }
        keyWarning?.let { (warning, saveAnyway) ->
            AlertDialog(
                onDismissRequest = { keyWarning = null },
                title = { Text(warning.title) },
                text = { Text(warning.message) },
                confirmButton = { TextButton(onClick = { keyWarning = null; saveAnyway() }) { Text("Save anyway") } },
                dismissButton = { TextButton(onClick = { keyWarning = null }) { Text("Cancel") } },
            )
        }
        if (replaceKey) {
            AlertDialog(
                onDismissRequest = { replaceKey = false },
                title = { Text("Replace the key?") },
                text = { Text("The private key, public key and fingerprint in this form are replaced. The old key stays in the item's history after saving.") },
                confirmButton = { TextButton(onClick = { replaceKey = false; generateSshKey() }) { Text("Replace") } },
                dismissButton = { TextButton(onClick = { replaceKey = false }) { Text("Cancel") } },
            )
        }
        scanFor?.let { key ->
            QrScanDialog(
                "Point the camera at the QR code the website shows for the authenticator app.",
                onResult = { text ->
                    scanFor = null
                    if (text.startsWith("otpauth://", ignoreCase = true)) {
                        values[key] = text
                        c.toast = "One-time code set up"
                    } else {
                        c.error = "This QR code is not a one-time-code setup (otpauth://)."
                    }
                },
                onDismiss = { scanFor = null },
            )
        }
    }
    gen?.let { (key, kind) ->
        GeneratorDialog(
            c, kind, site = order.firstOrNull { it.key == "url" || it.kind == FieldType.URL }?.let { values[it.key] }?.let { siteLabel(it) },
            onUse = { v, origin ->
                values[key] = v
                if (origin != null) origins[key] = origin else origins.remove(key)
            },
            onDismiss = { gen = null },
        )
    }
    if (adding) {
        AddFieldDialog(
            taken = { name -> order.any { it.label.equals(name.trim(), ignoreCase = true) || it.key.equals(name.trim(), ignoreCase = true) } },
            onAdd = { label, kind ->
                adding = false
                order.add(FormField(label, label, kind, custom = true, new = true))
            },
            onDismiss = { adding = false },
        )
    }
}

/** "Strong · 98 bits", and what weakens a typed password; null for an empty field. */
@Composable
private fun rememberStrengthNote(value: String, origin: Pair<String, Double>?, known: List<String>): String? {
    var note by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(value, origin, known) {
        if (value.isEmpty()) {
            note = null
            return@LaunchedEffect
        }
        delay(150) // rate once typing pauses
        val s = withContext(Dispatchers.Default) { passwordStrength(value, origin?.first, origin?.second, known) }
        note = "${s.label.replaceFirstChar { it.uppercase() }} · ${"%.0f".format(s.bits)} bits" + (s.warning?.let { " · $it" } ?: "")
    }
    return note
}

/** Usernames used often in the vault, and the username generator. */
@Composable
private fun UsernameMenu(c: Controller, onPick: (String) -> Unit, onMore: () -> Unit) {
    var open by remember { mutableStateOf(false) }
    var frequent by remember { mutableStateOf<List<String>>(emptyList()) }
    LaunchedEffect(open) {
        if (open) frequent = runCatching { withContext(Dispatchers.IO) { c.engine.frequentUsernames() } }.getOrDefault(emptyList())
    }
    Box {
        IconButton(onClick = { open = true }) { Icon(Icons.Default.ArrowDropDown, "Usernames you use often, or generate one") }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            frequent.forEach { u -> DropdownMenuItem(text = { Text(u) }, onClick = { open = false; onPick(u) }) }
            DropdownMenuItem(text = { Text("Generate a username…") }, onClick = { open = false; onMore() })
        }
    }
}

/** The user's addresses, plus addresses for this site, a random catch-all address, and the email generator. */
@Composable
private fun EmailMenu(c: Controller, site: String?, onPick: (String) -> Unit, onMore: () -> Unit) {
    var open by remember { mutableStateOf(false) }
    var prefs by remember { mutableStateOf<EmailPrefs?>(null) }
    LaunchedEffect(open) {
        if (open) prefs = runCatching { withContext(Dispatchers.IO) { c.engine.emailPrefs() } }.getOrNull()
    }
    Box {
        IconButton(onClick = { open = true }) { Icon(Icons.Default.ArrowDropDown, "Your addresses, or generate one for this site") }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            val p = prefs
            p?.emails?.forEach { m ->
                DropdownMenuItem(text = { Text(m) }, onClick = { open = false; onPick(m) })
                site?.let { runCatching { plusAddress(m, it) }.getOrNull() }?.let { plus ->
                    DropdownMenuItem(text = { Text(plus) }, onClick = { open = false; onPick(plus) })
                }
            }
            if (p != null && p.catchAll.isNotBlank()) {
                DropdownMenuItem(text = { Text("Random address @${p.catchAll.trim()}") }, onClick = {
                    open = false
                    runCatching { catchAllAddress(p.catchAll) }.onSuccess(onPick).onFailure { c.error = it.userMessage() }
                })
            }
            DropdownMenuItem(
                text = { Text(if (p == null || (p.emails.isEmpty() && p.catchAll.isBlank())) "Generate (set up your addresses)…" else "More…") },
                onClick = { open = false; onMore() },
            )
        }
    }
}

@Composable
internal fun TagDot(color: String?) {
    val c = tagColor(color)
    Box(Modifier.size(10.dp).clip(CircleShape).background(c))
}

/** The display color of a tag color name or `#rrggbb` (format.md tag colors). */
internal fun tagColor(name: String?): Color = when (name) {
    "red" -> Color(0xFFE53935)
    "orange" -> Color(0xFFFB8C00)
    "yellow" -> Color(0xFFFDD835)
    "green" -> Color(0xFF43A047)
    "teal" -> Color(0xFF00897B)
    "blue" -> Color(0xFF1E88E5)
    "purple" -> Color(0xFF8E24AA)
    "pink" -> Color(0xFFD81B60)
    null -> Color.Gray
    else -> if (name.startsWith("#") && name.length == 7) {
        runCatching { Color(0xFF000000 or name.substring(1).toLong(16)) }.getOrDefault(Color.Gray)
    } else Color.Gray
}

@Composable
private fun AddFieldDialog(taken: (String) -> Boolean, onAdd: (String, FieldType) -> Unit, onDismiss: () -> Unit) {
    var label by rememberSaveable { mutableStateOf("") }
    var kind by remember { mutableStateOf(FieldType.TEXT) }
    // Two fields with one name would be the same field: the vault finds fields by name.
    val clash = label.isNotBlank() && taken(label)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add a field") },
        text = {
            Column {
                Field(label, { label = it }, "Name", supporting = if (clash) "This item already has a field with this name" else null)
                customKinds.forEach { (k, name) ->
                    Row(
                        Modifier.fillMaxWidth().clickable { kind = k }.padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = kind == k, onClick = { kind = k })
                        Text(name)
                    }
                }
            }
        },
        confirmButton = { TextButton(enabled = label.isNotBlank() && !clash, onClick = { onAdd(label.trim(), kind) }) { Text("Add") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** Where the item is offered for autofill: how its website is compared, and linked apps. */
@Composable
private fun AutofillSection(c: Controller, d: ItemDetail, writable: Boolean, onChanged: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    fun save(apps: List<String>, m: UriMatch) {
        scope.launch {
            try {
                withContext(Dispatchers.IO) { c.engine.setAutofill(d.id, apps, m) }
                c.refreshView()
                c.uploadSoon()
                onChanged()
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    HorizontalDivider(Modifier.padding(top = 8.dp))
    Text("Autofill", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 12.dp))
    Text(
        when (d.autofillMatch) {
            UriMatch.DOMAIN -> "Offered on its website and all subdomains (login.example.com fits example.com)."
            UriMatch.HOST -> "Offered only on exactly the host of its website."
            UriMatch.NEVER -> "Never offered for autofill, not even in linked apps."
        },
        style = MaterialTheme.typography.bodySmall,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
    )
    Row(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(UriMatch.DOMAIN to "Domain", UriMatch.HOST to "Exact host", UriMatch.NEVER to "Never").forEach { (m, label) ->
            FilterChip(
                selected = d.autofillMatch == m, enabled = writable,
                onClick = { if (d.autofillMatch != m) save(d.autofillApps, m) },
                label = { Text(label) },
            )
        }
    }
    if (d.autofillApps.isEmpty()) {
        Text(
            "No apps linked. When you fill this login into an app, Rootvault offers to remember that app.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(16.dp),
        )
    }
    d.autofillApps.forEach { pkg ->
        val label = remember(pkg) {
            runCatching { context.packageManager.getApplicationLabel(context.packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrNull()
        }
        ListItem(
            headlineContent = { Text(label ?: pkg) },
            supportingContent = { Text(if (label != null) "Linked app · $pkg" else "Linked app") },
            trailingContent = {
                if (writable) {
                    IconButton(onClick = { save(d.autofillApps - pkg, d.autofillMatch) }) { Icon(Icons.Default.Close, "Unlink $pkg") }
                }
            },
        )
    }
}
