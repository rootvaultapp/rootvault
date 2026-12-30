package io.github.rootvaultapp.rootvault.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Save
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.FieldType
import io.github.rootvaultapp.rootvault.core.SharedTypesFile
import io.github.rootvaultapp.rootvault.core.TemplateView
import io.github.rootvaultapp.rootvault.core.TypeFieldSpec
import io.github.rootvaultapp.rootvault.security.readDocument
import io.github.rootvaultapp.rootvault.security.writeDocument
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** Field kinds of an item type, with the names the editor shows (as on the desktop). */
private val TYPE_KINDS = listOf(
    FieldType.TEXT to "Text",
    FieldType.SECRET to "Secret",
    FieldType.URL to "Web address",
    FieldType.EMAIL to "Email",
    FieldType.TOTP to "One-time code",
    FieldType.MULTILINE to "Multi-line text",
    FieldType.BOOL to "Yes / No",
    FieldType.DATE to "Date",
)

private fun kindName(k: FieldType) = TYPE_KINDS.firstOrNull { it.first == k }?.second ?: k.name

/** An item-type file is small; anything bigger is not one (untrusted input). */
private const val TYPE_FILE_LIMIT = 1024 * 1024

/** Save a shared item-type file through the system file picker, or hand it to the share menu. */
@Composable
private fun rememberTypeExport(c: Controller): Pair<(SharedTypesFile) -> Unit, (SharedTypesFile) -> Unit> {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var pending by remember { mutableStateOf<SharedTypesFile?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri: Uri? ->
        val f = pending ?: return@rememberLauncherForActivityResult
        pending = null
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                ctx.contentResolver.writeDocument(uri, f.json.toByteArray())
                c.toast = "Item types saved to the file"
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = "The file could not be written: ${e.message}"
            }
        }
    }
    val toFile: (SharedTypesFile) -> Unit = { f -> pending = f; save.launch(f.fileName) }
    val share: (SharedTypesFile) -> Unit = { f ->
        try {
            shareBytes(ctx, f.fileName, "application/json", f.json.toByteArray(), "Share the item type")
        } catch (e: Exception) {
            c.error = e.userMessage()
        }
    }
    return toFile to share
}

/** The item types: built-in ones, and the vault's own, which can be made, changed, shared and imported. */
@Composable
fun TypesScreen(c: Controller) {
    var types by remember { mutableStateOf<List<TemplateView>?>(null) }
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    LaunchedEffect(c.view) {
        types = try {
            c.templates()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
            emptyList()
        }
    }
    val (toFile, _) = rememberTypeExport(c)
    val import = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                c.importItemTypes(ctx.contentResolver.readDocument(uri, TYPE_FILE_LIMIT))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    val writable = c.view?.readOnly == false
    Page(c, "Item types", onBack = { c.goBack() }) {
        val list = types ?: return@Page
        val own = list.filter { !it.builtin }
        Text("Your item types", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp))
        Text(
            "Types with the fields you choose. They sync with the vault and can be shared as JSON files (names, labels and kinds only, no items).",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        own.forEach { t -> TypeRow(t) { c.navigate(Screen.TypeEditor(t.id)) } }
        if (writable) {
            TextButton(onClick = { c.navigate(Screen.TypeEditor(null)) }, modifier = Modifier.padding(horizontal = 8.dp)) {
                Icon(Icons.Default.Add, null)
                Text("New item type", modifier = Modifier.padding(start = 8.dp))
            }
            TextButton(onClick = { import.launch(arrayOf("application/json", "text/plain", "*/*")) }, modifier = Modifier.padding(horizontal = 8.dp)) {
                Icon(Icons.Default.FileOpen, null)
                Text("Import item types…", modifier = Modifier.padding(start = 8.dp))
            }
        }
        if (own.size > 1) {
            TextButton(
                onClick = { scope.launch { runCatching { c.exportItemTypes(own.map { it.id }) }.onSuccess(toFile).onFailure { c.error = it.userMessage() } } },
                modifier = Modifier.padding(horizontal = 8.dp),
            ) {
                Icon(Icons.Default.Save, null)
                Text("Export all your item types…", modifier = Modifier.padding(start = 8.dp))
            }
        }
        HorizontalDivider(Modifier.padding(top = 8.dp))
        Text("Built-in", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp))
        list.filter { it.builtin }.forEach { t -> TypeRow(t, null) }
    }
}

@Composable
private fun TypeRow(t: TemplateView, onClick: (() -> Unit)?) {
    ListItem(
        headlineContent = { Text(t.name) },
        supportingContent = { Text(t.fields.joinToString(", ") { it.label }, maxLines = 2) },
        modifier = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier,
    )
}

/** One field row of the type editor. */
private class TypeFieldRow(val key: String?, label: String, kind: FieldType, val id: Long) {
    var label by mutableStateOf(label)
    var kind by mutableStateOf(kind)
}

/** Create or change one of the vault's own item types. */
@Composable
fun TypeEditorScreen(c: Controller, id: String?, thenItem: Boolean = false) {
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf("") }
    val rows = remember { mutableStateListOf<TypeFieldRow>() }
    var nextId by remember { mutableStateOf(0L) }
    var checkPasswords by remember { mutableStateOf(true) }
    var loaded by remember { mutableStateOf(id == null) }
    var menu by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    val (toFile, share) = rememberTypeExport(c)
    fun add(key: String?, label: String, kind: FieldType) {
        rows.add(TypeFieldRow(key, label, kind, nextId++))
    }
    LaunchedEffect(id) {
        if (id == null) {
            if (rows.isEmpty()) add(null, "", FieldType.TEXT)
            return@LaunchedEffect
        }
        try {
            val t = c.templates().firstOrNull { it.id == id }
            if (t == null) {
                c.error = "This item type is gone."
                c.goBack()
                return@LaunchedEffect
            }
            name = t.name
            checkPasswords = t.checkPasswords
            rows.clear()
            t.fields.forEach { add(it.key, it.label, it.kind) }
            loaded = true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
        }
    }
    val writable = c.view?.readOnly == false
    fun exported(then: (SharedTypesFile) -> Unit) {
        val i = id ?: return
        scope.launch { runCatching { c.exportItemTypes(listOf(i)) }.onSuccess(then).onFailure { c.error = it.userMessage() } }
    }
    Page(
        c, if (id == null) "New item type" else "Edit item type", onBack = { c.goBack() },
        actions = {
            if (id != null) {
                IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, "More") }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text("Export as a file…") }, onClick = { menu = false; exported(toFile) })
                    DropdownMenuItem(text = { Text("Share…") }, onClick = { menu = false; exported(share) })
                    DropdownMenuItem(text = { Text("Delete") }, enabled = writable, onClick = { menu = false; deleting = true })
                }
            }
        },
    ) {
        if (!loaded) return@Page
        Field(name, { name = it }, "Name")
        Text("Fields", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp))
        Text(
            "Changing a type keeps the values of existing items. A removed field stays on items that have it.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        rows.forEachIndexed { i, r ->
            key(r.id) {
                Field(r.label, { r.label = it }, "Field ${i + 1}", trailing = {
                    if (rows.size > 1) IconButton(onClick = { rows.remove(r) }) { Icon(Icons.Default.Close, "Remove field") }
                })
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    KindPicker(r.kind) { r.kind = it }
                    Box(Modifier.weight(1f))
                    IconButton(enabled = i > 0, onClick = { rows.add(i - 1, rows.removeAt(i)) }) { Icon(Icons.Default.ArrowUpward, "Move up") }
                    IconButton(enabled = i < rows.size - 1, onClick = { rows.add(i + 1, rows.removeAt(i)) }) { Icon(Icons.Default.ArrowDownward, "Move down") }
                }
            }
        }
        TextButton(onClick = { add(null, "", FieldType.TEXT) }, modifier = Modifier.padding(horizontal = 8.dp)) {
            Icon(Icons.Default.Add, null)
            Text("Add a field", modifier = Modifier.padding(start = 8.dp))
        }
        ListItem(
            headlineContent = { Text("Check passwords") },
            supportingContent = { Text("Watchtower reports weak, reused, old and breached passwords of this type. Switch it off for PINs and codes of physical devices.") },
            trailingContent = { Switch(checked = checkPasswords, onCheckedChange = null) },
            modifier = Modifier.toggleable(value = checkPasswords, role = Role.Switch) { checkPasswords = it },
        )
        Button(
            enabled = writable && c.busy == null && name.isNotBlank() && rows.any { it.label.isNotBlank() },
            onClick = {
                val fields = rows.filter { it.label.isNotBlank() }.map { TypeFieldSpec(it.key, it.label.trim(), it.kind) }
                c.saveItemType(id, name.trim(), fields, checkPasswords) { saved ->
                    c.goBack()
                    if (thenItem) c.newItemOf(saved)
                }
            },
            modifier = Modifier.fillMaxWidth().padding(16.dp),
        ) { Text(c.busy ?: "Save") }
    }
    if (deleting) {
        AlertDialog(
            onDismissRequest = { deleting = false },
            title = { Text("Delete the item type “$name”?") },
            text = { Text("Items of this type keep their fields.") },
            confirmButton = { TextButton(onClick = { deleting = false; id?.let { c.removeItemType(it) { c.goBack() } } }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { deleting = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun KindPicker(kind: FieldType, onPick: (FieldType) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        TextButton(onClick = { open = true }) {
            Text(kindName(kind))
            Icon(Icons.Default.ArrowDropDown, null)
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            TYPE_KINDS.forEach { (k, n) -> DropdownMenuItem(text = { Text(n) }, onClick = { open = false; onPick(k) }) }
        }
    }
}
