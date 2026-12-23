package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.core.TagView
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException

/** The palette of tag colors (`model::TAG_COLORS`), in order. */
internal val TAG_PALETTE = listOf("gray", "red", "orange", "yellow", "green", "teal", "blue", "purple", "pink")

private val HEX = Regex("^#[0-9a-fA-F]{6}$")

/** The vault's tags: rename, recolor, delete, add. Items keep their other tags. */
@Composable
fun TagsScreen(c: Controller) {
    var tags by remember { mutableStateOf<List<TagView>?>(null) }
    // The tag being edited; a TagView with an empty id is a new tag.
    var editing by remember { mutableStateOf<TagView?>(null) }
    var deleting by remember { mutableStateOf<TagView?>(null) }
    LaunchedEffect(c.view) {
        tags = try {
            c.tags()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
            emptyList()
        }
    }
    val writable = c.view?.readOnly == false
    Page(c, "Tags", onBack = { c.goBack() }) {
        val list = tags ?: return@Page
        Text(
            "Tags sync with the vault. Renaming or deleting a tag changes it on every item that has it; no item is deleted.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(16.dp),
        )
        if (list.isEmpty()) Text("No tags yet.", modifier = Modifier.padding(16.dp))
        list.forEach { t ->
            ListItem(
                leadingContent = { TagDot(t.color) },
                headlineContent = { Text(t.name, maxLines = 1) },
                supportingContent = { Text(if (t.items == 1u) "1 item" else "${t.items} items") },
                modifier = Modifier.clickable(enabled = writable) { editing = t },
            )
            HorizontalDivider()
        }
        if (writable) {
            TextButton(
                onClick = {
                    editing = TagView("", "", "", 0u)
                },
                modifier = Modifier.padding(8.dp),
            ) {
                Icon(Icons.Default.Add, null)
                Text("New tag", modifier = Modifier.padding(start = 8.dp))
            }
        }
    }
    editing?.let { t ->
        TagDialog(
            c, t,
            onSave = { name, color ->
                if (t.id.isEmpty()) c.addTag(name, color) { editing = null } else c.updateTag(t.id, name, color) { editing = null }
            },
            onDelete = { deleting = t },
            onDismiss = { editing = null },
        )
    }
    deleting?.let { t ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete the tag “${t.name}”?") },
            text = { Text("The items keep their other tags; none is deleted.") },
            confirmButton = {
                TextButton(onClick = { deleting = null; editing = null; c.removeTag(t.id) }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } },
        )
    }
}

/** Name and color of a tag: a palette color, or any `#rrggbb`. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TagDialog(c: Controller, tag: TagView, onSave: (String, String) -> Unit, onDelete: () -> Unit, onDismiss: () -> Unit) {
    val isNew = tag.id.isEmpty()
    var name by remember { mutableStateOf(tag.name) }
    var color by remember { mutableStateOf(tag.color) }
    var hex by remember { mutableStateOf(if (tag.color.startsWith("#")) tag.color else "") }
    if (isNew) {
        LaunchedEffect(Unit) { if (color.isEmpty()) color = runCatching { c.nextTagColor() }.getOrDefault("blue") }
    }
    val typed = hex.trim()
    val badHex = typed.isNotEmpty() && !HEX.matches(typed)
    val chosen = if (typed.isNotEmpty()) typed.lowercase() else color.ifEmpty { "gray" }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (isNew) "New tag" else "Edit tag") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Name") }, singleLine = true)
                Text("Color", style = MaterialTheme.typography.titleSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    TAG_PALETTE.forEach { p ->
                        val on = typed.isEmpty() && color == p
                        Box(
                            Modifier.size(36.dp).clip(CircleShape).background(tagColor(p))
                                .then(if (on) Modifier.border(3.dp, MaterialTheme.colorScheme.onSurface, CircleShape) else Modifier)
                                .clickable { color = p; hex = "" }
                                .semantics { contentDescription = p + if (on) " (chosen)" else "" },
                        )
                    }
                }
                OutlinedTextField(
                    value = hex,
                    onValueChange = { hex = it },
                    label = { Text("Or a custom color (#rrggbb)") },
                    singleLine = true,
                    isError = badHex,
                    supportingText = if (badHex) ({ Text("Enter the color as #rrggbb, for example #3584e4.") }) else null,
                    leadingIcon = if (typed.isNotEmpty() && !badHex) ({ TagDot(typed) }) else null,
                )
            }
        },
        confirmButton = {
            TextButton(enabled = name.isNotBlank() && !badHex && c.busy == null, onClick = { onSave(name.trim(), chosen) }) { Text("Save") }
        },
        dismissButton = {
            if (!isNew) TextButton(onClick = onDelete) { Text("Delete") } else TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}
