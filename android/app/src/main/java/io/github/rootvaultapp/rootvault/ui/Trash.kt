package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.DateStyle
import io.github.rootvaultapp.rootvault.core.FieldType
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.ItemHistory
import io.github.rootvaultapp.rootvault.core.ItemVersion
import io.github.rootvaultapp.rootvault.core.TrashedItem
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

/** Items in the trash, most recently deleted first; each can be opened or restored. */
@Composable
fun TrashScreen(c: Controller) {
    var items by remember { mutableStateOf<List<TrashedItem>?>(null) }
    LaunchedEffect(c.view) {
        items = try {
            c.trash()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
            emptyList()
        }
    }
    val writable = c.view?.readOnly == false
    Page(c, "Trash", onBack = { c.goBack() }) {
        val list = items ?: return@Page
        Text(
            "Items stay in the trash for 30 days, then they are deleted for good on every device.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(16.dp),
        )
        if (list.isEmpty()) {
            Text("The trash is empty.", modifier = Modifier.padding(16.dp))
        }
        list.forEach { t ->
            ListItem(
                headlineContent = { Text(t.title, maxLines = 1) },
                supportingContent = {
                    Text(
                        listOf(t.templateName, t.subtitle).filter { it.isNotEmpty() }.joinToString(" · ") +
                            "\nDeleted for good ${t.deletedForGood}",
                        maxLines = 2,
                    )
                },
                trailingContent = {
                    if (writable) TextButton(onClick = { c.restore(t.id) }) { Text("Restore") }
                },
                modifier = Modifier.clickable { c.navigate(Screen.Item(t.id)) },
            )
            HorizontalDivider()
        }
    }
}

/** Archived items: hidden from the list, still found by search. */
@Composable
fun ArchiveScreen(c: Controller) {
    val archived = c.view?.items?.filter { it.archived }.orEmpty()
    Page(c, "Archive", onBack = { c.goBack() }) {
        Text(
            "Archived items are hidden from the list. Search still finds them, and autofill still offers them.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(16.dp),
        )
        if (archived.isEmpty()) {
            Text("Nothing archived. To archive an item you rarely need, open it and pick Archive in its ⋮ menu.", modifier = Modifier.padding(16.dp))
        }
        archived.forEach { ItemRow(c, it) }
    }
}

private fun time(ms: ULong): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ms.toLong()))

/** Earlier versions of an item's title and fields, newest first, with copy and restore. */
@Composable
fun HistoryScreen(c: Controller, id: String) {
    var groups by remember(id) { mutableStateOf<List<ItemHistory>?>(null) }
    var trashed by remember(id) { mutableStateOf(false) }
    var dateFields by remember(id) { mutableStateOf(emptySet<String>()) }
    LaunchedEffect(id, c.view) {
        groups = try {
            // Any edit takes an item out of the trash, so a trashed item is restored first.
            val item = c.item(id)
            trashed = item.trashNote != null
            dateFields = item.fields.filter { it.kind == FieldType.DATE }.map { it.key }.toSet()
            c.itemHistory(id)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
            emptyList()
        }
    }
    val writable = c.view?.readOnly == false && !trashed
    Page(c, "History", onBack = { c.goBack() }) {
        val list = groups ?: return@Page
        Text(
            if (trashed) "Earlier values of this item, newest first. To restore one, take the item out of the trash first."
            else "Earlier values of this item, newest first. Restoring one keeps the current value in the history.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(16.dp),
        )
        list.forEach { g ->
            Text(g.label, style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 16.dp, end = 16.dp))
            g.entries.forEach { e -> VersionRow(c, id, g, e, writable, date = g.key in dateFields) }
        }
    }
}

@Composable
private fun VersionRow(c: Controller, id: String, g: ItemHistory, e: ItemVersion, writable: Boolean, date: Boolean) {
    val sourceView = LocalView.current
    val scope = rememberCoroutineScope()
    val dates = remember { DateStyle.ofRegion() }
    var revealed by remember(e.version) { mutableStateOf<String?>(null) }
    val key = g.key
    val shown = when {
        e.removed -> "(removed)"
        e.sensitive -> revealed ?: "••••••••"
        date -> dates.show(e.value.orEmpty())
        else -> e.value.orEmpty()
    }
    ListItem(
        headlineContent = {
            Text(
                shown,
                fontFamily = if (e.sensitive) FontFamily.Monospace else null,
                fontStyle = if (e.removed) FontStyle.Italic else null,
            )
        },
        supportingContent = {
            Text(
                (if (e.current) "Current · " else "") + time(e.time) +
                    if (e.lost) " · lost an edit made at the same time on another device" else "",
            )
        },
        trailingContent = {
            Row {
                if (e.sensitive && key != null) {
                    IconButton(onClick = {
                        if (revealed != null) {
                            revealed = null
                        } else {
                            scope.launch { revealed = runCatching { c.historyValue(id, key, e.version) }.getOrNull() }
                        }
                    }) { Icon(if (revealed != null) Icons.Default.VisibilityOff else Icons.Default.Visibility, "Show") }
                }
                if (!e.removed && (e.sensitive || e.value.orEmpty().isNotEmpty())) {
                    IconButton(onClick = {
                        if (e.sensitive && key != null) {
                            c.copyHistoryValue(id, key, e.version, g.label, true, sourceView::hasWindowFocus)
                        } else {
                            c.copyText(g.label, shown)
                        }
                    }) { Icon(Icons.Default.ContentCopy, "Copy") }
                }
                if (writable && !e.current) {
                    TextButton(onClick = { c.putBack(id, key, e.version) }) { Text("Restore") }
                }
            }
        },
    )
    HorizontalDivider()
}
