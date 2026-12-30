package io.github.rootvaultapp.rootvault.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.TextButton
import androidx.compose.runtime.produceState
import io.github.rootvaultapp.rootvault.DEFAULT_FILTER
import io.github.rootvaultapp.rootvault.core.FilterChoices
import io.github.rootvaultapp.rootvault.core.FoundItems
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.ItemSummary
import io.github.rootvaultapp.rootvault.core.TemplateView
import io.github.rootvaultapp.rootvault.core.VaultStatus
import io.github.rootvaultapp.rootvault.core.friendlyLocation
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(c: Controller) {
    val v = c.view ?: return
    var query by rememberSaveable { mutableStateOf("") }
    val filter = c.itemFilter(v.localId)
    var filtering by remember { mutableStateOf(false) }
    // The search runs in the core, as on the desktop (type: words, archive, trash, tags).
    val found by produceState<FoundItems?>(null, query, filter, v) {
        value = runCatching { c.findItems(query, filter) }.getOrNull()
    }
    val choices by produceState<FilterChoices?>(null, v, filter) {
        value = if (filter == DEFAULT_FILTER) null else runCatching { c.filterChoices() }.getOrNull()
    }
    var menu by remember { mutableStateOf(false) }
    val import = rememberImport(c)
    var templates by remember { mutableStateOf<List<TemplateView>?>(null) }
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current

    val folder = c.folderProblem
    val chooseAgain = rememberChooseFolderAgain(c)
    val pending = if (v.unsynced) "Changes saved on this phone. Upload pending. " else ""
    val status = when {
        v.status == VaultStatus.REVOKED -> "This phone was removed from the vault"
        v.alerts.isNotEmpty() -> pending + (if (v.readOnly) "Read-only: " else "") + v.alerts.first().kind.title() +
            (if (v.alerts.size > 1) " (+${v.alerts.size - 1} more)" else "") + ". Tap to review."
        v.needsUpdate -> pending + "Read-only: a newer version of Rootvault changed this vault. Update Rootvault to edit it here."
        v.readOnly -> "Read-only"
        folder != null -> folder.message + (if (v.unsynced) " Your changes are kept on this phone until then." else "") +
            (if (folder.canChooseAgain) " Tap here." else "")
        v.unsynced && c.syncing -> "Uploading your changes…"
        v.syncError != null -> pending + v.syncError
        v.unsynced -> pending.trimEnd()
        c.masterOutdated -> "The master password was changed on another device. Tap to unlock with the new one."
        v.pendingRequests > 0u -> if (v.pendingRequests == 1u) "A device asks to join. Tap to review." else "${v.pendingRequests} devices ask to join. Tap to review."
        else -> null
    }

    Page(
        c, v.name, scroll = false,
        actions = {
            IconButton(onClick = { c.lock() }) { Icon(Icons.Default.Lock, "Lock") }
            IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, "More") }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(text = { Text("Sync now") }, onClick = { menu = false; c.sync() })
                DropdownMenuItem(text = { Text("Generator") }, onClick = { menu = false; c.navigate(Screen.Generator) })
                DropdownMenuItem(text = { Text("Watchtower") }, onClick = { menu = false; c.navigate(Screen.Watchtower) })
                DropdownMenuItem(text = { Text("Archive") }, onClick = { menu = false; c.navigate(Screen.Archive) })
                DropdownMenuItem(text = { Text("Trash") }, onClick = { menu = false; c.navigate(Screen.Trash) })
                DropdownMenuItem(text = { Text("Tags") }, onClick = { menu = false; c.navigate(Screen.Tags) })
                DropdownMenuItem(text = { Text("Item types") }, onClick = { menu = false; c.navigate(Screen.Types) })
                DropdownMenuItem(text = { Text("Wi-Fi networks") }, onClick = { menu = false; c.navigate(Screen.Wifi) })
                DropdownMenuItem(text = { Text("Import") }, enabled = c.view?.readOnly == false, onClick = { menu = false; import() })
                DropdownMenuItem(text = { Text("Export") }, onClick = { menu = false; c.navigate(Screen.Export) })
                DropdownMenuItem(text = { Text("Sub-vaults") }, onClick = { menu = false; c.navigate(Screen.Links) })
                DropdownMenuItem(text = { Text("Devices") }, onClick = { menu = false; c.showDevices() })
                DropdownMenuItem(text = { Text("Vaults") }, onClick = { menu = false; c.showVaults() })
                DropdownMenuItem(text = { Text("Join another vault") }, onClick = { menu = false; c.navigate(Screen.AddVault(join = true, firstRun = false)) })
                DropdownMenuItem(text = { Text("Create a vault") }, onClick = { menu = false; c.navigate(Screen.AddVault(join = false, firstRun = false)) })
                DropdownMenuItem(text = { Text("Restore from a paper backup") }, onClick = { menu = false; c.navigate(Screen.PaperRestore(firstRun = false)) })
                DropdownMenuItem(text = { Text("Settings") }, onClick = { menu = false; c.showSettings() })
            }
        },
        fab = {
            if (!v.readOnly && v.status == VaultStatus.ACTIVE) {
                FloatingActionButton(onClick = { scope.launch { templates = c.templates() } }) { Icon(Icons.Default.Add, "New item") }
            }
        },
    ) {
        if (status != null) {
            Text(
                status,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.secondaryContainer)
                    .clickable(enabled = v.alerts.isNotEmpty() || v.pendingRequests > 0u || c.masterOutdated || (folder?.canChooseAgain == true && !v.readOnly)) {
                        when {
                            v.alerts.isNotEmpty() -> c.showAlerts()
                            folder?.canChooseAgain == true && !v.readOnly -> chooseAgain()
                            c.masterOutdated -> c.showSettings()
                            else -> c.showDevices()
                        }
                    }.padding(horizontal = 16.dp, vertical = 6.dp),
            )
        }
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search") },
            leadingIcon = { Icon(Icons.Default.Search, null) },
            trailingIcon = {
                IconButton(onClick = { filtering = true }) {
                    Icon(
                        Icons.Default.FilterList, "Filter",
                        tint = if (filter != DEFAULT_FILTER) MaterialTheme.colorScheme.primary else LocalContentColor.current,
                    )
                }
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
        )
        if (filter != DEFAULT_FILTER) {
            Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Filter: " + filterSummary(filter, choices),
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f).clickable { filtering = true },
                )
                TextButton(onClick = { c.setItemFilter(v.localId, DEFAULT_FILTER) }) { Text("Clear") }
            }
        }
        // Until the first answer: the active items, so the list does not flash empty.
        val result = found
        val shown = result?.items ?: v.items.filter { !it.archived }
        PullToRefreshBox(isRefreshing = c.syncing, onRefresh = { c.sync() }, modifier = Modifier.fillMaxSize()) {
            if (shown.isEmpty()) {
                val elsewhere = result?.let { listOf(it.elsewhereActive, it.elsewhereArchived, it.elsewhereTrash) } ?: listOf(0u, 0u, 0u)
                val total = elsewhere.sumOf { it.toInt() }
                Column(
                    Modifier.fillMaxSize().padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        when {
                            total > 0 -> {
                                val places = listOf("active", "in the archive", "in the trash").zip(elsewhere).filter { it.second > 0u }.joinToString(" and ") { it.first }
                                val searching = query.isNotBlank() || filter.types.isNotEmpty() || filter.tags.isNotEmpty()
                                val what = if (searching) "matching item" else "item"
                                (if (total == 1) "1 $what is " else "$total ${what}s are ") + places + "."
                            }
                            query.isNotBlank() || filter != DEFAULT_FILTER -> "Nothing found."
                            // Opened from the phone's copy: the first sync may still bring items.
                            c.syncing -> "Syncing…"
                            else -> "No items yet. Tap + to add your first password."
                        },
                    )
                    if (total > 0) {
                        TextButton(onClick = {
                            c.setItemFilter(
                                v.localId,
                                filter.copy(
                                    active = filter.active || elsewhere[0] > 0u,
                                    archived = filter.archived || elsewhere[1] > 0u,
                                    trash = filter.trash || elsewhere[2] > 0u,
                                ),
                            )
                        }) { Text(if (total == 1) "Show it" else "Show them") }
                    }
                }
            } else {
                LazyColumn(Modifier.fillMaxSize()) {
                    items(shown, key = { it.id }) { i -> ItemRow(c, i) }
                }
            }
        }
    }

    if (filtering) {
        FilterSheet(c, filter, onChange = { c.setItemFilter(v.localId, it) }, onDismiss = { filtering = false })
    }

    val ts = templates
    if (ts != null) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { templates = null },
            title = { Text("New item") },
            text = {
                LazyColumn {
                    items(ts, key = { it.id }) { t ->
                        Text(
                            t.name,
                            Modifier.fillMaxWidth().clickable { templates = null; c.newItem(t) }.padding(vertical = 12.dp),
                        )
                    }
                    item {
                        HorizontalDivider(Modifier.padding(vertical = 4.dp))
                        Text(
                            "New item type…",
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.fillMaxWidth()
                                .clickable { templates = null; c.navigate(Screen.TypeEditor(null, thenItem = true)) }
                                .padding(vertical = 12.dp),
                        )
                    }
                }
            },
            confirmButton = {},
        )
    }
}

@Composable
internal fun ItemRow(c: Controller, i: ItemSummary) {
    val sourceView = LocalView.current
    ListItem(
        headlineContent = { Text(i.title, maxLines = 1) },
        supportingContent = {
            val state = if (i.trashed) "In the trash" else if (i.archived) "Archived" else null
            val line = listOfNotNull(state, i.subtitle.takeIf { it.isNotEmpty() }).joinToString(" · ")
            if (line.isNotEmpty()) Text(line, maxLines = 1)
        },
        leadingContent = {
            Box(
                Modifier.size(40.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center,
            ) {
                Text(i.title.take(1).uppercase(), color = MaterialTheme.colorScheme.onPrimaryContainer, style = MaterialTheme.typography.titleMedium)
            }
        },
        trailingContent = {
            androidx.compose.foundation.layout.Row {
                i.usernameKey?.takeIf { i.template == "login" }?.let { key ->
                    IconButton(onClick = { c.copyField(i.id, key, "Username", true, sourceView::hasWindowFocus) }) { Icon(Icons.Default.Person, "Copy username") }
                }
                if (i.hasPassword) {
                    IconButton(onClick = { c.copyField(i.id, "password", "Password", true, sourceView::hasWindowFocus) }) { Icon(Icons.Default.Password, "Copy password") }
                }
            }
        },
        modifier = Modifier.clickable { c.navigate(Screen.Item(i.id)) },
    )
    HorizontalDivider()
}

@Composable
fun VaultsScreen(c: Controller) {
    Page(c, "Vaults", onBack = { c.goBack() }) {
        c.vaults.forEach { v ->
            ListItem(
                headlineContent = { Text(v.name.ifEmpty { "(joining)" }) },
                supportingContent = { Text(v.error ?: if (v.status == VaultStatus.JOINING) "Waiting for approval" else friendlyLocation(v.store), maxLines = 2) },
                leadingContent = { Icon(Icons.Default.Key, null) },
                modifier = Modifier.clickable { c.switchVault(v.localId) },
            )
            HorizontalDivider()
        }
    }
}
