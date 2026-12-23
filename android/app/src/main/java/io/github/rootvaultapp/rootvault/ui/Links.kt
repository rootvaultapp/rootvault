package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.core.LinkView
import io.github.rootvaultapp.rootvault.core.LinksView
import io.github.rootvaultapp.rootvault.core.VaultInfo
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException

/** Sub-vault links of the open vault (design.md §6): add this phone to a linked vault, link another vault, remove a link. */
@Composable
fun LinksScreen(c: Controller) {
    var links by remember { mutableStateOf<LinksView?>(null) }
    var rev by remember { mutableIntStateOf(0) }
    var join by remember { mutableStateOf<LinkView?>(null) }
    var remove by remember { mutableStateOf<LinkView?>(null) }
    var link by remember { mutableStateOf<VaultInfo?>(null) }
    LaunchedEffect(c.view, rev) {
        try {
            links = c.links()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
        }
    }
    val v = c.view
    val writable = v?.readOnly == false
    Page(c, "Sub-vaults", onBack = { c.goBack() }) {
        val l = links ?: return@Page
        Text(
            "Every device of ${v?.name ?: "this vault"} can add itself to a linked vault without pairing. " +
                "A sub-vault holds nothing about this vault; its device list shows the link as one more device.",
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(16.dp),
        )
        if (l.links.isEmpty()) Text("No links yet.", Modifier.padding(horizontal = 16.dp))
        l.links.forEach { k ->
            ListItem(
                headlineContent = { Text(k.name) },
                supportingContent = { Text(k.store + "\n" + if (k.here) "On this phone" else "Not on this phone") },
                trailingContent = {
                    Row {
                        if (!k.here && writable) TextButton(onClick = { join = k }) { Text("Add this phone") }
                        if (writable) IconButton(onClick = { remove = k }) { Icon(Icons.Default.Delete, "Remove the link to ${k.name}") }
                    }
                },
            )
            HorizontalDivider()
        }
        if (writable) {
            Text("Link another vault", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 24.dp))
            Text(
                "Needs that vault's master password once; it adds a device named \"Linked access\" to it.",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )
            if (l.linkable.isEmpty()) {
                Text("No other vault on this phone. Create or join the sub-vault first (menu: Vaults).", Modifier.padding(16.dp))
            }
            l.linkable.forEach { o ->
                ListItem(headlineContent = { Text("Link ${o.name}…") }, supportingContent = { Text(o.store) }, modifier = Modifier.clickable { link = o })
            }
        }
    }
    join?.let { k ->
        AlertDialog(
            onDismissRequest = { join = null },
            title = { Text("Add this phone to ${k.name}?") },
            text = { Text("This phone joins ${k.name} as \"${v?.deviceName}\" through the link; no pairing code is needed.") },
            confirmButton = { TextButton(onClick = { join = null; c.openLink(k) { rev++ } }) { Text("Add") } },
            dismissButton = { TextButton(onClick = { join = null }) { Text("Cancel") } },
        )
    }
    remove?.let { k ->
        AlertDialog(
            onDismissRequest = { remove = null },
            title = { Text("Remove the link to ${k.name}?") },
            text = { Text("The link's device stays a member of ${k.name} until you remove it there (Devices).") },
            confirmButton = { TextButton(onClick = { remove = null; c.removeLink(k) { rev++ } }) { Text("Remove") } },
            dismissButton = { TextButton(onClick = { remove = null }) { Text("Cancel") } },
        )
    }
    link?.let { o ->
        SecretsDialog(
            "Link ${o.name}", "Enter the master password of ${o.name}. This phone signs one block in that vault.",
            listOf("Master password of ${o.name}"), "Link",
            onDismiss = { link = null },
        ) { pw ->
            link = null
            c.createLink(o, pw[0]) { rev++ }
        }
    }
}
