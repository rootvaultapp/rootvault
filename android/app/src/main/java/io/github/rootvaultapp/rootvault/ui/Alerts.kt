package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.core.AlertKind
import io.github.rootvaultapp.rootvault.core.AlertView
import io.github.rootvaultapp.rootvault.core.ForkResolution
import io.github.rootvaultapp.rootvault.core.ForkView
import java.text.DateFormat
import java.util.Date

fun AlertKind.title(): String = when (this) {
    AlertKind.ROLLBACK -> "Data disappeared from the vault storage"
    AlertKind.FORK -> "Two versions of the device list"
    AlertKind.TAMPER -> "A file failed verification"
    AlertKind.REVOKED -> "This phone was removed"
}

private fun time(ms: ULong): String =
    if (ms == 0uL) "" else DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ms.toLong()))

@Composable
fun AlertsScreen(c: Controller) {
    val v = c.view ?: return
    var confirm by remember { mutableStateOf<AlertView?>(null) }
    Page(c, "Security alerts", onBack = { c.goBack() }) {
        if (v.alerts.isEmpty()) {
            Text("No security alerts. Rootvault checks the vault storage on every sync.", Modifier.padding(16.dp))
        } else if (v.readOnly) {
            Text(
                "The vault is read-only until the alerts marked below are handled. Everything already on this phone stays readable.",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(16.dp),
            )
        }
        v.alerts.forEach { a ->
            ListItem(
                overlineContent = { Text(time(a.time)) },
                headlineContent = { Text(a.kind.title()) },
                supportingContent = { Text(a.message + if (a.blocksWrites) "\nThe vault is read-only until this is handled." else "") },
                trailingContent = {
                    if (a.kind == AlertKind.FORK) {
                        TextButton(onClick = { c.showFork() }) { Text("Resolve") }
                    } else {
                        TextButton(onClick = { confirm = a }) { Text("Dismiss") }
                    }
                },
            )
            HorizontalDivider()
        }
    }
    confirm?.let { a ->
        val rollback = a.kind == AlertKind.ROLLBACK
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Dismiss this alert?") },
            text = {
                Text(
                    if (rollback) {
                        "Dismiss it only if you know why files are missing, for example because a backup of the storage was restored. This phone then uploads again what it still has."
                    } else {
                        "The alert is removed from the list."
                    },
                )
            },
            confirmButton = { TextButton(onClick = { confirm = null; c.dismissAlert(a) }) { Text("Dismiss") } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
    }
}

@Composable
fun ForkScreen(c: Controller, fork: ForkView) {
    var choice by remember { mutableStateOf<ForkResolution?>(null) }
    Page(c, "Resolve the fork", onBack = { c.goBack() }) {
        Text(
            "At block ${fork.height}, two devices changed the devices or the master password at the same time, each without seeing the other. " +
                "Choose which version continues. The vault stays read-only until then.",
            modifier = Modifier.padding(16.dp),
        )
        fork.branches.forEachIndexed { i, b ->
            var sub = "${time(b.time)} · devices: ${b.members.joinToString(", ")}"
            if (b.blocks > 1u) sub += " · ${b.blocks} changes"
            if (!b.member) sub += "\nThis phone is not part of this version, so it cannot keep it."
            ListItem(
                headlineContent = { Text("Keep the version made by ${b.author}") },
                supportingContent = { Text(sub) },
                modifier = Modifier.clickable(enabled = b.member) { choice = ForkResolution.Keep(i.toUInt()) },
            )
            HorizontalDivider()
        }
        ListItem(
            headlineContent = { Text("Merge both versions") },
            supportingContent = { Text("Devices added in either version stay; a device removed in either version is removed.") },
            modifier = Modifier.clickable { choice = ForkResolution.Merge },
        )
        HorizontalDivider()
        ListItem(
            headlineContent = { Text("I did not make one of these changes") },
            supportingContent = { Text("Go back to the devices from before the fork and set a new master password. Use this if someone else may know the master password.") },
            modifier = Modifier.clickable { choice = ForkResolution.Compromised },
        )
        HorizontalDivider()
    }
    choice?.let { ch ->
        val compromised = ch == ForkResolution.Compromised
        val labels = if (compromised) listOf("Master password", "New master password", "Repeat the new master password") else listOf("Master password")
        SecretsDialog(
            "Resolve the fork",
            if (ch is ForkResolution.Keep) "Enter the master password of the version you keep. This writes a new block that every device follows." else "This writes a new block that every device follows.",
            labels, "Resolve", onDismiss = { choice = null },
            newAt = if (compromised) 1 else null, newWhat = "master password",
        ) { v ->
            choice = null
            c.resolveFork(ch, v[0], v.getOrElse(1) { "" }, v.getOrElse(2) { "" })
        }
    }
}
