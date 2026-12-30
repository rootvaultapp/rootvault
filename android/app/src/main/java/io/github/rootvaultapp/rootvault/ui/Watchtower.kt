package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.DateStyle
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.AuditGroup
import io.github.rootvaultapp.rootvault.core.AuditView
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** Watchtower (design.md §12): offline checks; the breach check runs only when the user starts it. */
@Composable
fun WatchtowerScreen(c: Controller) {
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<AuditView?>(null) }
    var breached by remember { mutableStateOf<AuditGroup?>(null) }
    var checking by remember { mutableStateOf(false) }
    LaunchedEffect(c.view) {
        try {
            report = c.audit()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
        }
    }
    Page(c, "Watchtower", onBack = { c.goBack() }) {
        val r = report ?: return@Page
        Text(
            "Checked ${r.passwords} password${if (r.passwords == 1u) "" else "s"} in ${r.items} item${if (r.items == 1u) "" else "s"}, here on the phone.",
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(16.dp),
        )

        Text("Data breaches", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(horizontal = 16.dp))
        Text(
            "Checks your passwords against the list of Have I Been Pwned. Only the first 5 characters of each password's SHA-1 hash leave the phone; the passwords themselves never do.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        OutlinedButton(
            enabled = !checking,
            onClick = {
                checking = true
                scope.launch {
                    try {
                        breached = c.breachCheck()
                    } catch (e: Exception) {
                        c.error = e.userMessage()
                    } finally {
                        checking = false
                    }
                }
            },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
        ) { Text(if (checking) "Checking…" else if (breached == null) "Check for breaches" else "Check again") }
        breached?.let { b ->
            if (b.findings.isEmpty()) {
                Text("None of your passwords was found in known breaches.", Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
            } else {
                Group(c, b)
            }
        }
        HorizontalDivider(Modifier.padding(vertical = 8.dp))

        if (r.groups.isEmpty()) {
            Text("No weak, reused or old passwords found.", Modifier.padding(16.dp))
        }
        r.groups.forEach { Group(c, it) }
    }
}

@Composable
private fun Group(c: Controller, g: AuditGroup) {
    Text(
        "${g.title} (${g.findings.size})",
        style = MaterialTheme.typography.titleSmall,
        color = if (g.breached) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp),
    )
    Text(g.advice, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
    // The core writes dates as they are stored; the other groups may quote titles of items.
    val dates = remember { DateStyle.ofRegion() }
    val dated = g.title.startsWith("Expir")
    g.findings.forEach { f ->
        ListItem(
            headlineContent = { Text(f.title) },
            supportingContent = { if (f.detail.isNotEmpty()) Text(if (dated) dates.inText(f.detail) else f.detail) },
            modifier = Modifier.clickable { c.navigate(Screen.Item(f.item)) },
        )
    }
}
