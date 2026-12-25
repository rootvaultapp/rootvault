package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Print
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.DeviceChange
import io.github.rootvaultapp.rootvault.core.DeviceRequest
import io.github.rootvaultapp.rootvault.core.Member
import java.text.DateFormat
import java.util.Date

@Composable
fun DevicesScreen(c: Controller) {
    var approving by remember { mutableStateOf<DeviceRequest?>(null) }
    var removing by remember { mutableStateOf<Member?>(null) }
    Page(c, "Devices", onBack = { c.goBack() }) {
        c.requests.forEach { r ->
            Card(Modifier.fillMaxWidth().padding(16.dp)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("\"${r.name}\" asks to join", style = MaterialTheme.typography.titleMedium)
                    Text("Approve only if the new device shows exactly these symbols:")
                    PairingCodeView(c, r.code, 36.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(enabled = c.busy == null, onClick = { approving = r }) { Text("Approve") }
                        OutlinedButton(enabled = c.busy == null, onClick = { c.reject(r) }) { Text("Reject") }
                    }
                }
            }
        }
        ApproveNewDevice(c)
        Text("Devices in this vault", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
        c.members.forEach { m ->
            ListItem(
                headlineContent = { Text(if (m.thisDevice) "${m.name} (this phone)" else m.name) },
                supportingContent = {
                    val date = DateFormat.getDateInstance().format(Date(m.added.toLong()))
                    val paper = m.paper
                    if (paper != null) {
                        Text((listOf("Paper backup from $date by ${m.addedBy}, ${paper.summary}") + paper.hints).joinToString("\n"))
                    } else {
                        Text(if (m.addedBy.isNotEmpty() && m.addedBy != m.name) "Added $date by ${m.addedBy}" else "Added $date")
                    }
                },
                leadingContent = {
                    val paper = m.paper
                    if (paper == null) Icon(Icons.Default.PhoneAndroid, null)
                    else if (paper.hints.isEmpty()) Icon(Icons.Default.Print, null)
                    else Icon(Icons.Default.Warning, "Out of date", tint = MaterialTheme.colorScheme.error)
                },
                trailingContent = {
                    if (!m.thisDevice) TextButton(enabled = c.busy == null, onClick = { removing = m }) { Text("Remove") }
                },
            )
            HorizontalDivider()
        }
        if (c.view?.readOnly == false) {
            Text("Paper backup", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 24.dp))
            Text(
                "If you lose all devices of this vault, only a paper backup gets you back in: a printed sheet that can add a new device.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )
            OutlinedButton(
                enabled = c.busy == null,
                onClick = { c.navigate(Screen.Paper) },
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            ) { Text("Make a paper backup") }
        }
        Text("History", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 24.dp))
        Text(
            "Every change of the devices and the master password, newest first.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        val fmt = remember { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT) }
        c.deviceHistory.forEach { h ->
            ListItem(
                headlineContent = { Text(h.text) },
                supportingContent = {
                    val at = h.time?.let { fmt.format(Date(it.toLong())) + " · " } ?: ""
                    Text("${at}block ${h.height} · ${h.hash}")
                },
            )
        }
    }
    approving?.let { r ->
        MasterDialog(
            title = "Let \"${r.name}\" in?",
            text = "It will be able to read and change everything in this vault.",
            action = "Approve",
            onDismiss = { approving = null },
        ) { pw -> approving = null; c.approve(r, pw) }
    }
    removing?.let { m ->
        MasterDialog(
            title = "Remove \"${m.name}\"?",
            text = if (m.paper != null) {
                "The sheet no longer opens the vault. Someone who already used it may still hold a copy of the entries: change the passwords if it was stolen."
            } else {
                "It will not be able to read anything saved from now on. What it already has stays on it."
            },
            action = "Remove",
            onDismiss = { removing = null },
        ) { pw -> removing = null; c.revoke(m, pw) }
    }
}

@Composable
fun MasterDialog(title: String, text: String, action: String, onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var pw by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(text)
                OutlinedTextField(
                    value = pw, onValueChange = { pw = it }, label = { Text("Master password") },
                    singleLine = true, visualTransformation = PasswordVisualTransformation(),
                )
            }
        },
        confirmButton = { TextButton(enabled = pw.isNotEmpty(), onClick = { onConfirm(pw) }) { Text(action) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
