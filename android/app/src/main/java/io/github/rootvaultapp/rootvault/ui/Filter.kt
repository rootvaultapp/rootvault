package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.DEFAULT_FILTER
import io.github.rootvaultapp.rootvault.core.FilterChoices
import io.github.rootvaultapp.rootvault.core.ItemFilterSpec

/** A short description of a filter that is not the default, for the line under the search. */
internal fun filterSummary(f: ItemFilterSpec, choices: FilterChoices?): String {
    val parts = mutableListOf<String>()
    val states = listOfNotNull("active".takeIf { f.active }, "archive".takeIf { f.archived }, "trash".takeIf { f.trash })
    if (states != listOf("active")) parts += if (states.isEmpty()) "every state" else states.joinToString(" + ")
    if (f.types.isNotEmpty()) {
        parts += f.types.joinToString(", ") { id -> choices?.types?.find { it.id == id }?.name ?: id }
    }
    if (f.tags.isNotEmpty()) {
        val names = f.tags.joinToString(if (f.allTags) " and " else " or ") { id -> "#" + (choices?.tags?.find { it.id == id }?.name ?: "?") }
        parts += names
    }
    return parts.joinToString(" · ")
}

/** The search filter: item state, item types and tags, as in the desktop app's filter panel. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun FilterSheet(c: Controller, filter: ItemFilterSpec, onChange: (ItemFilterSpec) -> Unit, onDismiss: () -> Unit) {
    var choices by remember { mutableStateOf<FilterChoices?>(null) }
    LaunchedEffect(Unit) { choices = runCatching { c.filterChoices() }.getOrNull() }
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Filter", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                TextButton(onClick = { onChange(DEFAULT_FILTER) }, enabled = filter != DEFAULT_FILTER) { Text("Reset") }
            }
            Text("Show", style = MaterialTheme.typography.titleSmall)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = filter.active, onClick = { onChange(filter.copy(active = !filter.active)) }, label = { Text("Active") })
                FilterChip(selected = filter.archived, onClick = { onChange(filter.copy(archived = !filter.archived)) }, label = { Text("Archive") })
                FilterChip(selected = filter.trash, onClick = { onChange(filter.copy(trash = !filter.trash)) }, label = { Text("Trash") })
            }
            if (!filter.active && !filter.archived && !filter.trash) {
                Text("Nothing picked: items in every state.", style = MaterialTheme.typography.bodySmall)
            }
            val ch = choices
            if (ch != null && ch.types.isNotEmpty()) {
                Text("Item types", style = MaterialTheme.typography.titleSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ch.types.forEach { t ->
                        val on = t.id in filter.types
                        FilterChip(
                            selected = on,
                            onClick = { onChange(filter.copy(types = if (on) filter.types - t.id else filter.types + t.id)) },
                            label = { Text(t.name) },
                        )
                    }
                }
            }
            if (ch != null && ch.tags.isNotEmpty()) {
                Text("Tags", style = MaterialTheme.typography.titleSmall)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ch.tags.forEach { t ->
                        val on = t.id in filter.tags
                        FilterChip(
                            selected = on,
                            onClick = { onChange(filter.copy(tags = if (on) filter.tags - t.id else filter.tags + t.id)) },
                            label = { Text(t.name) },
                            leadingIcon = { TagDot(t.color) },
                        )
                    }
                }
                if (filter.tags.size > 1) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(selected = filter.allTags, onClick = { onChange(filter.copy(allTags = true)) }, label = { Text("Every tag") })
                        FilterChip(selected = !filter.allTags, onClick = { onChange(filter.copy(allTags = false)) }, label = { Text("Any of them") })
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}
