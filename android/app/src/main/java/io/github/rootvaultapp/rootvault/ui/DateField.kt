package io.github.rootvaultapp.rootvault.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CalendarMonth
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import io.github.rootvaultapp.rootvault.DateStyle
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset

/**
 * A date, typed in the format of the region or picked from the calendar. [value] and
 * [onChange] use the stored form (`YYYY-MM-DD`); text that is no date is kept as it is.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DateField(value: String, onChange: (String) -> Unit, label: String, trailing: @Composable (() -> Unit)? = null) {
    val dates = remember { DateStyle.ofRegion() }
    // What the user types stays as typed until they go on.
    var text by remember { mutableStateOf(dates.show(value)) }
    var picking by remember { mutableStateOf(false) }
    Box(Modifier.onFocusChanged { if (!it.hasFocus) dates.parse(text)?.let { d -> text = dates.show(d) } }) {
        Field(
            text, { text = it; onChange(dates.parse(it) ?: it) }, "$label (${dates.hint})",
            supporting = if (dates.isOdd(text)) "Not a date. It is saved as text, and Watchtower cannot tell when it expires." else null,
            trailing = {
                Row {
                    IconButton(onClick = { picking = true }) { Icon(Icons.Default.CalendarMonth, "Pick a date") }
                    trailing?.invoke()
                }
            },
        )
    }
    if (picking) {
        val day = dates.parse(text)?.let(DateStyle::stored) ?: LocalDate.now()
        // The picker counts in days of UTC.
        val state = rememberDatePickerState(
            initialSelectedDateMillis = day.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli(),
            yearRange = minOf(1900, day.year)..maxOf(2100, day.year),
        )
        DatePickerDialog(
            onDismissRequest = { picking = false },
            confirmButton = {
                TextButton(onClick = {
                    picking = false
                    state.selectedDateMillis?.let {
                        val picked = Instant.ofEpochMilli(it).atZone(ZoneOffset.UTC).toLocalDate().toString()
                        text = dates.show(picked)
                        onChange(picked)
                    }
                }) { Text("OK") }
            },
            dismissButton = { TextButton(onClick = { picking = false }) { Text("Cancel") } },
        ) { DatePicker(state) }
    }
}
