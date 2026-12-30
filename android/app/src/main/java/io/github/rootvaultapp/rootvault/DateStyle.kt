package io.github.rootvaultapp.rootvault

import java.time.DateTimeException
import java.time.LocalDate
import java.time.chrono.IsoChronology
import java.time.format.DateTimeFormatterBuilder
import java.time.format.FormatStyle
import java.util.Locale

/**
 * Dates the way the user writes them. Date fields are stored as `YYYY-MM-DD` in every app
 * (Watchtower reads that); the form and the item show them in the order and with the
 * separators of the region, always with a year of four digits. The desktop apps do the same
 * (`rootvault_desktop::dates`).
 */
class DateStyle(pattern: String) {
    /** Each part (`y`, `M` or `d`) with the text before it. */
    private val parts: List<Pair<String, Char>>
    private val end: String

    init {
        val m = PATTERN.matchEntire(pattern.filterNot { it in "\u200e\u200f\u061c" })
        val g = m?.groupValues
        // A format with an era, a month name or parts missing falls back to YYYY-MM-DD.
        if (g != null && setOf(g[2][0], g[4][0], g[6][0]).size == 3 && listOf(g[2], g[4], g[6]).none { it[0] != 'y' && it.length > 2 }) {
            parts = listOf(g[1] to g[2][0], g[3] to g[4][0], g[5] to g[6][0])
            end = g[7]
        } else {
            parts = listOf("" to 'y', "-" to 'M', "-" to 'd')
            end = ""
        }
    }

    private fun fill(year: String, month: String, day: String) =
        parts.joinToString("") { (before, p) -> before + when (p) { 'y' -> year; 'M' -> month; else -> day } } + end

    /** What to type, such as `DD.MM.YYYY`. */
    val hint: String = fill("YYYY", "MM", "DD")

    /** A stored value as the user reads it. What is not a full date stays as it is. */
    fun show(value: String): String {
        val d = stored(value) ?: return value
        return fill("%04d".format(Locale.ROOT, d.year), "%02d".format(Locale.ROOT, d.monthValue), "%02d".format(Locale.ROOT, d.dayOfMonth))
    }

    /**
     * The stored form of a typed date: in this style, or as `YYYY-MM-DD`. A year of two
     * digits is the one from 79 years ago to 20 years ahead. Null when it is no date.
     */
    fun parse(text: String, thisYear: Int = LocalDate.now().year): String? {
        val t = text.trim()
        val own = parts.joinToString("") { it.first } + end
        if (t.any { it !in '0'..'9' && it !in "./- " && it !in own }) return null
        val n = t.split(Regex("[^0-9]+")).filter { it.isNotEmpty() }
        if (n.size != 3) return null
        val order = if (n[0].length == 4) listOf('y', 'M', 'd') else parts.map { it.second }
        val v = order.zip(n).toMap()
        val (y, m, d) = listOf(v.getValue('y'), v.getValue('M'), v.getValue('d'))
        if (m.length > 2 || d.length > 2) return null
        val year = when (y.length) {
            4 -> y.toInt()
            2 -> {
                val latest = thisYear + 20
                val near = latest - latest % 100 + y.toInt()
                if (near > latest) near - 100 else near
            }
            else -> return null
        }
        return date(year, m.toInt(), d.toInt())?.toString()
    }

    /** Text in a date field that is no date: worth a note, but it may be saved. */
    fun isOdd(text: String) = text.isNotBlank() && parse(text) == null && !MONTH.matches(text.trim())

    /** A text of the core with its date as the user reads it. Only the first one: a name of the user may follow. */
    fun inText(text: String): String {
        val date = DATES_IN_TEXT.findAll(text).firstOrNull { stored(it.value) != null } ?: return text
        return text.replaceRange(date.range, show(date.value))
    }

    companion object {
        private val PATTERN = Regex("([^A-Za-z']*)(y+|M+|d+)([^A-Za-z']+)(y+|M+|d+)([^A-Za-z']+)(y+|M+|d+)([^A-Za-z']*)")
        private val STORED = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")
        private val DATES_IN_TEXT = Regex("(?<![0-9])[0-9]{4}-[0-9]{2}-[0-9]{2}(?![0-9])")

        /** `2027-05`, `05/27` and `05/2027` mean the end of the month; Watchtower reads them too. */
        private val MONTH = Regex("[0-9]{4}-(0?[1-9]|1[0-2])|(0?[1-9]|1[0-2])/([0-9]{2}|[0-9]{4})")

        /** The style of the phone's region. */
        fun ofRegion(locale: Locale = Locale.getDefault(Locale.Category.FORMAT)) =
            DateStyle(DateTimeFormatterBuilder.getLocalizedDateTimePattern(FormatStyle.SHORT, null, IsoChronology.INSTANCE, locale))

        /** The date of a stored value. */
        fun stored(value: String): LocalDate? {
            if (!STORED.matches(value)) return null
            val (y, m, d) = value.split('-').map { it.toInt() }
            return if (date(y, m, d) != null) LocalDate.of(y, m, d) else null
        }

        private fun date(y: Int, m: Int, d: Int): LocalDate? =
            if (y < 1) null else try { LocalDate.of(y, m, d) } catch (_: DateTimeException) { null }
    }
}
