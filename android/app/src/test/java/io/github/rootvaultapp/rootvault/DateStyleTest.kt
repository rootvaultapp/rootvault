package io.github.rootvaultapp.rootvault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Locale

class DateStyleTest {
    private val date = "2026-12-04"

    @Test
    fun readsTheFormatOfTheRegion() {
        for ((pattern, hint, shown) in listOf(
            Triple("dd.MM.yy", "DD.MM.YYYY", "04.12.2026"),
            Triple("dd/MM/y", "DD/MM/YYYY", "04/12/2026"),
            Triple("M/d/yy", "MM/DD/YYYY", "12/04/2026"),
            Triple("d. M. yyyy", "DD. MM. YYYY", "04. 12. 2026"),
            Triple("y. MM. dd.", "YYYY. MM. DD.", "2026. 12. 04."),
            Triple("y年M月d日", "YYYY年MM月DD日", "2026年12月04日"),
            Triple("d\u200f/M\u200f/y", "DD/MM/YYYY", "04/12/2026"),
            // An era, a month name, quotes, parts missing or twice.
            Triple("d/M/yy GGGGG", "YYYY-MM-DD", date),
            Triple("d MMM y", "YYYY-MM-DD", date),
            Triple("d 'de' M y", "YYYY-MM-DD", date),
            Triple("MM/yy", "YYYY-MM-DD", date),
            Triple("d.d.y", "YYYY-MM-DD", date),
        )) {
            val s = DateStyle(pattern)
            assertEquals(pattern, hint, s.hint)
            assertEquals(pattern, shown, s.show(date))
            assertEquals(pattern, date, s.parse(shown, 2026))
            assertEquals(pattern, date, s.parse(date, 2026))
        }
        assertEquals("DD.MM.YYYY", DateStyle.ofRegion(Locale.GERMANY).hint)
        assertEquals("MM/DD/YYYY", DateStyle.ofRegion(Locale.US).hint)
    }

    @Test
    fun takesWhatPeopleType() {
        val de = DateStyle("dd.MM.yy")
        assertEquals(date, de.parse(" 4.12.26 ", 2026))
        assertEquals("2046-12-04", de.parse("4.12.46", 2026))
        assertEquals("1947-12-04", de.parse("4.12.47", 2026))
        assertEquals("2028-02-29", de.parse("29/2/2028", 2026))
        assertEquals("2105-01-01", de.parse("1.1.05", 2090))
        for (no in listOf("29.02.2026", "12.2026", "4.13.2026", "4.12.202", "004.12.2026", "4. Dezember 2026", "1.2.3.4", "0000-01-01", "٤.١٢.٢٠٢٦", "")) {
            assertNull(no, de.parse(no, 2026))
        }
    }

    @Test
    fun leavesOtherValuesAlone() {
        val de = DateStyle("dd.MM.yy")
        for (v in listOf("2027-05", "12/28", "soon", "2026-02-30", "2026-12-04T10:00", "")) assertEquals(v, de.show(v))
        assertEquals("Expires 04.12.2026 (in 3 days).", de.inText("Expires 2026-12-04 (in 3 days)."))
        assertEquals("Last change 04.12.2026 by \"Paper 2026-12-01\"", de.inText("Last change 2026-12-04 by \"Paper 2026-12-01\""))
        assertEquals("12026-12-04, 2026-12-041, 2026-13-04", de.inText("12026-12-04, 2026-12-041, 2026-13-04"))
        assertEquals(listOf(false, false, false, false, true, true), listOf("", "4.12.26", "2027-05", "12/28", "soon", "31.02.2027").map(de::isOdd))
    }
}
