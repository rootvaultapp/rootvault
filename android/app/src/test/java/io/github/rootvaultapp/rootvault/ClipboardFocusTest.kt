package io.github.rootvaultapp.rootvault

import org.junit.Assert.*
import org.junit.Test

class ClipboardFocusTest {
    @Test
    fun copyFinishingAfterFocusLossLeavesOtherAppsClipAlone() {
        var current = "previous" to false
        val clipboard = Clipboard(write = { value, sensitive -> current = value to sensitive })
        assertFalse(clipboard.copy("before-focus", true, hasWindowFocus = false))
        assertEquals("previous" to false, current)

        assertTrue(clipboard.copy("synthetic-secret", true))
        assertEquals("synthetic-secret" to true, current)

        current = "from another app" to false
        assertFalse(clipboard.copy("delayed-secret", true, hasWindowFocus = false))
        assertEquals("from another app" to false, current)
    }

    /** A fake clipboard with a fake timer: [run] fires the scheduled clearing. */
    private class Fake {
        var label: String? = null
        var text: String? = null
        var focused = true
        var delay: Long? = null
        var timer: (() -> Unit)? = null
        val clipboard = Clipboard(
            write = { v, _ -> label = Clipboard.LABEL; text = v },
            read = { if (focused) ClipState.Visible(label, text) else ClipState.Hidden },
            clear = { label = null; text = null },
            schedule = { ms, action -> delay = ms; timer = action; { timer = null } },
        )

        fun other(v: String) { label = "Notes"; text = v }
        fun run() = timer?.invoke()
    }

    @Test
    fun secretIsClearedAfterTheChosenTime() {
        val f = Fake()
        f.clipboard.clearAfter = ClipboardClear(45)
        f.clipboard.copy("s3cret", sensitive = true)
        assertEquals(45_000L, f.delay)
        assertEquals(" · cleared in 45 seconds", f.clipboard.note(true))
        f.run()
        assertNull(f.text)
    }

    @Test
    fun ordinaryValuesAndNeverAreNotCleared() {
        val f = Fake()
        f.clipboard.copy("alice", sensitive = false)
        assertNull(f.timer)
        f.clipboard.clearAfter = ClipboardClear.NEVER
        f.clipboard.copy("s3cret", sensitive = true)
        assertNull(f.timer)
        f.clipboard.clearNow()
        assertEquals("s3cret", f.text)
        assertEquals("", f.clipboard.note(true))
    }

    @Test
    fun somethingElseSeenOnTheClipboardIsLeftAlone() {
        val f = Fake()
        f.clipboard.copy("s3cret", sensitive = true)
        f.other("shopping list")
        f.run()
        assertEquals("shopping list", f.text)

        // Seen through the change listener while in focus: the timer is cancelled.
        f.clipboard.copy("s3cret", sensitive = true)
        f.other("shopping list")
        f.clipboard.changed()
        assertNull(f.timer)
    }

    @Test
    fun outOfFocusTheClipboardIsClearedBlind() {
        val f = Fake()
        f.clipboard.copy("s3cret", sensitive = true)
        f.focused = false
        f.other("copied in another app")
        f.clipboard.changed() // Android does not tell; and if it did, the clip is hidden
        f.run()
        assertNull(f.text)
    }

    @Test
    fun lockingClearsAPendingSecretOnce() {
        val f = Fake()
        f.clipboard.copy("s3cret", sensitive = true)
        f.clipboard.clearNow()
        assertNull(f.text)
        assertNull(f.timer)
        f.other("later")
        f.clipboard.clearNow()
        assertEquals("later", f.text)
    }

    @Test
    fun spans() {
        assertEquals("1 second", ClipboardClear.span(1))
        assertEquals("30 seconds", ClipboardClear.span(30))
        assertEquals("1 minute", ClipboardClear.span(60))
        assertEquals("1 minute 30 seconds", ClipboardClear.span(90))
        assertEquals("2 hours", ClipboardClear.span(7200))
        assertEquals("1 hour 1 minute 1 second", ClipboardClear.span(3661))
    }
}
