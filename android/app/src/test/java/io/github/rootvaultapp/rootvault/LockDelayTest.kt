package io.github.rootvaultapp.rootvault

import org.junit.Assert.assertEquals
import org.junit.Test

class LockDelayTest {
    @Test
    fun labels() {
        assertEquals("Right away", LockDelay(0).label)
        assertEquals("After 1 minute", LockDelay.DEFAULT.label)
        assertEquals("After 5 hours", LockDelay.PRESETS.last().label)
        assertEquals("After 2 hours 30 minutes", LockDelay.minutes(150).label)
        assertEquals("Locks 45 minutes after the app leaves the screen", LockDelay.minutes(45).description)
        assertEquals("Only when I lock it", LockDelay.MANUAL.label)
    }

    @Test
    fun longestCustomTimeFitsALong() {
        val d = LockDelay.minutes(LockDelay.MAX_MINUTES)
        assert(d.ms > 0 && !d.manual)
    }
}
