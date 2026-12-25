package io.github.rootvaultapp.rootvault

import io.github.rootvaultapp.rootvault.ui.closerToLetter
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PaperSizeTest {
    @Test
    fun picksTheClosestPage() {
        assertFalse(closerToLetter(8270, 11690)) // A4
        assertFalse(closerToLetter(11690, 8270)) // turned
        assertFalse(closerToLetter(5830, 8270)) // A5
        assertTrue(closerToLetter(8500, 11000)) // Letter
        assertTrue(closerToLetter(11000, 8500))
    }
}
