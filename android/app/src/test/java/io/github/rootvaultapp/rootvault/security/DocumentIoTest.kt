package io.github.rootvaultapp.rootvault.security

import java.io.ByteArrayInputStream
import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DocumentIoTest {
    @Test
    fun acceptsExactLimitAndShortFiles() {
        val bytes = byteArrayOf(1, 2, 3)
        assertArrayEquals(bytes, ByteArrayInputStream(bytes).readBounded(3))
        assertArrayEquals(bytes, ByteArrayInputStream(bytes).readBounded(4))
    }

    @Test
    fun rejectsOversizeAfterReadingOnlyOneExtraByte() {
        val stream = ByteArrayInputStream(ByteArray(20))
        assertThrows(IOException::class.java) { stream.readBounded(4) }
        assertEquals(15, stream.available())
    }
}
