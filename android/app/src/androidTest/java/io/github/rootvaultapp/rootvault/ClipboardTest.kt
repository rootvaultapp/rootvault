package io.github.rootvaultapp.rootvault

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ClipboardTest {
    @Test
    fun onlySensitiveCopiesRequestPreviewRedaction() {
        val sensitive = rootvaultClip("synthetic-secret", sensitive = true)
        val ordinary = rootvaultClip("synthetic-name", sensitive = false)
        assertEquals("synthetic-secret", sensitive.getItemAt(0).text)
        assertTrue(sensitive.description.extras!!.getBoolean("android.content.extra.IS_SENSITIVE"))
        assertNull(ordinary.description.extras)
    }
}
