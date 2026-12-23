package io.github.rootvaultapp.rootvault.security

import io.github.rootvaultapp.rootvault.core.RvException
import io.github.rootvaultapp.rootvault.folderProblem
import io.github.rootvaultapp.rootvault.security.FolderProblem.Volume
import io.github.rootvaultapp.rootvault.userMessage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.FileNotFoundException

class FolderProblemTest {
    /** What Android threw when the USB stick was pulled on the waiting screen. */
    private val unplugged = IllegalArgumentException(
        "Failed to determine if 8AAF-12FB:RootvaultUsb/chain is child of 8AAF-12FB:RootvaultUsb: " +
            "java.io.FileNotFoundException: No root for 8AAF-12FB",
    )

    @Test
    fun unpluggedStickIsRemoved() {
        assertEquals(FolderProblem.REMOVED, FolderProblem.classify(unplugged, permitted = true, volume = Volume.GONE, folderFound = null))
    }

    @Test
    fun lostPermissionWinsAndOffersToChooseAgain() {
        val p = FolderProblem.classify(unplugged, permitted = false, volume = Volume.GONE, folderFound = null)
        assertEquals(FolderProblem.NO_ACCESS, p)
        assertTrue(p.canChooseAgain)
        assertEquals(FolderProblem.NO_ACCESS, FolderProblem.classify(SecurityException("Permission Denial"), true, Volume.PRESENT, true))
    }

    @Test
    fun deletedFolderOnMountedStorageIsMissing() {
        assertEquals(FolderProblem.MISSING, FolderProblem.classify(FileNotFoundException("x"), true, Volume.PRESENT, folderFound = false))
        assertEquals(FolderProblem.UNAVAILABLE, FolderProblem.classify(FileNotFoundException("x"), true, Volume.PRESENT, folderFound = true))
        assertEquals(FolderProblem.UNAVAILABLE, FolderProblem.classify(RuntimeException("x"), true, Volume.UNKNOWN, folderFound = null))
    }

    @Test
    fun internalStorageIsNeverRemovable() {
        assertNull(FolderProblem.removableVolume("primary:Sync/Rootvault"))
        assertNull(FolderProblem.removableVolume("home:Rootvault"))
        assertEquals("8AAF-12FB", FolderProblem.removableVolume("8AAF-12FB:RootvaultUsb"))
    }

    @Test
    fun messagesArePlainAndFoundAgainAfterTheCore() {
        for (p in FolderProblem.entries) {
            val e = p.error()
            // The core prefixes its own words ("store not reachable: …") on the way back.
            val roundTrip = when (e) {
                is RvException.Offline -> RvException.Offline("store not reachable: ${e.msg}")
                is RvException.Auth -> RvException.Auth("store login failed: ${e.msg}")
                else -> e
            }
            assertEquals(p, roundTrip.folderProblem())
            val shown = roundTrip.userMessage()
            assertEquals(p.message, shown)
            for (tech in listOf("Exception", "java.", "content://", "rootvault-folder", "Failed to")) {
                assertFalse("'$tech' in: $shown", shown.contains(tech))
            }
        }
        assertTrue(FolderProblem.REMOVED.message.contains("plug it back in", ignoreCase = true))
        assertTrue(FolderProblem.NO_ACCESS.error() is RvException.Auth)
        assertTrue(FolderProblem.REMOVED.error() is RvException.Offline)
    }

    @Test
    fun otherErrorsAreNotFolderProblems() {
        assertNull(RvException.Offline("connection refused").folderProblem())
        assertNull(FolderProblem.inText(null))
    }
}
