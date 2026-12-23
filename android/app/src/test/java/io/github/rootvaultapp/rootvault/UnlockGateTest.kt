package io.github.rootvaultapp.rootvault

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UnlockGateTest {
    @Test
    fun screenLockWaitsForNativeUnlockAndDiscardsItsResult() = runBlocking {
        withTimeout(5_000) {
            val gate = UnlockGate(this)
            val nativeStarted = CompletableDeferred<Unit>()
            val allowNativeReturn = CountDownLatch(1)
            val nativeLocked = CompletableDeferred<Unit>()
            val retryFinished = CompletableDeferred<Unit>()
            var engineUnlocked = false
            var shown = false
            var lockCalls = 0

            gate.start {
                withContext(Dispatchers.IO) {
                    nativeStarted.complete(Unit)
                    check(allowNativeReturn.await(5, TimeUnit.SECONDS))
                    engineUnlocked = true
                }
                shown = true
            }
            nativeStarted.await()
            try {
                gate.lock {
                    assertTrue(engineUnlocked)
                    lockCalls++
                    engineUnlocked = false
                    nativeLocked.complete(Unit)
                }
                gate.start { error("Unlock ran before locking finished") }
                assertTrue(gate.locking)
                assertFalse(nativeLocked.isCompleted)
                assertFalse(shown)
            } finally {
                allowNativeReturn.countDown()
            }
            nativeLocked.await()
            assertFalse(engineUnlocked)
            assertFalse(shown)
            assertEquals(1, lockCalls)

            gate.start {
                shown = true
                retryFinished.complete(Unit)
            }
            retryFinished.await()
            assertTrue(shown)
        }
    }
}
