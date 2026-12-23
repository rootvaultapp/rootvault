package io.github.rootvaultapp.rootvault

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch

/** Serializes unlock attempts and waits for an interrupted native call before locking. Main thread only. */
internal class UnlockGate(private val scope: CoroutineScope) {
    private var attempt: Job? = null
    var locking = false
        private set
    val unlocking get() = attempt?.isCompleted == false

    fun start(unlock: suspend () -> Unit) {
        if (locking || unlocking) return
        val job = scope.launch(start = CoroutineStart.LAZY) { unlock() }
        attempt = job
        job.start()
    }

    fun lock(lock: suspend () -> Unit) {
        if (locking) return
        locking = true
        val pending = attempt
        pending?.cancel()
        scope.launch {
            try {
                pending?.cancelAndJoin()
                lock()
            } finally {
                attempt = null
                locking = false
            }
        }
    }
}
