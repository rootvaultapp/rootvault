package io.github.rootvaultapp.rootvault

import android.content.SharedPreferences

/**
 * How long the app may stay out of the screen before the vault locks (Settings, "Lock the
 * vault"): a number of milliseconds, or [MANUAL] for "only when I lock it". The screen turning
 * off locks at once on its own switch ([Controller.lockOnScreenOff]), whatever is chosen here.
 */
data class LockDelay(val ms: Long) {
    val manual get() = ms == MANUAL_MS

    val label: String
        get() = when {
            manual -> "Only when I lock it"
            ms == 0L -> "Right away"
            else -> "After ${span(ms)}"
        }

    val description: String
        get() = when {
            manual -> "Locks only with the Lock button"
            ms == 0L -> "Locks as soon as the app leaves the screen"
            else -> "Locks ${span(ms)} after the app leaves the screen"
        }

    companion object {
        private const val MANUAL_MS = -1L
        private const val MINUTE = 60_000L
        private const val HOUR = 60 * MINUTE

        val MANUAL = LockDelay(MANUAL_MS)
        val DEFAULT = LockDelay(MINUTE)
        val PRESETS = listOf(LockDelay(0), DEFAULT, LockDelay(5 * MINUTE), LockDelay(15 * MINUTE), LockDelay(HOUR), LockDelay(5 * HOUR))

        /** The longest custom time in minutes: more would overflow the milliseconds in a Long. */
        const val MAX_MINUTES = Long.MAX_VALUE / MINUTE

        fun minutes(n: Long) = LockDelay(n * MINUTE)

        private const val KEY = "lock_delay_ms"

        /** Names the first version stored under "lock_delay", before custom times existed. */
        private val OLD = mapOf(
            "RIGHT_AWAY" to 0L, "ONE_MINUTE" to MINUTE, "FIVE_MINUTES" to 5 * MINUTE,
            "FIFTEEN_MINUTES" to 15 * MINUTE, "ONE_HOUR" to HOUR,
        )

        /** The choice stored in [prefs], or the default when there is none. */
        fun load(prefs: SharedPreferences): LockDelay = when {
            prefs.contains(KEY) -> LockDelay(prefs.getLong(KEY, DEFAULT.ms)).takeIf { it.ms >= MANUAL_MS } ?: DEFAULT
            else -> OLD[prefs.getString("lock_delay", null)]?.let(::LockDelay) ?: DEFAULT
        }

        fun save(prefs: SharedPreferences, d: LockDelay) {
            prefs.edit().putLong(KEY, d.ms).remove("lock_delay").apply()
        }

        /** "1 minute", "45 minutes", "5 hours", "2 hours 30 minutes". */
        fun span(ms: Long): String {
            val min = ms / MINUTE
            val h = min / 60
            val m = min % 60
            fun unit(n: Long, one: String) = if (n == 1L) "1 $one" else "$n ${one}s"
            return when {
                min < 60 -> unit(min, "minute")
                m == 0L -> unit(h, "hour")
                else -> unit(h, "hour") + " " + unit(m, "minute")
            }
        }
    }
}
