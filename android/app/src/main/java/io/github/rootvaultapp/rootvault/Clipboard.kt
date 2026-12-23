package io.github.rootvaultapp.rootvault

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import java.security.MessageDigest

/** What the clipboard holds, as far as Android lets Rootvault see it. */
sealed interface ClipState {
    /** Rootvault is not in focus: Android does not let it read the clipboard. */
    data object Hidden : ClipState

    /** The clipboard's text and the label of the clip (null text: empty or not text). */
    data class Visible(val label: String?, val text: String?) : ClipState
}

/**
 * Copies values. A copied secret is marked sensitive (supported Android versions hide its
 * preview) and, unless the user chose [ClipboardClear.NEVER], cleared after the chosen time
 * and when the vault locks.
 *
 * Android has no call to clear a clip only if it is still the app's own, and it lets an app
 * read the clipboard only while the app is in focus. So: while Rootvault can look, it clears
 * only its own copy; while it is in the background it cannot tell, and clears whatever is
 * there at that moment (Settings says so). A change of the clipboard seen while Rootvault is
 * in focus cancels the clearing.
 */
class Clipboard internal constructor(
    private val write: (String, Boolean) -> Unit,
    private val read: () -> ClipState = { ClipState.Hidden },
    private val clear: () -> Unit = {},
    /** Runs the action after the delay; returns a function that cancels it. */
    private val schedule: (Long, () -> Unit) -> () -> Unit = { _, _ -> {} },
) {
    constructor(context: Context) : this(context.getSystemService(ClipboardManager::class.java))

    private constructor(cm: ClipboardManager, handler: Handler = Handler(Looper.getMainLooper())) : this(
        write = { value, sensitive -> cm.setPrimaryClip(rootvaultClip(value, sensitive)) },
        read = {
            // Android returns no clip (and logs a denial) to an app out of focus; an empty
            // clipboard looks the same, and clearing it then does no harm.
            when (val clip = runCatching { cm.primaryClip }.getOrNull()) {
                null -> ClipState.Hidden
                else -> ClipState.Visible(clip.description?.label?.toString(), clip.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString())
            }
        },
        clear = { runCatching { cm.clearPrimaryClip() } },
        schedule = { ms, action ->
            val r = Runnable(action)
            // The Handler adds the delay to the uptime; keep the sum inside a Long.
            handler.postDelayed(r, minOf(ms, Long.MAX_VALUE - SystemClock.uptimeMillis()))
            ({ handler.removeCallbacks(r) })
        },
    ) {
        cm.addPrimaryClipChangedListener { changed() }
    }

    /** When copied secrets are cleared (Settings). */
    var clearAfter: ClipboardClear = ClipboardClear.DEFAULT

    /** The hash of the secret Rootvault copied last and still has to clear. */
    private var pending: ByteArray? = null
    private var cancel: (() -> Unit)? = null

    /** A delayed copy must not overwrite the clipboard after the user switches apps. */
    fun copy(value: String, sensitive: Boolean, hasWindowFocus: Boolean = true): Boolean {
        if (!hasWindowFocus) return false
        forget()
        write(value, sensitive)
        if (sensitive && !clearAfter.never) {
            pending = digest(value)
            cancel = schedule(clearAfter.seconds * 1000) { clearNow() }
        }
        return true
    }

    /** The end of the toast after copying: when the value goes away. */
    fun note(sensitive: Boolean): String = when {
        !sensitive -> ""
        clearAfter.never -> ""
        else -> " · cleared in ${ClipboardClear.span(clearAfter.seconds)}"
    }

    /** Clear a secret Rootvault copied and has not cleared yet (the timer, and locking). */
    fun clearNow() {
        val h = pending ?: return
        forget()
        when (val s = read()) {
            ClipState.Hidden -> clear()
            is ClipState.Visible -> if (s.label == LABEL && s.text != null && MessageDigest.isEqual(digest(s.text), h)) clear()
        }
    }

    /** The clipboard changed: if Rootvault can see that it holds something else now, it leaves it alone. */
    internal fun changed() {
        val h = pending ?: return
        when (val s = read()) {
            ClipState.Hidden -> {}
            is ClipState.Visible -> if (s.label != LABEL || s.text == null || !MessageDigest.isEqual(digest(s.text), h)) forget()
        }
    }

    private fun forget() {
        cancel?.invoke()
        cancel = null
        pending = null
    }

    companion object {
        const val LABEL = "Rootvault"

        private fun digest(s: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
    }
}

internal fun rootvaultClip(value: String, sensitive: Boolean): ClipData =
    ClipData.newPlainText(Clipboard.LABEL, value).apply {
        if (sensitive) {
            description.extras = PersistableBundle().apply {
                // Use the documented literal on older Android versions too.
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
    }

/**
 * When a copied secret is cleared from the clipboard (Settings, "Clear copied secrets"): a
 * number of seconds, or [NEVER] (Android decides).
 */
data class ClipboardClear(val seconds: Long) {
    val never get() = seconds == NEVER_S

    val label: String
        get() = if (never) "Never" else "After ${span(seconds)}"

    val description: String
        get() = if (never) "Never: Rootvault leaves copied secrets on the clipboard"
        else "${span(seconds).replaceFirstChar { it.uppercase() }} after copying, and when the vault locks"

    companion object {
        private const val NEVER_S = -1L
        private const val KEY = "clipboard_clear_s"

        val NEVER = ClipboardClear(NEVER_S)
        val DEFAULT = ClipboardClear(30)
        val PRESETS = listOf(ClipboardClear(10), DEFAULT, ClipboardClear(60), ClipboardClear(300))

        /** The longest custom time: more would overflow the milliseconds in a Long. */
        const val MAX_SECONDS = Long.MAX_VALUE / 1000

        fun load(prefs: SharedPreferences): ClipboardClear =
            ClipboardClear(prefs.getLong(KEY, DEFAULT.seconds)).takeIf { it.never || it.seconds in 1..MAX_SECONDS } ?: DEFAULT

        fun save(prefs: SharedPreferences, c: ClipboardClear) {
            prefs.edit().putLong(KEY, c.seconds).apply()
        }

        /** "1 second", "30 seconds", "1 minute", "1 minute 30 seconds", "2 hours". */
        fun span(seconds: Long): String {
            fun unit(n: Long, one: String) = if (n == 1L) "1 $one" else "$n ${one}s"
            val s = seconds % 60
            return when {
                seconds < 60 -> unit(seconds, "second")
                // Minutes and hours as for the lock time, then the seconds left over.
                else -> LockDelay.span(seconds * 1000) + if (s != 0L) " " + unit(s, "second") else ""
            }
        }
    }
}
