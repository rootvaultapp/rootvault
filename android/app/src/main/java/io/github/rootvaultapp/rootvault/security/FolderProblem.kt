package io.github.rootvaultapp.rootvault.security

import io.github.rootvaultapp.rootvault.core.RvException

/**
 * Why a vault folder chosen with the system picker cannot be used right now, with the
 * message a non-technical user sees. The folder is treated like an offline store: the
 * data cached on the phone stays usable and the app retries by itself.
 *
 * The message travels through the Rust core as text, so it carries a [tag] that the app
 * finds again with [inText]; the tag is never shown.
 */
enum class FolderProblem(private val code: String, val message: String, val canChooseAgain: Boolean) {
    /** The storage the folder is on (USB stick, memory card) is not connected. */
    REMOVED(
        "removed",
        "The vault folder is on a USB stick or memory card that is not connected. " +
            "Plug it back in; Rootvault continues by itself.",
        false,
    ),

    /** Android no longer lets the app open the folder. */
    NO_ACCESS(
        "no-access",
        "Rootvault is no longer allowed to open the vault folder. Choose the folder again to continue.",
        true,
    ),

    /** The storage is there but the folder is not (moved, renamed or deleted). */
    MISSING(
        "missing",
        "Rootvault can't find the vault folder. If it is on a USB stick or memory card, plug it back in. " +
            "If the folder was moved or renamed, choose it again.",
        true,
    ),

    /** Anything else; most likely the storage is going away or coming back. */
    UNAVAILABLE(
        "unavailable",
        "Rootvault can't reach the vault folder right now. If it is on a USB stick or memory card, plug it back in.",
        false,
    );

    val tag: String get() = "[rootvault-folder:$code]"

    /** The error the folder backend throws; both kinds count as offline in the core. */
    fun error(): RvException =
        if (this == NO_ACCESS) RvException.Auth("$tag $message") else RvException.Offline("$tag $message")

    /** Whether the storage volume of the folder is mounted. */
    enum class Volume { PRESENT, GONE, UNKNOWN }

    companion object {
        /** The problem whose tag appears in [text] (an error or sync message), if any. */
        fun inText(text: String?): FolderProblem? = text?.let { t -> entries.firstOrNull { t.contains(it.tag) } }

        /**
         * Decide what a failed folder call means. [permitted]: the app still holds the
         * persisted permission for the tree; [volume]: state of the storage volume;
         * [folderFound]: whether the tree's own folder could be found (null: not checked
         * or the check failed).
         */
        fun classify(e: Throwable, permitted: Boolean, volume: Volume, folderFound: Boolean?): FolderProblem = when {
            !permitted -> NO_ACCESS
            volume == Volume.GONE -> REMOVED
            e is SecurityException -> NO_ACCESS
            folderFound == false -> MISSING
            else -> UNAVAILABLE
        }

        /**
         * The volume part of an external-storage document id (`8AAF-12FB:Rootvault`),
         * or null for the phone's own storage, which is never unplugged.
         */
        fun removableVolume(documentId: String): String? {
            val v = documentId.substringBefore(':', "")
            return v.takeUnless { it.isEmpty() || it == "primary" || it == "home" }
        }
    }
}
