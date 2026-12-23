package io.github.rootvaultapp.rootvault.security

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.util.Log
import io.github.rootvaultapp.rootvault.core.PlatformFolder
import io.github.rootvaultapp.rootvault.core.RvException
import java.io.FileNotFoundException
import java.util.concurrent.ConcurrentHashMap

/**
 * A store folder chosen through the Storage Access Framework (for example a Syncthing
 * folder). The core passes the `content://` tree URI it stored as the vault location.
 */
class SafFolder(context: Context) : PlatformFolder {
    private val resolver: ContentResolver = context.applicationContext.contentResolver
    private val storage: StorageManager = context.applicationContext.getSystemService(StorageManager::class.java)

    /** Document ids of the four store directories, per tree. They never move. */
    private val dirIds = ConcurrentHashMap<String, String>()

    private data class Child(val id: String, val name: String, val isDir: Boolean)

    /**
     * Run a folder call; any failure becomes a [FolderProblem] (thrown as an offline or
     * access error the core understands). The technical reason goes to the log only.
     */
    private fun <T> guard(uri: String, f: () -> T): T = try {
        f()
    } catch (e: RvException) {
        throw e
    } catch (e: DocumentTooLarge) {
        throw RvException.Invalid(e.message.orEmpty())
    } catch (e: Exception) {
        val problem = diagnose(uri, e)
        Log.w(TAG, "vault folder ${problem.name}: $uri", e)
        throw problem.error()
    }

    /** Find out why the folder failed: lost permission, unplugged storage, folder gone. */
    private fun diagnose(uri: String, e: Exception): FolderProblem {
        val tree = runCatching { Uri.parse(uri) }.getOrNull() ?: return FolderProblem.UNAVAILABLE
        val permitted = runCatching {
            resolver.persistedUriPermissions.any { it.uri.toString() == uri && it.isReadPermission && it.isWritePermission }
        }.getOrDefault(true)
        val volume = runCatching { volumeState(tree) }.getOrDefault(FolderProblem.Volume.UNKNOWN)
        val found = if (permitted && volume != FolderProblem.Volume.GONE) runCatching { treeExists(tree) }.getOrNull() else null
        return FolderProblem.classify(e, permitted, volume, found)
    }

    /** Whether the USB stick or memory card holding the tree is mounted. */
    private fun volumeState(tree: Uri): FolderProblem.Volume {
        if (tree.authority != EXTERNAL_STORAGE) return FolderProblem.Volume.UNKNOWN
        val id = FolderProblem.removableVolume(DocumentsContract.getTreeDocumentId(tree)) ?: return FolderProblem.Volume.PRESENT
        val mounted = storage.storageVolumes.any {
            it.uuid.equals(id, ignoreCase = true) && (it.state == Environment.MEDIA_MOUNTED || it.state == Environment.MEDIA_MOUNTED_READ_ONLY)
        }
        return if (mounted) FolderProblem.Volume.PRESENT else FolderProblem.Volume.GONE
    }

    /** Whether the chosen folder itself still exists (the provider answers null when not). */
    private fun treeExists(tree: Uri): Boolean {
        val doc = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
        return resolver.query(doc, arrayOf(Document.COLUMN_DOCUMENT_ID), null, null, null)?.use { it.moveToFirst() } ?: false
    }

    private fun children(tree: Uri, parentId: String): List<Child> {
        val uri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parentId)
        val cols = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE)
        val out = ArrayList<Child>()
        resolver.query(uri, cols, null, null, null)?.use { c ->
            while (c.moveToNext()) out += Child(c.getString(0), c.getString(1), c.getString(2) == Document.MIME_TYPE_DIR)
        } ?: throw FileNotFoundException(uri.toString())
        return out
    }

    private fun dirId(uri: String, dir: String, create: Boolean = false): String? {
        val key = "$uri\n$dir"
        dirIds[key]?.let { return it }
        val tree = Uri.parse(uri)
        val root = DocumentsContract.getTreeDocumentId(tree)
        val found = children(tree, root).firstOrNull { it.isDir && it.name == dir }?.id
            ?: if (create) {
                DocumentsContract.createDocument(resolver, DocumentsContract.buildDocumentUriUsingTree(tree, root), Document.MIME_TYPE_DIR, dir)
                    ?.let { DocumentsContract.getDocumentId(it) }
            } else {
                null
            }
        if (found != null) dirIds[key] = found
        return found
    }

    private fun file(uri: String, dir: String, name: String): Uri? {
        val id = dirId(uri, dir) ?: return null
        val tree = Uri.parse(uri)
        return children(tree, id).firstOrNull { !it.isDir && it.name == name }?.let { DocumentsContract.buildDocumentUriUsingTree(tree, it.id) }
    }

    override fun list(uri: String, dir: String): List<String> = guard(uri) {
        val id = dirId(uri, dir) ?: return@guard emptyList()
        children(Uri.parse(uri), id).filter { !it.isDir && !it.name.endsWith(PART) }.map { it.name }
    }

    override fun read(uri: String, dir: String, name: String): ByteArray? = guard(uri) {
        val f = file(uri, dir, name) ?: return@guard null
        resolver.openInputStream(f)?.use { it.readBounded(STORE_FILE_LIMIT) }
            ?: throw FileNotFoundException("$dir/$name")
    }

    override fun exists(uri: String, dir: String, name: String): Boolean = guard(uri) { file(uri, dir, name) != null }

    /** Written under a temporary name first, so a sync tool never copies half a file. */
    override fun create(uri: String, dir: String, name: String, bytes: ByteArray): Boolean = guard(uri) {
        if (file(uri, dir, name) != null) return@guard false
        val tree = Uri.parse(uri)
        val parent = DocumentsContract.buildDocumentUriUsingTree(tree, dirId(uri, dir, create = true) ?: throw FileNotFoundException(dir))
        val tmp = DocumentsContract.createDocument(resolver, parent, "application/octet-stream", name + PART)
            ?: throw FileNotFoundException("$dir/$name")
        try {
            resolver.openOutputStream(tmp, "wt")?.use { it.write(bytes) } ?: throw FileNotFoundException("$dir/$name")
            val renamed = DocumentsContract.renameDocument(resolver, tmp, name) ?: tmp
            // A provider gives the file another name when the target exists already.
            val final = children(tree, DocumentsContract.getDocumentId(parent)).firstOrNull { it.id == DocumentsContract.getDocumentId(renamed) }
            if (final?.name != name) {
                DocumentsContract.deleteDocument(resolver, renamed)
                return@guard false
            }
            true
        } catch (e: Exception) {
            runCatching { DocumentsContract.deleteDocument(resolver, tmp) }
            throw e
        }
    }

    override fun delete(uri: String, dir: String, name: String) = guard(uri) {
        file(uri, dir, name)?.let { DocumentsContract.deleteDocument(resolver, it) }
        Unit
    }

    override fun init(uri: String) = guard(uri) {
        for (d in DIRS) dirId(uri, d, create = true) ?: throw FileNotFoundException(d)
    }

    /** Always asks the provider (not the id cache), so a folder that went away is noticed. */
    override fun isStore(uri: String): Boolean = guard(uri) {
        val tree = Uri.parse(uri)
        children(tree, DocumentsContract.getTreeDocumentId(tree)).any { it.isDir && it.name == "chain" }
    }

    companion object {
        val DIRS = listOf("chain", "keys", "snapshots", "pending")
        private const val PART = ".part"
        private const val TAG = "Rootvault"
        private const val EXTERNAL_STORAGE = "com.android.externalstorage.documents"
    }
}
