package io.github.rootvaultapp.rootvault.security

import android.content.ContentResolver
import android.net.Uri
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

// Matches rootvault_core::store::MAX_FILE_SIZE.
internal const val STORE_FILE_LIMIT = 64 * 1024 * 1024
internal const val PAIRING_FILE_LIMIT = 1024 * 1024

internal class DocumentTooLarge(limit: Int) : IOException("The file exceeds the $limit byte limit.")

internal fun InputStream.readBounded(limit: Int): ByteArray {
    val result = ByteArrayOutputStream()
    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
    var remaining = limit
    while (remaining > 0) {
        val count = read(buffer, 0, minOf(buffer.size, remaining))
        if (count < 0) return result.toByteArray()
        if (count == 0) throw IOException("The file stream stopped responding.")
        result.write(buffer, 0, count)
        remaining -= count
    }
    if (read() != -1) throw DocumentTooLarge(limit)
    return result.toByteArray()
}

internal suspend fun ContentResolver.readDocument(uri: Uri, limit: Int): ByteArray =
    withContext(Dispatchers.IO) {
        openInputStream(uri)?.use { it.readBounded(limit) } ?: throw IOException("The file could not be opened.")
    }

internal suspend fun ContentResolver.writeDocument(uri: Uri, bytes: ByteArray) =
    withContext(Dispatchers.IO) {
        openOutputStream(uri, "wt")?.use { it.write(bytes) } ?: throw IOException("The file could not be opened.")
    }
