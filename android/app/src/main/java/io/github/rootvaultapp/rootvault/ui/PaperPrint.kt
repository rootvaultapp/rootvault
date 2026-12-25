package io.github.rootvaultapp.rootvault.ui

import android.app.Activity
import android.icu.util.LocaleData
import android.icu.util.ULocale
import android.os.Bundle
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.print.PageRange
import android.print.PrintAttributes
import android.print.PrintDocumentAdapter
import android.print.PrintDocumentInfo
import android.print.PrintJob
import android.print.PrintManager
import java.io.FileOutputStream

/** Whether this country prints on US Letter paper instead of A4. */
fun usesLetter(): Boolean = runCatching { LocaleData.getPaperSize(ULocale.getDefault()).height == 279 }.getOrDefault(false)

/** Whether a page of [width] x [height] (any unit) is closer to US Letter (or Legal) than to A4. */
internal fun closerToLetter(width: Int, height: Int): Boolean {
    val (w, h) = if (width < height) width to height else height to width
    // A4 210 x 297 = 0.707, Letter 8.5 x 11 = 0.773.
    return h > 0 && w.toDouble() / h > 0.74
}

/** Open Android's print dialog with the backup; null when this phone cannot print. */
fun printPaper(activity: Activity, name: String, pages: Int, a4: ByteArray, letter: ByteArray): PrintJob? {
    val manager = activity.getSystemService(PrintManager::class.java) ?: return null
    val attributes = PrintAttributes.Builder()
        .setMediaSize(if (usesLetter()) PrintAttributes.MediaSize.NA_LETTER else PrintAttributes.MediaSize.ISO_A4)
        .setDuplexMode(PrintAttributes.DUPLEX_MODE_NONE)
        .build()
    return manager.print(name, PaperDocument(name, pages, a4, letter), attributes)
}

/**
 * Hands the finished PDF to the print dialog. It keeps the bytes itself, so printing goes
 * on when Rootvault locks behind the dialog, and wipes them at the end.
 */
private class PaperDocument(private val name: String, private val pages: Int, private val a4: ByteArray, private val letter: ByteArray) : PrintDocumentAdapter() {
    private var chosen: ByteArray? = null

    override fun onLayout(old: PrintAttributes?, new: PrintAttributes, cancel: CancellationSignal, callback: LayoutResultCallback, extras: Bundle?) {
        if (cancel.isCanceled) return callback.onLayoutCancelled()
        val size = new.mediaSize
        val next = if (size != null && closerToLetter(size.widthMils, size.heightMils)) letter else a4
        val changed = next !== chosen
        chosen = next
        val info = PrintDocumentInfo.Builder(name).setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT).setPageCount(pages).build()
        callback.onLayoutFinished(info, changed)
    }

    override fun onWrite(ranges: Array<PageRange>, destination: ParcelFileDescriptor, cancel: CancellationSignal, callback: WriteResultCallback) {
        // The whole document; Android picks the pages the user chose out of it.
        try {
            FileOutputStream(destination.fileDescriptor).use { it.write(chosen ?: a4) }
            callback.onWriteFinished(arrayOf(PageRange.ALL_PAGES))
        } catch (e: java.io.IOException) {
            callback.onWriteFailed(e.message)
        }
    }

    override fun onFinish() {
        a4.fill(0)
        letter.fill(0)
    }
}
