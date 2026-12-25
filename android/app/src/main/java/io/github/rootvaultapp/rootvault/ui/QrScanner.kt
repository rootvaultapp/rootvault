package io.github.rootvaultapp.rootvault.ui

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.util.Size
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.core.graphics.createBitmap
import androidx.core.graphics.scale
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.Executors

/**
 * The text of the QR code in a picture (a screenshot or photo), or null. Tried at full and
 * smaller sizes, and with light and dark swapped (codes drawn for a dark theme).
 */
fun readQrPicture(ctx: Context, uri: Uri): String? {
    val source = ImageDecoder.createSource(ctx.contentResolver, uri)
    val full = ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        // Enough for any code, and small enough for the memory of any phone.
        val longest = maxOf(info.size.width, info.size.height)
        if (longest > 4096) decoder.setTargetSampleSize((longest + 4095) / 4096)
    }
    return try {
        readQr(full)
    } finally {
        full.recycle()
    }
}

/** The texts of the QR codes in a PDF, at most one per page. */
fun readQrPdf(ctx: Context, uri: Uri): List<String> {
    val file = ctx.contentResolver.openFileDescriptor(uri, "r") ?: return emptyList()
    return PdfRenderer(file).use { pdf ->
        (0 until pdf.pageCount).mapNotNull { i ->
            pdf.openPage(i).use { page ->
                // About 200 dots per inch for A4, bounded for a huge page.
                val scale = 2300.0 / maxOf(page.width, page.height, 1)
                val picture = createBitmap(maxOf((page.width * scale).toInt(), 1), maxOf((page.height * scale).toInt(), 1))
                try {
                    picture.eraseColor(Color.WHITE)
                    page.render(picture, null, null, PdfRenderer.Page.RENDER_MODE_FOR_PRINT)
                    readQr(picture)
                } finally {
                    picture.recycle()
                }
            }
        }
    }
}

private fun readQr(full: Bitmap): String? {
    val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)
    for (scale in listOf(1, 2, 4)) {
        val w = full.width / scale
        val h = full.height / scale
        if (w < 21 || h < 21) break
        val b = if (scale == 1) full else full.scale(w, h)
        val pixels = IntArray(w * h).also { b.getPixels(it, 0, w, 0, 0, w, h) }
        if (b !== full) b.recycle()
        val light = RGBLuminanceSource(w, h, pixels)
        for (source in listOf(light, light.invert())) {
            for (binarizer in listOf(HybridBinarizer(source), GlobalHistogramBinarizer(source))) {
                runCatching { QRCodeReader().decode(BinaryBitmap(binarizer), hints).text }.getOrNull()?.let { return it }
            }
        }
    }
    return null
}

/**
 * A dialog with the camera preview; returns the first QR code it reads that [accept] takes.
 * [dense]: for a code with many small modules, see [CameraQr].
 */
@Composable
fun QrScanDialog(text: String, onResult: (String) -> Unit, onDismiss: () -> Unit, dense: Boolean = false, accept: (String) -> Boolean = { true }) {
    val ctx = LocalContext.current
    var granted by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        granted = ok
        if (!ok) onDismiss()
    }
    LaunchedEffect(Unit) { if (!granted) ask.launch(Manifest.permission.CAMERA) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Scan the QR code") },
        text = {
            Column {
                Text(text)
                if (granted) {
                    Box(Modifier.fillMaxWidth().height(320.dp).padding(top = 12.dp)) {
                        CameraQr(dense) { t ->
                            val ok = accept(t)
                            if (ok) ContextCompat.getMainExecutor(ctx).execute { onResult(t) }
                            ok
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/**
 * The camera preview; [onText] gets every QR code read, on the camera thread, and returns
 * true when scanning is done. Post UI work to the main thread. [dense]: read larger
 * pictures (CameraX takes 640x480 by default), slower per picture.
 */
@Composable
fun CameraQr(dense: Boolean = false, onText: (String) -> Boolean) {
    val ctx = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    var done by remember { mutableStateOf(false) }
    val reader = remember { QRCodeReader() }
    val hints = remember { mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true) }
    var provider by remember { mutableStateOf<ProcessCameraProvider?>(null) }
    DisposableEffect(Unit) {
        onDispose {
            provider?.unbindAll()
            executor.shutdown()
        }
    }
    AndroidView(
        factory = { c ->
            // A TextureView: the default SurfaceView cannot be clipped to its place in a dialog.
            val view = PreviewView(c).apply { implementationMode = PreviewView.ImplementationMode.COMPATIBLE }
            val future = ProcessCameraProvider.getInstance(c)
            future.addListener({
                val p = future.get()
                provider = p
                val preview = Preview.Builder().build().also { it.surfaceProvider = view.surfaceProvider }
                val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).apply {
                    if (dense) {
                        val size = ResolutionStrategy(Size(1280, 960), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER)
                        setResolutionSelector(ResolutionSelector.Builder().setResolutionStrategy(size).build())
                    }
                }.build()
                analysis.setAnalyzer(executor) { image ->
                    try {
                        if (done) return@setAnalyzer
                        val plane = image.planes[0]
                        val buf = plane.buffer
                        val bytes = ByteArray(buf.remaining()).also { buf.get(it) }
                        val source = PlanarYUVLuminanceSource(bytes, plane.rowStride, image.height, 0, 0, image.width, image.height, false)
                        val text = runCatching { reader.decode(BinaryBitmap(HybridBinarizer(source)), hints).text }.getOrNull()
                        reader.reset()
                        if (text != null) {
                            // Decided on the analysis thread, so no read slips in after the last one.
                            done = onText(text)
                        }
                    } finally {
                        image.close()
                    }
                }
                p.unbindAll()
                p.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            }, ContextCompat.getMainExecutor(c))
            view
        },
        modifier = Modifier.fillMaxWidth().height(300.dp).clipToBounds(),
    )
}
