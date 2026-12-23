package io.github.rootvaultapp.rootvault.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.userMessage
import io.github.rootvaultapp.rootvault.core.JoinRequest
import io.github.rootvaultapp.rootvault.core.PairingCode
import io.github.rootvaultapp.rootvault.core.QrScanner
import io.github.rootvaultapp.rootvault.core.RequestInfo
import io.github.rootvaultapp.rootvault.core.SigninFile
import io.github.rootvaultapp.rootvault.core.inspectRequest
import io.github.rootvaultapp.rootvault.security.PAIRING_FILE_LIMIT
import io.github.rootvaultapp.rootvault.security.STORE_FILE_LIMIT
import io.github.rootvaultapp.rootvault.security.readDocument
import io.github.rootvaultapp.rootvault.security.writeDocument
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import io.github.rootvaultapp.rootvault.core.storeLoginLabels
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** One QR code, drawn with one pixel per module and scaled up without blurring. */
@Composable
fun QrImage(text: String, modifier: Modifier = Modifier) {
    val bitmap = remember(text) {
        val m = QRCodeWriter().encode(
            text, BarcodeFormat.QR_CODE, 0, 0,
            mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L, EncodeHintType.MARGIN to 4),
        )
        val px = IntArray(m.width * m.height) { i -> if (m[i % m.width, i / m.width]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt() }
        Bitmap.createBitmap(px, m.width, m.height, Bitmap.Config.ARGB_8888).asImageBitmap()
    }
    Image(bitmap, "QR code", modifier.aspectRatio(1f).background(Color.White), filterQuality = FilterQuality.None)
}

/** An animated QR code: the frames in a loop (format.md §9). */
@Composable
fun AnimatedQr(frames: List<String>, modifier: Modifier = Modifier) {
    var i by remember(frames) { mutableIntStateOf(0) }
    LaunchedEffect(frames) {
        while (frames.size > 1) {
            delay(350)
            i = (i + 1) % frames.size
        }
    }
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        QrImage(frames[i], Modifier.fillMaxWidth())
        if (frames.size > 1) {
            Text("Part ${i + 1} of ${frames.size}, shown in a loop", style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** Scan an animated Rootvault QR code until every part was read; [onPayload] gets the joined bytes. */
@Composable
fun QrCollectDialog(title: String, text: String, onPayload: (ByteArray) -> Unit, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    var granted by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        granted = ok
        if (!ok) onDismiss()
    }
    LaunchedEffect(Unit) { if (!granted) ask.launch(Manifest.permission.CAMERA) }
    val scanner = remember { QrScanner() }
    var progress by remember { mutableStateOf("") }
    var problem by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                Text(text)
                if (granted) {
                    Box(Modifier.fillMaxWidth().height(320.dp).padding(top = 12.dp)) {
                        CameraQr { t ->
                            val main = ContextCompat.getMainExecutor(ctx)
                            try {
                                val payload = scanner.push(t)
                                val p = scanner.progress()
                                main.execute {
                                    problem = null
                                    progress = if (p.total > 1u) "Read ${p.seen} of ${p.total} parts" else ""
                                    if (payload != null) onPayload(payload)
                                }
                                payload != null
                            } catch (e: Exception) {
                                main.execute { problem = e.userMessage() }
                                false
                            }
                        }
                    }
                }
                if (progress.isNotEmpty()) Text(progress, Modifier.padding(top = 8.dp))
                problem?.let { Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 8.dp)) }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** The new device's waiting screen when it joins with QR codes or files. */
@Composable
fun FileJoinScreen(c: Controller, s: Screen.Joining) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var request by remember { mutableStateOf<JoinRequest?>(null) }
    var scanning by remember { mutableStateOf(false) }
    // The answer of a vault kept in a folder waits here while the user picks the folder.
    var answer by remember { mutableStateOf<ByteArray?>(null) }
    var folderHint by remember { mutableStateOf<String?>(null) }
    var signin by remember { mutableStateOf<ByteArray?>(null) }
    var signinHint by remember { mutableStateOf("") }
    var secondCode by remember { mutableStateOf<PairingCode?>(null) }
    LaunchedEffect(Unit) {
        try {
            request = c.joinRequest()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            c.error = e.userMessage()
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        val r = request ?: return@rememberLauncherForActivityResult
        if (uri != null) {
            scope.launch {
                try {
                    ctx.contentResolver.writeDocument(uri, r.bytes)
                    c.toast = "Request file saved."
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    c.error = "The request file could not be saved: ${e.message}"
                }
            }
        }
    }
    val pickFolder = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        val a = answer
        if (uri != null && a != null) {
            runCatching {
                ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            }
            folderHint = null
            c.finishQr(a, uri.toString()) { folderHint = it }
        }
    }
    val openSignin = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val b = ctx.contentResolver.readDocument(uri, STORE_FILE_LIMIT)
                signinHint = c.signinFileStore(b)
                signin = b
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    Page(c, "Join with QR codes") {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                "1. On a device that already uses the vault, open Devices and choose “Scan a new device's QR code”. " +
                    "Point it at this code until it has read every part.",
            )
            request?.let { AnimatedQr(it.frames, Modifier.fillMaxWidth()) }
            Text("2. Enter the master password there. It then shows an answer code.")
            Button(enabled = c.busy == null && request != null, onClick = { scanning = true }, modifier = Modifier.fillMaxWidth()) {
                Text(c.busy ?: "3. Scan the answer")
            }
            folderHint?.let { where ->
                Text("The vault is kept in a folder ($where). Choose that folder on this phone, as a sync app keeps it here.")
                OutlinedButton(onClick = { pickFolder.launch(null) }, modifier = Modifier.fillMaxWidth()) { Text("Choose the vault folder") }
            }
            HorizontalDivider(Modifier.padding(vertical = 8.dp))
            Text("No camera? Use files instead", style = MaterialTheme.typography.titleSmall)
            Text(
                "Send the request file to the other device. There, choose “Approve a request file”: it makes a sign-in file. " +
                    "Bring that file back here and open it.",
                style = MaterialTheme.typography.bodyMedium,
            )
            OutlinedButton(enabled = request != null, onClick = {
                val r = request ?: return@OutlinedButton
                runCatching { shareBytes(ctx, "rootvault-new-device.txt", "text/plain", r.bytes, "Send the request file") }
                    .onFailure { c.error = "The request file could not be shared: ${it.message}" }
            }, modifier = Modifier.fillMaxWidth()) { Text("Share the request file…") }
            OutlinedButton(enabled = request != null, onClick = { save.launch("rootvault-new-device.txt") }, modifier = Modifier.fillMaxWidth()) {
                Text("Save the request file…")
            }
            OutlinedButton(enabled = c.busy == null, onClick = { openSignin.launch(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) {
                Text("Open the sign-in file…")
            }
            request?.let {
                Text("With files, both devices show these symbols. Check they match:", style = MaterialTheme.typography.bodySmall)
                PairingCodeView(c, it.code, 28.sp)
            }
            TextButton(onClick = { c.cancelJoin() }, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
        }
    }
    if (scanning) {
        QrCollectDialog(
            "Scan the answer",
            "Point the camera at the code the other device shows after you entered the master password.",
            onPayload = { p ->
                scanning = false
                answer = p
                c.finishQr(p, null) { folderHint = it }
            },
            onDismiss = { scanning = false },
        )
    }
    signin?.let { bytes ->
        SigninStoreDialog(signinHint, onDismiss = { signin = null }) { location, user, secret ->
            c.openSigninFile(bytes, location, user, secret) { k ->
                signin = null
                secondCode = k
            }
        }
    }
    secondCode?.let { k ->
        AlertDialog(
            onDismissRequest = { secondCode = null },
            title = { Text("Compare the symbols") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("The other device shows symbols after it made the sign-in file. Join only if they are exactly these:")
                    PairingCodeView(c, k, 32.sp)
                }
            },
            confirmButton = { TextButton(onClick = { secondCode = null; c.confirmSignin() }) { Text("They match, join") } },
            dismissButton = { TextButton(onClick = { secondCode = null }) { Text("Cancel") } },
        )
    }
}

/**
 * Where the vault is stored, for a sign-in file: the file names the store but carries no
 * login, and a folder path of the other device is no use on this phone.
 */
@Composable
private fun SigninStoreDialog(hint: String, onDismiss: () -> Unit, onDone: (String, String, String) -> Unit) {
    val ctx = LocalContext.current
    val remote = hint.contains("://") && !hint.startsWith("content://")
    var location by remember { mutableStateOf(if (remote) hint else "") }
    var user by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            runCatching {
                ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            }
            onDone(uri.toString(), "", "")
        }
    }
    val labels = runCatching { storeLoginLabels(location) }.getOrNull()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Where is the vault stored?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (remote) {
                    Text("The sign-in file names this store. Enter its login; Rootvault never puts logins in the file.")
                    OutlinedTextField(location, { location = it }, label = { Text("Address") }, singleLine = true)
                    if (labels != null) {
                        OutlinedTextField(user, { user = it }, label = { Text(labels.user) }, singleLine = true)
                        OutlinedTextField(
                            secret, { secret = it }, label = { Text(labels.secret) }, singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                        )
                    }
                } else {
                    Text("The vault is kept in a folder. Choose that folder on this phone, as a sync app keeps it here.")
                }
                OutlinedButton(onClick = { pick.launch(null) }) { Text("Choose the vault folder") }
            }
        },
        confirmButton = {
            if (remote) TextButton(enabled = location.isNotBlank(), onClick = { onDone(location.trim(), user, secret) }) { Text("Continue") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** The old device's side: approve a new device by its QR code or its request file (Devices screen). */
@Composable
fun ApproveNewDevice(c: Controller) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var scanning by remember { mutableStateOf(false) }
    // The request read from a QR code (qr = true) or a file, with who sent it.
    var pending by remember { mutableStateOf<Triple<ByteArray, RequestInfo, Boolean>?>(null) }
    var compared by remember { mutableStateOf(false) }
    var answer by remember { mutableStateOf<List<String>?>(null) }
    var signin by remember { mutableStateOf<SigninFile?>(null) }
    fun read(qr: Boolean, load: suspend () -> ByteArray) {
        scope.launch {
            try {
                val bytes = load()
                val info = withContext(Dispatchers.IO) { inspectRequest(bytes) }
                pending = Triple(bytes, info, qr)
                compared = qr
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) read(false) { ctx.contentResolver.readDocument(uri, PAIRING_FILE_LIMIT) }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        val f = signin ?: return@rememberLauncherForActivityResult
        if (uri != null) {
            scope.launch {
                try {
                    ctx.contentResolver.writeDocument(uri, f.bytes)
                    c.toast = "Sign-in file saved."
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    c.error = "The sign-in file could not be saved: ${e.message}"
                }
            }
        }
    }
    Text("Add a device", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(16.dp))
    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            "On the new device choose “Join your vault”, then “With QR codes or a file”.",
            style = MaterialTheme.typography.bodyMedium,
        )
        Button(enabled = c.busy == null && c.view?.readOnly == false, onClick = { scanning = true }, modifier = Modifier.fillMaxWidth()) {
            Text("Scan a new device's QR code")
        }
        OutlinedButton(enabled = c.busy == null && c.view?.readOnly == false, onClick = { open.launch(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) {
            Text("Approve a request file…")
        }
    }
    if (scanning) {
        QrCollectDialog(
            "Scan the new device",
            "Point the camera at the code the new device shows, until every part was read.",
            onPayload = { scanning = false; read(true) { it } },
            onDismiss = { scanning = false },
        )
    }
    pending?.let { (bytes, info, qr) ->
        if (!compared) {
            AlertDialog(
                onDismissRequest = { pending = null },
                title = { Text("\"${info.name}\" asks to join") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Approve only if the new device shows exactly these symbols:")
                        PairingCodeView(c, info.code, 32.sp)
                    }
                },
                confirmButton = { TextButton(onClick = { compared = true }) { Text("They match") } },
                dismissButton = { TextButton(onClick = { pending = null }) { Text("Cancel") } },
            )
        } else {
            MasterDialog(
                title = "Let \"${info.name}\" in?",
                text = "It will be able to read and change everything in this vault.",
                action = "Approve",
                onDismiss = { pending = null },
            ) { pw ->
                pending = null
                if (qr) c.approveRequestQr(bytes, pw) { answer = it } else c.approveRequestFile(bytes, pw) { signin = it }
            }
        }
    }
    answer?.let { frames ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text("Let the new device scan this") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("On the new device tap “Scan the answer” and point it at this code. It contains the vault's storage login, so show it only to your new device.")
                    AnimatedQr(frames, Modifier.fillMaxWidth())
                }
            },
            confirmButton = { TextButton(onClick = { answer = null }) { Text("Done") } },
        )
    }
    signin?.let { f ->
        AlertDialog(
            onDismissRequest = {},
            title = { Text("Sign-in file ready") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Bring the sign-in file to the new device and open it there. It must show exactly these symbols:")
                    PairingCodeView(c, f.code, 32.sp)
                    OutlinedButton(onClick = {
                        runCatching { shareBytes(ctx, "rootvault-signin.txt", "text/plain", f.bytes, "Send the sign-in file") }
                            .onFailure { c.error = "The sign-in file could not be shared: ${it.message}" }
                    }) { Text("Share the sign-in file…") }
                    OutlinedButton(onClick = { save.launch("rootvault-signin.txt") }) { Text("Save the sign-in file…") }
                }
            },
            confirmButton = { TextButton(onClick = { signin = null; clearShared(ctx) }) { Text("Done") } },
        )
    }
}
