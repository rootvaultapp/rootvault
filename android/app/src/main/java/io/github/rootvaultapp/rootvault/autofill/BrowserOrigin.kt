package io.github.rootvaultapp.rootvault.autofill

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.Signature

/**
 * AssistStructure web origins are supplied by the app. Recognize firmware browsers
 * and Chrome signed by Google; other web forms stay available for manual selection.
 */
internal fun Context.verifiedOrigin(form: LoginForm): String? {
    val origin = form.webOrigin ?: return null
    if (form.packageName !in browserPackages) return null
    val trusted = runCatching {
        val flags = packageManager.getApplicationInfo(form.packageName, 0).flags
        flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0 ||
            form.packageName == "com.android.chrome" && packageManager.hasSigningCertificate(
                form.packageName, Signature(GOOGLE_RELEASE_SHA256).toByteArray(), PackageManager.CERT_INPUT_SHA256,
            )
    }.getOrDefault(false)
    return origin.takeIf { trusted }
}

private val browserPackages = setOf("com.android.chrome", "com.android.browser", "com.sec.android.app.sbrowser")
private const val GOOGLE_RELEASE_SHA256 = "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"
