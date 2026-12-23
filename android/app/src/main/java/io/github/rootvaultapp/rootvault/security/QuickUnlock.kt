package io.github.rootvaultapp.rootvault.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Biometric quick unlock (design.md §14). Stores the Argon2id output of the unlock secret
 * (never the secret) encrypted with an Android Keystore key that needs a strong biometric
 * for every use and is invalidated when a new fingerprint or face is enrolled.
 */
class QuickUnlock(private val context: Context) {
    private val alias = "rootvault-biometric-v1"
    private val file = File(context.noBackupFilesDir, "quick-unlock.bin")
    private val prefs = context.getSharedPreferences("quick-unlock", Context.MODE_PRIVATE)

    companion object {
        const val DEFAULT_PASSWORD_DAYS = 30
        const val NEVER = 0
    }

    sealed interface Result {
        data class Key(val key: ByteArray) : Result
        /** The user cancelled or chose the password. */
        data object Cancelled : Result
        /** The biometric key is gone (new enrollment) or broken: set it up again. */
        data object Invalidated : Result
        data class Failed(val message: String) : Result
    }

    /** Whether the phone has strong biometrics enrolled. */
    fun available(): Boolean =
        BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun isEnrolled(): Boolean = file.exists()

    /**
     * Days between password prompts instead of the fingerprint (Settings), so the user keeps
     * the password in mind; [NEVER] turns the prompt off. Per phone.
     */
    var passwordDays: Int
        get() = prefs.getInt("password_days", DEFAULT_PASSWORD_DAYS)
        set(v) = prefs.edit().putInt("password_days", v).apply()

    fun passwordDue(): Boolean {
        val days = passwordDays
        if (days == NEVER) return false
        val last = prefs.getLong("last_password_unlock", 0)
        // Days are an Int, so the product fits a Long.
        return System.currentTimeMillis() - last > days.toLong() * 24 * 3600 * 1000
    }

    fun notePasswordUnlock() {
        prefs.edit().putLong("last_password_unlock", System.currentTimeMillis()).apply()
    }

    /** Whether the user declined quick unlock (asked again only from the settings). */
    var declined: Boolean
        get() = prefs.getBoolean("declined", false)
        set(v) = prefs.edit().putBoolean("declined", v).apply()

    fun disable() {
        file.delete()
        runCatching {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        }
    }

    private fun key(create: Boolean): SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        if (!create) return null
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(spec)
            generateKey()
        }
    }

    /** Ask for the fingerprint and store [pinKey]. Returns null on success, else why not. */
    suspend fun enroll(activity: FragmentActivity, pinKey: ByteArray): String? {
        disable()
        val cipher = try {
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key(create = true)) }
        } catch (e: Exception) {
            return e.message ?: "cannot create the fingerprint key"
        }
        return when (val r = prompt(activity, cipher, "Turn on fingerprint unlock", "Confirm with your fingerprint")) {
            is PromptResult.Ok -> {
                val ct = r.cipher.doFinal(pinKey)
                file.writeBytes(r.cipher.iv + ct)
                declined = false
                null
            }
            PromptResult.Cancelled -> "cancelled"
            is PromptResult.Error -> r.message
        }
    }

    /** Ask for the fingerprint and return the stored key. */
    suspend fun unlock(activity: FragmentActivity): Result {
        val blob = runCatching { file.readBytes() }.getOrNull() ?: return Result.Invalidated
        if (blob.size < 12 + 16) {
            disable()
            return Result.Invalidated
        }
        val cipher = try {
            val k = key(create = false) ?: run { disable(); return Result.Invalidated }
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, blob, 0, 12)) }
        } catch (_: KeyPermanentlyInvalidatedException) {
            disable()
            return Result.Invalidated
        } catch (e: Exception) {
            return Result.Failed(e.message ?: "fingerprint key unavailable")
        }
        return when (val r = prompt(activity, cipher, "Unlock Rootvault", "Use your fingerprint")) {
            is PromptResult.Ok -> try {
                Result.Key(r.cipher.doFinal(blob, 12, blob.size - 12))
            } catch (e: Exception) {
                disable()
                Result.Invalidated
            }
            PromptResult.Cancelled -> Result.Cancelled
            is PromptResult.Error -> Result.Failed(r.message)
        }
    }

    private sealed interface PromptResult {
        data class Ok(val cipher: Cipher) : PromptResult
        data object Cancelled : PromptResult
        data class Error(val message: String) : PromptResult
    }

    private suspend fun prompt(activity: FragmentActivity, cipher: Cipher, title: String, subtitle: String): PromptResult =
        suspendCancellableCoroutine { cont ->
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val c = result.cryptoObject?.cipher
                    if (cont.isActive) cont.resume(if (c != null) PromptResult.Ok(c) else PromptResult.Error("no cipher"))
                }

                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    if (!cont.isActive) return
                    val cancelled = code == BiometricPrompt.ERROR_NEGATIVE_BUTTON || code == BiometricPrompt.ERROR_USER_CANCELED ||
                        code == BiometricPrompt.ERROR_CANCELED
                    cont.resume(if (cancelled) PromptResult.Cancelled else PromptResult.Error(msg.toString()))
                }
            }
            val p = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText("Use password")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .build()
            p.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            cont.invokeOnCancellation { p.cancelAuthentication() }
        }
}
