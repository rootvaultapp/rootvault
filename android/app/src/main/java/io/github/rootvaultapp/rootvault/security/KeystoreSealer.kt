package io.github.rootvaultapp.rootvault.security

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import io.github.rootvaultapp.rootvault.core.PlatformSealer
import io.github.rootvaultapp.rootvault.core.RvException
import io.github.rootvaultapp.rootvault.core.SealedBlob
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Binds the keystore file to this phone (design.md §14, format.md §8): a non-exportable
 * AES-256-GCM key in the Android Keystore (StrongBox when available) seals a random
 * secret under the authorization value derived from the unlock secret.
 */
class KeystoreSealer(private val context: Context) : PlatformSealer {
    private val alias = "rootvault-sealer-v1"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (strongBox) {
            try {
                return generate(true)
            } catch (_: StrongBoxUnavailableException) {
            }
        }
        return generate(false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(spec)
            generateKey()
        }
    }

    private fun aad(auth: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(auth)

    override fun seal(auth: ByteArray, secret: ByteArray): SealedBlob {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(aad(auth))
        val ct = cipher.doFinal(secret)
        return SealedBlob(cipher.iv + ct, alias.toByteArray())
    }

    override fun unseal(blob: SealedBlob, auth: ByteArray): ByteArray {
        val p = blob.privatePart
        if (p.size < 12 + 16) throw RvException.Other("sealed object too short")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, p, 0, 12))
        cipher.updateAAD(aad(auth))
        return try {
            cipher.doFinal(p, 12, p.size - 12)
        } catch (_: AEADBadTagException) {
            throw RvException.WrongPassword()
        }
    }
}
