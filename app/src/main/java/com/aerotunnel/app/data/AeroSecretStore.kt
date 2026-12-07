package com.aerotunnel.app.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.UnrecoverableKeyException
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class SecretStorageException(
    message: String,
    cause: Throwable? = null
) : IllegalStateException(message, cause)

internal interface SecretKeyProvider {
    fun getOrCreateKey(): SecretKey
    fun resetKey()
}

internal object AeroSecretStore {

    private const val TAG = "AeroSecretStore"
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "aerotunnel_prefs_aes256_v1"
    private const val ENC_PREFIX = "ENC_KS_V1:"
    private const val GCM_IV_LEN = 12
    private const val GCM_TAG_BITS = 128

    @Volatile
    internal var keyProviderOverride: SecretKeyProvider? = null

    val decryptionFailureCount = AtomicLong(0L)

    private object AndroidKeyStoreProvider : SecretKeyProvider {
        @Synchronized
        override fun getOrCreateKey(): SecretKey {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (existing != null) return existing

            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            generator.init(spec)
            return generator.generateKey()
        }

        @Synchronized
        override fun resetKey() {
            runCatching {
                val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
                if (ks.containsAlias(KEY_ALIAS)) {
                    ks.deleteEntry(KEY_ALIAS)
                }
            }
        }
    }

    private fun activeProvider(): SecretKeyProvider = keyProviderOverride ?: AndroidKeyStoreProvider

    fun isEncrypted(value: String): Boolean = value.startsWith(ENC_PREFIX)

    private fun encryptWithKey(plain: String, key: SecretKey): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        require(iv != null && iv.size == GCM_IV_LEN) { "Unexpected Keystore GCM IV length" }
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(ct, 0, combined, iv.size, ct.size)
        return ENC_PREFIX + Base64.getEncoder().encodeToString(combined)
    }

    fun encrypt(plain: String): String {
        if (plain.isEmpty()) return ""
        if (plain.startsWith(ENC_PREFIX)) return plain
        val provider = activeProvider()
        return try {
            encryptWithKey(plain, provider.getOrCreateKey())
        } catch (firstErr: Throwable) {
            val canRetryAfterReset = firstErr is InvalidKeyException ||
                firstErr is UnrecoverableKeyException ||
                firstErr is KeyStoreException ||
                firstErr is IllegalStateException
            if (canRetryAfterReset) {
                runCatching { provider.resetKey() }
                try {
                    return encryptWithKey(plain, provider.getOrCreateKey())
                } catch (retryErr: Throwable) {
                    runCatching { Log.e(TAG, "Keystore encrypt failed after reset: ${retryErr.message}") }
                    throw SecretStorageException("No se pudo cifrar secreto con AndroidKeyStore", retryErr)
                }
            }
            runCatching { Log.e(TAG, "Keystore encrypt failed: ${firstErr.message}") }
            throw SecretStorageException("No se pudo cifrar secreto con AndroidKeyStore", firstErr)
        }
    }

    fun decrypt(stored: String): String {
        if (stored.isEmpty()) return ""
        if (!stored.startsWith(ENC_PREFIX)) return stored
        return runCatching {
            val payload = stored.removePrefix(ENC_PREFIX).trim()
            val combined = Base64.getDecoder().decode(payload)
            require(combined.size > GCM_IV_LEN) { "Invalid encrypted secret payload" }
            val iv = combined.copyOfRange(0, GCM_IV_LEN)
            val ct = combined.copyOfRange(GCM_IV_LEN, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, activeProvider().getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        }.onFailure { err ->
            decryptionFailureCount.incrementAndGet()
            runCatching { Log.w(TAG, "Keystore decrypt failed: ${err.message}") }
        }.getOrDefault("")
    }
}
