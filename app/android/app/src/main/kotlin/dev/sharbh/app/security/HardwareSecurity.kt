package dev.sharbh.app.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.GeneralSecurityException
import java.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Hardware-backed Android Keystore / StrongBox P-256 and `BiometricPrompt` guard. */
object HardwareSecurity {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val DEVICE_KEY_ALIAS = "dev.sharbh.app.device.p256"
    private const val TOKEN_KEY_ALIAS = "dev.sharbh.app.token.aes"
    private const val MAX_PUSH_BOX_BYTES = 2_600
    private const val GCM_IV_BYTES = 12
    private const val GCM_TAG_BYTES = 16

    /** Signs a pairing challenge with a StrongBox-backed P-256 key (TEE fallback). */
    fun signChallenge(challenge: ByteArray): ByteArray {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = (ks.getEntry(DEVICE_KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry)
            ?: generateDeviceKey()
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(challenge)
        return sig.sign()
    }

    private fun requireApprovalField(name: String, value: String) {
        require(value.isNotEmpty() && !value.contains('|') && value.none { it.isISOControl() }) {
            "Invalid approval $name"
        }
    }

    /** Returns the canonical approval bytes expected by `srx-relay` and `srxd`. */
    fun canonicalApprovalPayload(
        approvalId: String,
        allow: Boolean,
        deviceId: String,
        nonce: String,
    ): ByteArray {
        requireApprovalField("approvalId", approvalId)
        requireApprovalField("deviceId", deviceId)
        requireApprovalField("nonce", nonce)
        return "srx-approve-v1|$approvalId|$allow|$deviceId|$nonce".toByteArray(Charsets.UTF_8)
    }

    /** Exports the uncompressed 65-byte SEC1 P-256 device public key as lowercase hex. */
    fun publicKeyHex(): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = (ks.getEntry(DEVICE_KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry)
            ?: generateDeviceKey()
        val ecKey = entry.certificate.publicKey as ECPublicKey
        val x = ecKey.w.affineX.toByteArray().let { fixed32(it) }
        val y = ecKey.w.affineY.toByteArray().let { fixed32(it) }
        val sec1 = ByteArray(65)
        sec1[0] = 0x04
        System.arraycopy(x, 0, sec1, 1, 32)
        System.arraycopy(y, 0, sec1, 33, 32)
        return sec1.joinToString("") { "%02x".format(it) }
    }

    private fun fixed32(raw: ByteArray): ByteArray {
        val out = ByteArray(32)
        val srcStart = maxOf(0, raw.size - 32)
        val len = minOf(raw.size, 32)
        System.arraycopy(raw, srcStart, out, 32 - len, len)
        return out
    }

    /** Encrypts a gateway bearer token using a hardware-protected AES-GCM Keystore key. */
    fun encryptToken(plaintext: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateTokenKey())
        val plainBytes = plaintext.toByteArray(Charsets.UTF_8)
        return try {
            val ct = cipher.doFinal(plainBytes)
            val encoder = Base64.getEncoder()
            val ivB64 = encoder.encodeToString(cipher.iv)
            val ctB64 = encoder.encodeToString(ct)
            "$ivB64:$ctB64"
        } finally {
            plainBytes.fill(0)
        }
    }

    /** Decrypts a token sealed by [encryptToken], failing closed with `null` on malformed input. */
    fun decryptToken(sealed: String): String? {
        val parts = sealed.split(':')
        if (parts.size != 2 || parts[0].isEmpty() || parts[1].isEmpty()) return null
        val decoder = Base64.getDecoder()
        val iv = try {
            decoder.decode(parts[0])
        } catch (_: IllegalArgumentException) {
            return null
        }
        val ct = try {
            decoder.decode(parts[1])
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (iv.size != GCM_IV_BYTES || ct.size < GCM_TAG_BYTES) return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateTokenKey(), GCMParameterSpec(128, iv))
            val plainBytes = cipher.doFinal(ct)
            try {
                String(plainBytes, Charsets.UTF_8)
            } finally {
                plainBytes.fill(0)
            }
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /** Prompts the user for biometric confirmation before `Non-Reversible` approvals. */
    fun promptBiometric(
        activity: FragmentActivity,
        title: String = "Approve Sharbh Action",
        subtitle: String = "Verify identity to authorize protected action",
        onResult: (Boolean, String?) -> Unit,
    ) {
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG
        val manager = BiometricManager.from(activity)
        if (manager.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            onResult(false, "Biometric authentication unavailable")
            return
        }
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onResult(true, null)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onResult(false, errString.toString())
                }

                override fun onAuthenticationFailed() {
                    onResult(false, "Biometric check failed")
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(authenticators)
            .build()
        prompt.authenticate(info)
    }

    /** Validates an FCM encrypted push box ceiling without persisting payload bytes. */
    fun summarizePushBox(payload: ByteArray): String {
        return if (payload.isNotEmpty() && payload.size <= MAX_PUSH_BOX_BYTES) {
            "Protected Sharbh action awaiting review"
        } else {
            "Sharbh update available"
        }
    }

    private fun generateDeviceKey(): KeyStore.PrivateKeyEntry {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            DEVICE_KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { builder.setIsStrongBoxBacked(true) }
        }
        try {
            kpg.initialize(builder.build())
            kpg.generateKeyPair()
        } catch (_: Exception) {
            // Fall back to TEE-backed key when StrongBox chip is unavailable.
            val teeBuilder = KeyGenParameterSpec.Builder(
                DEVICE_KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
            kpg.initialize(teeBuilder.build())
            kpg.generateKeyPair()
        }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getEntry(DEVICE_KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
    }

    private fun getOrCreateTokenKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(TOKEN_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(
                TOKEN_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }
}
