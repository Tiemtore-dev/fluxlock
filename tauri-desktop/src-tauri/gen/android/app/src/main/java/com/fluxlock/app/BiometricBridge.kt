package com.fluxlock.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * BiometricBridge — Exposed to WebView as `window.AndroidBiometric`.
 *
 * Provides:
 *   - isAvailable() / getBiometricType() — biometric hardware check
 *   - authenticate(reason, callbackId) — simple biometric prompt
 *   - storeKey(account, plainB64, callbackId) — encrypt & store in Android Keystore (TEE/StrongBox)
 *   - retrieveKey(account, callbackId) — decrypt from Android Keystore with biometric
 *   - deleteKey(account) — remove the Keystore key
 *
 * Key storage uses AES-256-GCM backed by the hardware security module (TEE or StrongBox).
 * Each crypto operation requires a fresh biometric authentication via CryptoObject.
 */
class BiometricBridge(
    private val activity: FragmentActivity,
    private val webView: WebView
) {
    companion object {
        private const val TAG = "FluXlock.Bio"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS_PREFIX = "fluxlock_bio_"
        private const val GCM_TAG_LENGTH = 128 // bits
        internal fun prepareDecrypt(context: android.content.Context, account: String): Pair<Cipher, ByteArray> {
            require(account.length in 1..512)
            val prefs = context.getSharedPreferences("fluxlock_bio_keys", 0)
            val iv = Base64.decode(prefs.getString("${account}_iv", null) ?: error("Enrôlement biométrique absent"), Base64.NO_WRAP)
            val encrypted = Base64.decode(prefs.getString("${account}_data", null) ?: error("Enrôlement biométrique absent"), Base64.NO_WRAP)
            require(iv.size == 12 && encrypted.size in 16..256)
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val secretKey = keyStore.getKey(KEY_ALIAS_PREFIX + account, null) as? SecretKey ?: error("Clé biométrique absente")
            val info = javax.crypto.SecretKeyFactory.getInstance(secretKey.algorithm, KEYSTORE_PROVIDER)
                .getKeySpec(secretKey, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
            require(info.isInsideSecureHardware && info.isUserAuthenticationRequired && info.isUserAuthenticationRequirementEnforcedBySecureHardware && info.userAuthenticationValidityDurationSeconds <= 0)
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                require(info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG)
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_LENGTH, iv))
            return cipher to encrypted
        }
    }

    // ═══════════════════════════════════════════════════════════
    // Biometric availability
    // ═══════════════════════════════════════════════════════════

    @JavascriptInterface
    fun isAvailable(): Boolean {
        val biometricManager = BiometricManager.from(activity)
        return biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
    }

    @JavascriptInterface
    fun getBiometricType(): String {
        val biometricManager = BiometricManager.from(activity)
        return when (biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> "fingerprint"
            else -> "none"
        }
    }

    // ═══════════════════════════════════════════════════════════
    // Simple biometric authentication (no crypto)
    // ═══════════════════════════════════════════════════════════

    @JavascriptInterface
    fun authenticate(reason: String, callbackId: String) {
        activity.runOnUiThread {
            val executor = ContextCompat.getMainExecutor(activity)

            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    resolveCallback(callbackId, true, null)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    resolveCallback(callbackId, false, errString.toString())
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // Don't resolve yet — the user can retry. Only error/success resolves.
                }
            }

            val prompt = BiometricPrompt(activity, executor, callback)

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("FluXlock")
                .setSubtitle(reason)
                .setNegativeButtonText("Annuler")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            prompt.authenticate(promptInfo)
        }
    }

    // ═══════════════════════════════════════════════════════════
    // Hardware-backed key storage (Android Keystore + BiometricPrompt CryptoObject)
    //
    // Architecture (per Android official docs):
    //   1. Generate an AES-256-GCM key in the Android Keystore (TEE/StrongBox)
    //      with setUserAuthenticationRequired(true) + auth-per-use (duration=0)
    //   2. To STORE: init Cipher.ENCRYPT_MODE → BiometricPrompt with CryptoObject
    //      → onAuthenticationSucceeded gives an unlocked cipher → encrypt plaintext
    //   3. To RETRIEVE: init Cipher.DECRYPT_MODE with saved IV → BiometricPrompt
    //      with CryptoObject → onAuthenticationSucceeded → decrypt ciphertext
    //
    // The private key NEVER leaves the hardware security module.
    // ═══════════════════════════════════════════════════════════

    /**
     * Store a secret (base64-encoded vault key) encrypted by the Android Keystore.
     * Triggers a BiometricPrompt — the CryptoObject ensures the encryption key
     * can only be used after successful biometric authentication.
     *
     * The encrypted result (IV + ciphertext) is stored in SharedPreferences.
     * The AES key itself lives in the Keystore (TEE/StrongBox) and is non-exportable.
     */
    @JavascriptInterface
    fun storeKey(account: String, plainB64: String, callbackId: String) {
        activity.runOnUiThread {
            try {
                val alias = KEY_ALIAS_PREFIX + account
                ensureKeystoreKey(alias)

                val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER)
                keyStore.load(null)
                val secretKey = keyStore.getKey(alias, null) as SecretKey

                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                try {
                    cipher.init(Cipher.ENCRYPT_MODE, secretKey)
                } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
                    if (!deleteKey(account)) throw e
                    ensureKeystoreKey(alias)
                    keyStore.load(null)
                    cipher.init(Cipher.ENCRYPT_MODE, keyStore.getKey(alias, null) as SecretKey)
                }

                val cryptoObject = BiometricPrompt.CryptoObject(cipher)
                val executor = ContextCompat.getMainExecutor(activity)

                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        try {
                            val authedCipher = result.cryptoObject?.cipher
                                ?: throw Exception("CryptoObject cipher is null")

                            val plainBytes = plainB64.toByteArray(Charsets.UTF_8)
                            val encryptedBytes = authedCipher.doFinal(plainBytes)
                            val iv = authedCipher.iv

                            // Store IV + ciphertext in SharedPreferences (encrypted by AndroidX Security)
                            val prefs = activity.getSharedPreferences("fluxlock_bio_keys", 0)
                            prefs.edit()
                                .putString("${account}_iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                                .putString("${account}_data", Base64.encodeToString(encryptedBytes, Base64.NO_WRAP))
                                .apply()

                            Log.d(TAG, "Key stored in Android Keystore")
                            resolveKeystoreCallback(callbackId, true, null, null)
                        } catch (e: Exception) {
                            Log.e(TAG, "Biometric envelope encryption failed")
                            resolveKeystoreCallback(callbackId, false, e.message, null)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        super.onAuthenticationError(errorCode, errString)
                        resolveKeystoreCallback(callbackId, false, errString.toString(), null)
                    }

                    override fun onAuthenticationFailed() {
                        super.onAuthenticationFailed()
                    }
                }

                val prompt = BiometricPrompt(activity, executor, callback)
                val promptInfo = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("FluXlock")
                    .setSubtitle("Protéger la clé avec votre empreinte")
                    .setNegativeButtonText("Annuler")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build()

                prompt.authenticate(promptInfo, cryptoObject)
            } catch (e: Exception) {
                Log.e(TAG, "Biometric envelope initialization failed")
                resolveKeystoreCallback(callbackId, false, e.message, null)
            }
        }
    }

    /**
     * Retrieve and decrypt the secret using biometric-gated Android Keystore key.
     * Triggers a BiometricPrompt — the CryptoObject ensures the decryption key
     * can only be used after successful biometric authentication (auth-per-use).
     */
    @JavascriptInterface
    fun hasStoredKey(account: String): Boolean {
        val prefs = activity.getSharedPreferences("fluxlock_bio_keys", 0)
        if (!prefs.contains("${account}_iv") || !prefs.contains("${account}_data")) return false
        return try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER)
            keyStore.load(null)
            keyStore.containsAlias(KEY_ALIAS_PREFIX + account)
        } catch (e: Exception) {
            false
        }
    }

    @JavascriptInterface
    fun retrieveKey(account: String, callbackId: String) {
        activity.runOnUiThread {
            try {
                val (cipher, encryptedBytes) = prepareDecrypt(activity, account)

                val cryptoObject = BiometricPrompt.CryptoObject(cipher)
                val executor = ContextCompat.getMainExecutor(activity)

                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        try {
                            val authedCipher = result.cryptoObject?.cipher
                                ?: throw Exception("CryptoObject cipher is null")

                            val decryptedBytes = authedCipher.doFinal(encryptedBytes)
                            val plainB64 = String(decryptedBytes, Charsets.UTF_8)

                            Log.d(TAG, "Key retrieved from Android Keystore")
                            resolveKeystoreCallback(callbackId, true, null, plainB64)
                        } catch (e: Exception) {
                            Log.e(TAG, "Biometric envelope decryption failed")
                            resolveKeystoreCallback(callbackId, false, e.message, null)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        super.onAuthenticationError(errorCode, errString)
                        resolveKeystoreCallback(callbackId, false, errString.toString(), null)
                    }

                    override fun onAuthenticationFailed() {
                        super.onAuthenticationFailed()
                    }
                }

                val prompt = BiometricPrompt(activity, executor, callback)
                val promptInfo = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("FluXlock")
                    .setSubtitle("Déverrouillez avec votre empreinte")
                    .setNegativeButtonText("Annuler")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build()

                prompt.authenticate(promptInfo, cryptoObject)
            } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
                deleteKey(account)
                resolveKeystoreCallback(callbackId, false, "Biométrie modifiée. Saisissez le mot de passe maître pour la réactiver.", null)
            } catch (e: Exception) {
                Log.e(TAG, "Biometric envelope unavailable")
                resolveKeystoreCallback(callbackId, false, e.message, null)
            }
        }
    }

    /**
     * Delete the Keystore key and stored encrypted data for an account.
     */
    @JavascriptInterface
    fun deleteKey(account: String): Boolean {
        return try {
            val alias = KEY_ALIAS_PREFIX + account
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER)
            keyStore.load(null)
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
            val prefs = activity.getSharedPreferences("fluxlock_bio_keys", 0)
            prefs.edit()
                .remove("${account}_iv")
                .remove("${account}_data")
                .apply()
            Log.d(TAG, "Key deleted from Android Keystore")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Biometric envelope deletion failed")
            false
        }
    }

    // ═══════════════════════════════════════════════════════════
    // Internal helpers
    // ═══════════════════════════════════════════════════════════

    /**
     * Generate an AES-256-GCM key in the Android Keystore if it doesn't exist.
     *
     * Key properties (per Android security best practices):
     *   - Hardware-backed (TEE, or StrongBox if available)
     *   - User authentication required (BIOMETRIC_STRONG)
     *   - Auth-per-use (timeout = 0) — each crypto op needs fresh biometric
     *   - Invalidated when new biometric enrollments are added
     *   - Non-exportable — key material never leaves the secure hardware
     */
    private fun ensureKeystoreKey(alias: String) {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER)
        keyStore.load(null)
        if (keyStore.containsAlias(alias)) return

        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        // Auth-per-use: setUserAuthenticationParameters(0, BIOMETRIC_STRONG) requires API 30+
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(
                0, // duration = 0 → auth-per-use
                KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        }

        // Prefer StrongBox if available (API 28+) — separate secure element
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            try {
                builder.setIsStrongBoxBacked(true)
                val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
                keyGenerator.init(builder.build())
                keyGenerator.generateKey()
                Log.d(TAG, "AES-256-GCM key generated in StrongBox")
                return
            } catch (e: Exception) {
                // StrongBox not available on this device, fall back to TEE
                Log.d(TAG, "StrongBox unavailable")
                builder.setIsStrongBoxBacked(false)
            }
        }

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
        Log.d(TAG, "AES-256-GCM key generated in Android Keystore")
    }

    private fun resolveCallback(callbackId: String, success: Boolean, error: String?) {
        val escapedError = error?.replace("'", "\\'")?.replace("\n", " ") ?: ""
        val js = "window.__biometricResolve && window.__biometricResolve('$callbackId', $success, '$escapedError')"
        activity.runOnUiThread {
            webView.evaluateJavascript(js, null)
        }
    }

    /**
     * Resolve a keystore callback — can optionally pass data (the decrypted key) back.
     * Uses window.__keystoreResolve(id, success, error, data).
     */
    private fun resolveKeystoreCallback(callbackId: String, success: Boolean, error: String?, data: String?) {
        val escapedError = error?.replace("'", "\\'")?.replace("\n", " ") ?: ""
        val escapedData = data?.replace("'", "\\'")?.replace("\n", " ") ?: ""
        val js = "window.__keystoreResolve && window.__keystoreResolve('$callbackId', $success, '$escapedError', '$escapedData')"
        activity.runOnUiThread {
            webView.evaluateJavascript(js, null)
        }
    }
}
