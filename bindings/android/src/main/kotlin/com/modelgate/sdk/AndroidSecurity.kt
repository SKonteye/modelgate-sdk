package com.modelgate.sdk

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Production Android Keystore-backed StateStore using EncryptedSharedPreferences (AES256-GCM).
 */
class EncryptedPrefsStateStore(
    context: Context,
    fileName: String = "modelgate_secure_state"
) : StateStore {
    private val prefs: SharedPreferences

    init {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        prefs = EncryptedSharedPreferences.create(
            context,
            fileName,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    override fun read(key: String): ByteArray? {
        val encoded = prefs.getString(key, null) ?: return null
        return Base64.decode(encoded, Base64.NO_WRAP)
    }

    override fun write(key: String, data: ByteArray): Boolean {
        val encoded = Base64.encodeToString(data, Base64.NO_WRAP)
        return prefs.edit().putString(key, encoded).commit()
    }
}

/**
 * Generates and persists a random 32-byte per-install `state_mac_secret` in Android Keystore-backed storage.
 */
object AndroidKeystoreSecretProvider {
    private const val SECRET_KEY = "state_mac_secret"

    fun getOrCreateStateMacSecret(context: Context): String {
        val store = EncryptedPrefsStateStore(context, "modelgate_secure_secrets")
        store.read(SECRET_KEY)?.let { existing ->
            val str = String(existing, Charsets.UTF_8)
            if (str.isNotEmpty()) return str
        }
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        val secret = Base64.encodeToString(bytes, Base64.NO_WRAP)
        check(store.write(SECRET_KEY, secret.toByteArray(Charsets.UTF_8))) {
            "Failed to persist state_mac_secret"
        }
        return secret
    }
}

/**
 * Google Play Integrity attestation provider binding each lease refresh challenge to a SHA-256 nonce.
 */
class PlayIntegrityAttestationProvider(
    private val context: Context,
    private val cloudProjectNumber: Long? = null,
    private val timeoutSec: Long = 10
) : AttestationProvider {
    override fun attest(challengeJson: String): String {
        val obj = JSONObject(challengeJson)
        val licenseId = obj.getString("license_id")
        val appId = obj.getString("app_id")
        val deviceHash = obj.getString("device_hash")
        val timestamp = obj.getLong("timestamp")

        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$licenseId:$appId:$deviceHash:$timestamp".toByteArray(Charsets.UTF_8))
        val nonce = Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

        val manager = IntegrityManagerFactory.create(context)
        val reqBuilder = IntegrityTokenRequest.builder().setNonce(nonce)
        if (cloudProjectNumber != null) {
            reqBuilder.setCloudProjectNumber(cloudProjectNumber)
        }

        val latch = CountDownLatch(1)
        var token: String? = null
        var failure: Exception? = null

        manager.requestIntegrityToken(reqBuilder.build())
            .addOnSuccessListener { resp ->
                token = resp.token()
                latch.countDown()
            }
            .addOnFailureListener { ex ->
                failure = ex
                latch.countDown()
            }

        if (!latch.await(timeoutSec, TimeUnit.SECONDS) || failure != null || token.isNullOrEmpty()) {
            throw ModelGateException(ModelGateStatus.ATTESTATION_FAILED)
        }

        return JSONObject()
            .put("platform", "play_integrity")
            .put("nonce", nonce)
            .put("timestamp", timestamp)
            .put("integrity_token", token)
            .toString()
    }
}

/**
 * Production HTTPS lease sync client calling your ModelGate server's `/v1/leases/refresh` endpoint.
 */
class HttpLeaseSyncProvider(
    private val refreshUrl: String,
    private val bearerToken: String? = null,
    private val timeoutMs: Int = 15_000
) : LeaseSyncProvider {
    override fun refreshLease(requestJson: String): String {
        val conn = (URL(refreshUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            if (!bearerToken.isNullOrEmpty()) {
                setRequestProperty("Authorization", "Bearer $bearerToken")
            }
        }
        try {
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(requestJson) }
            if (conn.responseCode != 200) {
                throw ModelGateException(ModelGateStatus.SYNC_FAILED)
            }
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val token = JSONObject(body).optString("token", "")
            if (token.isEmpty()) throw ModelGateException(ModelGateStatus.SYNC_FAILED)
            return token
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * Zero-boilerplate 1-call setup for Android apps.
 * Automatically wires Android Keystore EncryptedSharedPreferences, a per-install MAC secret,
 * packageName, ANDROID_ID, and optional HTTPS lease sync + Play Integrity attestation.
 */
fun ModelGate.Companion.quickStart(
    context: Context,
    publicKey: String,
    license: String,
    modelId: String = "default",
    refreshUrl: String? = null,
    enablePlayIntegrity: Boolean = false
): ModelGate {
    val deviceId = android.provider.Settings.Secure.getString(
        context.contentResolver,
        android.provider.Settings.Secure.ANDROID_ID
    )
    val gate = ModelGate(
        ModelGateConfig(
            publicKeyBase64Url = publicKey,
            appId = context.packageName,
            modelId = modelId,
            deviceFingerprint = deviceId,
            stateMacSecret = AndroidKeystoreSecretProvider.getOrCreateStateMacSecret(context),
            stateStore = EncryptedPrefsStateStore(context),
            leaseSync = refreshUrl?.takeIf { it.isNotEmpty() }?.let { HttpLeaseSyncProvider(it) },
            attestation = if (enablePlayIntegrity) PlayIntegrityAttestationProvider(context) else null
        )
    )
    gate.setLicense(license)
    return gate
}

/** 1-line wrapper around any Kotlin lambda / local model runner. */
fun ModelGate.wrap(
    runner: (prompt: String, maxOutputTokens: Long) -> InferenceOutput
): (prompt: String, maxOutputTokens: Long, requiredFeature: String?) -> InferenceOutput {
    val engine = object : InferenceEngine {
        override fun run(prompt: String, maxOutputTokens: Long): InferenceOutput =
            runner(prompt, maxOutputTokens)
    }
    return { prompt, maxOutputTokens, requiredFeature ->
        infer(
            prompt = prompt,
            estimatedInputTokens = maxOf(1L, prompt.length / 4L),
            maxOutputTokens = maxOutputTokens,
            requiredFeature = requiredFeature,
            engine = engine
        )
    }
}
