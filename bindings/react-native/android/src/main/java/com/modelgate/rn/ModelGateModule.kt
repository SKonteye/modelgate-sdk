package com.modelgate.rn

import android.util.Base64
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.modelgate.sdk.AndroidKeystoreSecretProvider
import com.modelgate.sdk.EncryptedPrefsStateStore
import com.modelgate.sdk.HttpLeaseSyncProvider
import com.modelgate.sdk.ModelGate
import com.modelgate.sdk.ModelGateConfig
import com.modelgate.sdk.PlayIntegrityAttestationProvider

/**
 * React Native Android Native Module bridging JS/TS directly to the native Kotlin/C++ ModelGate SDK
 * with Android Keystore EncryptedSharedPreferences and Google Play Integrity attestation.
 */
class ModelGateRNModule(
    private val reactContext: ReactApplicationContext
) : ReactContextBaseJavaModule(reactContext) {

    private var gate: ModelGate? = null

    override fun getName(): String = "ModelGateRNModule"

    @ReactMethod
    fun configure(
        publicKey: String,
        appId: String,
        modelId: String,
        deviceFingerprint: String?,
        refreshUrl: String?,
        enablePlayIntegrity: Boolean,
        promise: Promise
    ) {
        try {
            val secret = AndroidKeystoreSecretProvider.getOrCreateStateMacSecret(reactContext)
            val store = EncryptedPrefsStateStore(reactContext)
            val sync = refreshUrl?.takeIf { it.isNotEmpty() }?.let { HttpLeaseSyncProvider(it) }
            val attest = if (enablePlayIntegrity) PlayIntegrityAttestationProvider(reactContext) else null

            gate?.close()
            gate = ModelGate(
                ModelGateConfig(
                    publicKeyBase64Url = publicKey,
                    appId = appId,
                    modelId = modelId,
                    deviceFingerprint = deviceFingerprint,
                    stateMacSecret = secret,
                    stateStore = store,
                    leaseSync = sync,
                    attestation = attest
                )
            )
            promise.resolve(true)
        } catch (e: Exception) {
            promise.reject("MG_CONFIG_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun setLicense(token: String, promise: Promise) {
        try {
            val g = gate ?: throw IllegalStateException("ModelGate not configured")
            g.setLicense(token)
            promise.resolve(true)
        } catch (e: Exception) {
            promise.reject("MG_LICENSE_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun validate(requiredFeature: String?, promise: Promise) {
        try {
            val g = gate ?: throw IllegalStateException("ModelGate not configured")
            g.validate(requiredFeature)
            promise.resolve(true)
        } catch (e: Exception) {
            promise.reject("MG_VALIDATE_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun decryptModelToBase64(encryptedPath: String, promise: Promise) {
        try {
            val g = gate ?: throw IllegalStateException("ModelGate not configured")
            val bytes = g.decryptModelToMemory(encryptedPath)
            promise.resolve(Base64.encodeToString(bytes, Base64.NO_WRAP))
        } catch (e: Exception) {
            promise.reject("MG_DECRYPT_ERROR", e.message, e)
        }
    }
}
