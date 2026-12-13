package com.modelgate.sdk

import java.io.Closeable

enum class ModelGateStatus(val code: Int) {
    OK(0),
    INVALID_ARG(1),
    INVALID_TOKEN_FORMAT(2),
    INVALID_SIGNATURE(3),
    LICENSE_EXPIRED(4),
    LEASE_EXPIRED(5),
    CLOCK_ROLLBACK(6),
    APP_MISMATCH(7),
    MODEL_MISMATCH(8),
    DEVICE_MISMATCH(9),
    FEATURE_DENIED(10),
    QUOTA_REQUESTS_EXCEEDED(11),
    QUOTA_INPUT_TOKENS_EXCEEDED(12),
    QUOTA_OUTPUT_TOKENS_EXCEEDED(13),
    QUOTA_TOTAL_TOKENS_EXCEEDED(14),
    STATE_TAMPERED(15),
    SYNC_FAILED(16),
    INFERENCE_FAILED(17),
    CRYPTO_ERROR(18),
    NOT_INITIALIZED(19),
    BUFFER_TOO_SMALL(20),
    MODEL_KEY_MISSING(21),
    MODEL_DECRYPT_FAILED(22),
    IO_ERROR(23),
    ATTESTATION_FAILED(24);

    companion object {
        fun fromCode(code: Int): ModelGateStatus =
            entries.firstOrNull { it.code == code } ?: CRYPTO_ERROR
    }
}

class ModelGateException(val status: ModelGateStatus) :
    RuntimeException("ModelGate error: ${status.name} (code=${status.code})")

data class InferenceOutput(
    val text: String,
    val inputTokens: Long,
    val outputTokens: Long
)

enum class LicenseLifecycleState(val code: Int) {
    NOT_LOADED(0),
    ACTIVE(1),
    EXPIRING_SOON(2),
    EXPIRED(3),
    CLOCK_ROLLBACK(4);

    companion object {
        fun fromCode(code: Int): LicenseLifecycleState =
            entries.firstOrNull { it.code == code } ?: NOT_LOADED
    }
}

data class LicenseStatus(
    val stateCode: Int,
    val secondsRemaining: Long,
    val daysRemaining: Int,
    val renewalUrl: String
) {
    val state: LicenseLifecycleState get() = LicenseLifecycleState.fromCode(stateCode)
}

/** Plug in any local Android model runtime (llama.cpp JNI, LiteRT, ONNX Runtime, ExecuTorch). */
interface InferenceEngine {
    fun run(prompt: String, maxOutputTokens: Long): InferenceOutput
}

/** Implement with Android EncryptedSharedPreferences / Keystore for production persistence. */
interface StateStore {
    fun read(key: String): ByteArray?
    fun write(key: String, data: ByteArray): Boolean
}

/** Implement with OkHttp / Ktor / HttpLeaseSyncProvider to call /v1/leases/refresh. */
interface LeaseSyncProvider {
    fun refreshLease(requestJson: String): String
}

/** Implement with PlayIntegrityAttestationProvider to attach device attestation on lease refresh. */
interface AttestationProvider {
    fun attest(challengeJson: String): String
}

data class ModelGateConfig(
    val publicKeyBase64Url: String,
    val appId: String,
    val modelId: String,
    val deviceFingerprint: String? = null,
    val stateMacSecret: String? = null,
    val clockSkewToleranceSec: Long = 300,
    val leaseRefreshWindowSec: Long = 3600,
    val stateStore: StateStore? = null,
    val leaseSync: LeaseSyncProvider? = null,
    val attestation: AttestationProvider? = null
)

class ModelGate(config: ModelGateConfig) : Closeable {
    private var nativeHandle: Long = nativeCreate(
        config.publicKeyBase64Url,
        config.appId,
        config.modelId,
        config.deviceFingerprint,
        config.stateMacSecret,
        config.clockSkewToleranceSec,
        config.leaseRefreshWindowSec,
        config.stateStore,
        config.leaseSync,
        config.attestation
    )

    init {
        if (nativeHandle == 0L) {
            throw ModelGateException(ModelGateStatus.INVALID_ARG)
        }
    }

    fun setLicense(token: String) {
        checkStatus(nativeSetLicense(nativeHandle, token))
    }

    /** Hot-swaps a renewed license token (e.g. a new 1-year license) without restarting the app. */
    fun renewLicense(newToken: String) {
        checkStatus(nativeRenewLicense(nativeHandle, newToken))
    }

    fun licenseStatus(warningWindowDays: Int = 30): LicenseStatus =
        nativeGetStatus(nativeHandle, warningWindowDays)
            ?: throw ModelGateException(ModelGateStatus.NOT_INITIALIZED)

    fun validate(requiredFeature: String? = null) {
        checkStatus(nativeValidate(nativeHandle, requiredFeature))
    }

    fun refreshLease() {
        checkStatus(nativeRefreshLease(nativeHandle))
    }

    fun infer(
        prompt: String,
        estimatedInputTokens: Long = 0,
        maxOutputTokens: Long = 0,
        requiredFeature: String? = null,
        engine: InferenceEngine
    ): InferenceOutput {
        val statusOut = IntArray(1)
        val result = nativeInfer(
            nativeHandle,
            prompt,
            estimatedInputTokens,
            maxOutputTokens,
            requiredFeature,
            engine,
            statusOut
        )
        checkStatus(statusOut[0])
        return result ?: throw ModelGateException(ModelGateStatus.INFERENCE_FAILED)
    }

    /** Decrypts an AEAD-protected model file into memory using the key delivered in the active license. */
    fun decryptModelToMemory(encryptedPath: String): ByteArray {
        val statusOut = IntArray(1)
        val bytes = nativeDecryptModelToMemory(nativeHandle, encryptedPath, statusOut)
        checkStatus(statusOut[0])
        return bytes ?: throw ModelGateException(ModelGateStatus.MODEL_DECRYPT_FAILED)
    }

    override fun close() {
        if (nativeHandle != 0L) {
            nativeDestroy(nativeHandle)
            nativeHandle = 0L
        }
    }

    private fun checkStatus(code: Int) {
        val st = ModelGateStatus.fromCode(code)
        if (st != ModelGateStatus.OK) throw ModelGateException(st)
    }

    private external fun nativeCreate(
        publicKey: String,
        appId: String,
        modelId: String,
        deviceFingerprint: String?,
        stateMacSecret: String?,
        clockSkewSec: Long,
        leaseRefreshWindowSec: Long,
        stateStore: StateStore?,
        leaseSync: LeaseSyncProvider?,
        attestation: AttestationProvider?
    ): Long

    private external fun nativeDestroy(handle: Long)
    private external fun nativeSetLicense(handle: Long, token: String): Int
    private external fun nativeRenewLicense(handle: Long, token: String): Int
    private external fun nativeGetStatus(handle: Long, warningWindowDays: Int): LicenseStatus?
    private external fun nativeValidate(handle: Long, requiredFeature: String?): Int
    private external fun nativeRefreshLease(handle: Long): Int
    private external fun nativeInfer(
        handle: Long,
        prompt: String,
        estimatedInputTokens: Long,
        maxOutputTokens: Long,
        requiredFeature: String?,
        engine: InferenceEngine,
        outStatus: IntArray
    ): InferenceOutput?
    private external fun nativeDecryptModelToMemory(
        handle: Long,
        encryptedPath: String,
        outStatus: IntArray
    ): ByteArray?

    companion object {
        init {
            System.loadLibrary("modelgate_jni")
        }
    }
}
