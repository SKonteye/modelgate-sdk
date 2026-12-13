import CModelGate
import Foundation

public enum ModelGateError: Error, Equatable, CustomStringConvertible {
    case invalidArgument
    case invalidTokenFormat
    case invalidSignature
    case licenseExpired
    case leaseExpired
    case clockRollback
    case appMismatch
    case modelMismatch
    case deviceMismatch
    case featureDenied
    case quotaRequestsExceeded
    case quotaInputTokensExceeded
    case quotaOutputTokensExceeded
    case quotaTotalTokensExceeded
    case stateTampered
    case syncFailed
    case inferenceFailed
    case cryptoError
    case notInitialized
    case modelKeyMissing
    case modelDecryptFailed
    case ioError
    case attestationFailed
    case unknown(Int32)

    init(status: mg_status_t) {
        switch status {
        case MG_ERR_INVALID_ARG: self = .invalidArgument
        case MG_ERR_INVALID_TOKEN_FORMAT: self = .invalidTokenFormat
        case MG_ERR_INVALID_SIGNATURE: self = .invalidSignature
        case MG_ERR_LICENSE_EXPIRED: self = .licenseExpired
        case MG_ERR_LEASE_EXPIRED: self = .leaseExpired
        case MG_ERR_CLOCK_ROLLBACK: self = .clockRollback
        case MG_ERR_APP_MISMATCH: self = .appMismatch
        case MG_ERR_MODEL_MISMATCH: self = .modelMismatch
        case MG_ERR_DEVICE_MISMATCH: self = .deviceMismatch
        case MG_ERR_FEATURE_DENIED: self = .featureDenied
        case MG_ERR_QUOTA_REQUESTS_EXCEEDED: self = .quotaRequestsExceeded
        case MG_ERR_QUOTA_INPUT_TOKENS_EXCEEDED: self = .quotaInputTokensExceeded
        case MG_ERR_QUOTA_OUTPUT_TOKENS_EXCEEDED: self = .quotaOutputTokensExceeded
        case MG_ERR_QUOTA_TOTAL_TOKENS_EXCEEDED: self = .quotaTotalTokensExceeded
        case MG_ERR_STATE_TAMPERED: self = .stateTampered
        case MG_ERR_SYNC_FAILED: self = .syncFailed
        case MG_ERR_INFERENCE_FAILED: self = .inferenceFailed
        case MG_ERR_CRYPTO_ERROR: self = .cryptoError
        case MG_ERR_NOT_INITIALIZED: self = .notInitialized
        case MG_ERR_MODEL_KEY_MISSING: self = .modelKeyMissing
        case MG_ERR_MODEL_DECRYPT_FAILED: self = .modelDecryptFailed
        case MG_ERR_IO_ERROR: self = .ioError
        case MG_ERR_ATTESTATION_FAILED: self = .attestationFailed
        default: self = .unknown(Int32(status.rawValue))
        }
    }

    public var description: String { "\(self)" }
}

public struct LicenseLimits: Equatable {
    public let maxRequests: UInt64
    public let maxInputTokens: UInt64
    public let maxOutputTokens: UInt64
    public let maxTotalTokens: UInt64
}

public struct LicenseInfo: Equatable {
    public let licenseId: String
    public let appId: String
    public let modelId: String
    public let tier: String
    public let deviceHash: String
    public let features: [String]
    public let renewalUrl: String
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let leaseExpiresAt: Int64
    public let limits: LicenseLimits
}

public enum LicenseLifecycleState: Equatable {
    case notLoaded
    case active
    case expiringSoon
    case expired
    case clockRollback

    init(raw: mg_lifecycle_state_t) {
        switch raw {
        case MG_LIFECYCLE_ACTIVE: self = .active
        case MG_LIFECYCLE_EXPIRING_SOON: self = .expiringSoon
        case MG_LIFECYCLE_EXPIRED: self = .expired
        case MG_LIFECYCLE_CLOCK_ROLLBACK: self = .clockRollback
        default: self = .notLoaded
        }
    }
}

public struct LicenseStatus: Equatable {
    public let state: LicenseLifecycleState
    public let secondsRemaining: Int64
    public let daysRemaining: Int32
    public let renewalUrl: String
}

public struct UsageSnapshot: Equatable {
    public let requestsUsed: UInt64
    public let totalTokensUsed: UInt64
    public let lastSeenTimestamp: Int64
}

public struct InferenceOutput: Equatable {
    public let text: String
    public let inputTokens: UInt64
    public let outputTokens: UInt64

    public init(text: String, inputTokens: UInt64, outputTokens: UInt64) {
        self.text = text
        self.inputTokens = inputTokens
        self.outputTokens = outputTokens
    }
}

/// Implement this protocol to plug any local model runtime (llama.cpp, MLX, CoreML, ONNX) into ModelGate.
public protocol ModelInferenceEngine: AnyObject {
    func run(prompt: String, maxOutputTokens: UInt64) throws -> InferenceOutput
}

/// Implement this protocol with iOS Keychain for production tamper-resistant persistence.
public protocol LicenseStateStore: AnyObject {
    func read(key: String) -> Data?
    func write(key: String, data: Data) -> Bool
}

/// Implement this protocol to call your license server's /v1/leases/refresh endpoint.
public protocol LeaseSyncProvider: AnyObject {
    func refreshLease(requestJSON: String) throws -> String
}

/// Implement this protocol (e.g., with `AppAttestProvider`) to attach device attestation on lease refresh.
public protocol AttestationProvider: AnyObject {
    func attest(challengeJSON: String) throws -> String
}

public final class InMemoryStateStore: LicenseStateStore {
    private var storage: [String: Data] = [:]
    public init() {}
    public func read(key: String) -> Data? { storage[key] }
    public func write(key: String, data: Data) -> Bool {
        storage[key] = data
        return true
    }
}

public struct ModelGateConfiguration {
    public let publicKeyBase64URL: String
    public let appId: String
    public let modelId: String
    public let deviceFingerprint: String?
    public let stateMacSecret: String?
    public let clockSkewToleranceSec: Int64
    public let leaseRefreshWindowSec: Int64
    public let stateStore: LicenseStateStore?
    public let leaseSync: LeaseSyncProvider?
    public let attestation: AttestationProvider?

    public init(
        publicKeyBase64URL: String,
        appId: String,
        modelId: String,
        deviceFingerprint: String? = nil,
        stateMacSecret: String? = nil,
        clockSkewToleranceSec: Int64 = 300,
        leaseRefreshWindowSec: Int64 = 3600,
        stateStore: LicenseStateStore? = nil,
        leaseSync: LeaseSyncProvider? = nil,
        attestation: AttestationProvider? = nil
    ) {
        self.publicKeyBase64URL = publicKeyBase64URL
        self.appId = appId
        self.modelId = modelId
        self.deviceFingerprint = deviceFingerprint
        self.stateMacSecret = stateMacSecret
        self.clockSkewToleranceSec = clockSkewToleranceSec
        self.leaseRefreshWindowSec = leaseRefreshWindowSec
        self.stateStore = stateStore
        self.leaseSync = leaseSync
        self.attestation = attestation
    }
}

private final class CallbackContext {
    let stateStore: LicenseStateStore?
    let leaseSync: LeaseSyncProvider?
    let attestation: AttestationProvider?
    init(stateStore: LicenseStateStore?, leaseSync: LeaseSyncProvider?, attestation: AttestationProvider?) {
        self.stateStore = stateStore
        self.leaseSync = leaseSync
        self.attestation = attestation
    }
}

private final class ChunkCallBox {
    let handler: (Data) throws -> Void
    init(_ handler: @escaping (Data) throws -> Void) { self.handler = handler }
}

private final class InferenceCallBox {
    let engine: ModelInferenceEngine
    init(engine: ModelInferenceEngine) { self.engine = engine }
}

private func cReadState(
    userData: UnsafeMutableRawPointer?,
    key: UnsafePointer<CChar>?,
    outBuf: UnsafeMutablePointer<CChar>?,
    inOutLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let userData, let key, let outBuf, let inOutLen else { return 1 }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    guard let store = ctx.stateStore, let data = store.read(key: String(cString: key)) else {
        return 1
    }
    if data.count > inOutLen.pointee { return Int32(MG_ERR_BUFFER_TOO_SMALL.rawValue) }
    data.withUnsafeBytes { raw in
        if let base = raw.baseAddress {
            memcpy(outBuf, base, data.count)
        }
    }
    inOutLen.pointee = data.count
    return 0
}

private func cWriteState(
    userData: UnsafeMutableRawPointer?,
    key: UnsafePointer<CChar>?,
    data: UnsafePointer<CChar>?,
    len: Int
) -> Int32 {
    guard let userData, let key, let data else { return 1 }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    guard let store = ctx.stateStore else { return 1 }
    let payload = Data(bytes: data, count: len)
    return store.write(key: String(cString: key), data: payload) ? 0 : 1
}

private func cRefreshLease(
    userData: UnsafeMutableRawPointer?,
    reqJson: UnsafePointer<CChar>?,
    outBuf: UnsafeMutablePointer<CChar>?,
    inOutLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let userData, let reqJson, let outBuf, let inOutLen else { return 1 }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    guard let sync = ctx.leaseSync else { return 1 }
    do {
        let token = try sync.refreshLease(requestJSON: String(cString: reqJson))
        let bytes = Array(token.utf8)
        if bytes.count > inOutLen.pointee { return Int32(MG_ERR_BUFFER_TOO_SMALL.rawValue) }
        bytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress { memcpy(outBuf, base, bytes.count) }
        }
        inOutLen.pointee = bytes.count
        return 0
    } catch {
        return 1
    }
}

private func cGetAttestation(
    userData: UnsafeMutableRawPointer?,
    challengeJson: UnsafePointer<CChar>?,
    outBuf: UnsafeMutablePointer<CChar>?,
    inOutLen: UnsafeMutablePointer<Int>?
) -> Int32 {
    guard let userData, let challengeJson, let outBuf, let inOutLen else { return 1 }
    let ctx = Unmanaged<CallbackContext>.fromOpaque(userData).takeUnretainedValue()
    guard let provider = ctx.attestation else { return 1 }
    do {
        let json = try provider.attest(challengeJSON: String(cString: challengeJson))
        let bytes = Array(json.utf8)
        if bytes.count > inOutLen.pointee { return Int32(MG_ERR_BUFFER_TOO_SMALL.rawValue) }
        bytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress { memcpy(outBuf, base, bytes.count) }
        }
        inOutLen.pointee = bytes.count
        return 0
    } catch {
        return 1
    }
}

private func cOnDecryptChunk(
    userData: UnsafeMutableRawPointer?,
    data: UnsafePointer<UInt8>?,
    len: Int
) -> Int32 {
    guard let userData, let data else { return 1 }
    let box = Unmanaged<ChunkCallBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        try box.handler(Data(bytes: data, count: len))
        return 0
    } catch {
        return 1
    }
}

private func cRunInference(
    userData: UnsafeMutableRawPointer?,
    prompt: UnsafePointer<CChar>?,
    maxOut: UInt64,
    outTextBuf: UnsafeMutablePointer<CChar>?,
    inOutTextLen: UnsafeMutablePointer<Int>?,
    outInTokens: UnsafeMutablePointer<UInt64>?,
    outOutTokens: UnsafeMutablePointer<UInt64>?
) -> Int32 {
    guard let userData, let prompt, let outTextBuf, let inOutTextLen,
          let outInTokens, let outOutTokens else { return 1 }
    let box = Unmanaged<InferenceCallBox>.fromOpaque(userData).takeUnretainedValue()
    do {
        let result = try box.engine.run(prompt: String(cString: prompt), maxOutputTokens: maxOut)
        let bytes = Array(result.text.utf8)
        if bytes.count > inOutTextLen.pointee {
            inOutTextLen.pointee = bytes.count
            return Int32(MG_ERR_BUFFER_TOO_SMALL.rawValue)
        }
        bytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress { memcpy(outTextBuf, base, bytes.count) }
        }
        inOutTextLen.pointee = bytes.count
        outInTokens.pointee = result.inputTokens
        outOutTokens.pointee = result.outputTokens
        return 0
    } catch {
        return 1
    }
}

public final class ModelGate {
    private let handle: OpaquePointer
    private let callbackContext: CallbackContext

    public init(configuration: ModelGateConfiguration) throws {
        let initStatus = mg_init()
        if initStatus != MG_OK { throw ModelGateError(status: initStatus) }

        self.callbackContext = CallbackContext(
            stateStore: configuration.stateStore,
            leaseSync: configuration.leaseSync,
            attestation: configuration.attestation
        )
        let ctxPtr = Unmanaged.passUnretained(callbackContext).toOpaque()

        var status = MG_OK
        var ptr: OpaquePointer?

        configuration.publicKeyBase64URL.withCString { pubCStr in
            configuration.appId.withCString { appCStr in
                configuration.modelId.withCString { modelCStr in
                    let devPtr = configuration.deviceFingerprint.flatMap { strdup($0) }
                    let macPtr = configuration.stateMacSecret.flatMap { strdup($0) }
                    defer {
                        if let devPtr { free(devPtr) }
                        if let macPtr { free(macPtr) }
                    }

                    var cfg = mg_config_t()
                    cfg.public_key_b64url = pubCStr
                    cfg.app_id = appCStr
                    cfg.model_id = modelCStr
                    cfg.device_fingerprint = devPtr.map { UnsafePointer($0) }
                    cfg.state_mac_secret = macPtr.map { UnsafePointer($0) }
                    cfg.clock_skew_tolerance_sec = configuration.clockSkewToleranceSec
                    cfg.lease_refresh_window_sec = configuration.leaseRefreshWindowSec

                    if configuration.stateStore != nil {
                        cfg.state_store = mg_state_store_cb_t(
                            user_data: ctxPtr,
                            read_state: cReadState,
                            write_state: cWriteState
                        )
                    }
                    if configuration.leaseSync != nil {
                        cfg.lease_sync = mg_lease_sync_cb_t(
                            user_data: ctxPtr,
                            refresh_lease: cRefreshLease
                        )
                    }
                    if configuration.attestation != nil {
                        cfg.attestation = mg_attestation_cb_t(
                            user_data: ctxPtr,
                            get_attestation: cGetAttestation
                        )
                    }

                    ptr = mg_gate_create(&cfg, &status)
                }
            }
        }

        guard let created = ptr, status == MG_OK else {
            throw ModelGateError(status: status)
        }
        self.handle = created
    }

    deinit {
        mg_gate_destroy(handle)
    }

    public func setLicense(_ token: String) throws {
        let st = token.withCString { mg_gate_set_license(handle, $0) }
        if st != MG_OK { throw ModelGateError(status: st) }
    }

    /// Hot-swaps a renewed license token (e.g. a new 1-year license) without restarting the app.
    public func renewLicense(_ newToken: String) throws {
        let st = newToken.withCString { mg_gate_renew_license(handle, $0) }
        if st != MG_OK { throw ModelGateError(status: st) }
    }

    /// Returns current lifecycle state (`active`, `expiringSoon`, `expired`, `clockRollback`) and `renewalUrl`.
    public func licenseStatus(warningWindowDays: Int32 = 30) throws -> LicenseStatus {
        var raw = mg_license_status_t()
        let st = mg_gate_get_status(handle, warningWindowDays, &raw)
        if st != MG_OK { throw ModelGateError(status: st) }
        let url = withUnsafePointer(to: raw.renewal_url) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: raw.renewal_url)) {
                String(cString: $0)
            }
        }
        return LicenseStatus(
            state: LicenseLifecycleState(raw: raw.state),
            secondsRemaining: raw.seconds_remaining,
            daysRemaining: raw.days_remaining,
            renewalUrl: url
        )
    }

    public func validate(requiredFeature: String? = nil) throws {
        let st: mg_status_t
        if let feat = requiredFeature {
            st = feat.withCString { mg_gate_validate(handle, $0) }
        } else {
            st = mg_gate_validate(handle, nil)
        }
        if st != MG_OK { throw ModelGateError(status: st) }
    }

    public func refreshLease() throws {
        let st = mg_gate_refresh_lease(handle)
        if st != MG_OK { throw ModelGateError(status: st) }
    }

    public func licenseInfo() throws -> LicenseInfo {
        var raw = mg_license_info_t()
        let st = mg_gate_get_license_info(handle, &raw)
        if st != MG_OK { throw ModelGateError(status: st) }

        func cTupleToString<T>(_ tuple: T) -> String {
            withUnsafePointer(to: tuple) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout<T>.size) {
                    String(cString: $0)
                }
            }
        }

        let csv = cTupleToString(raw.features_csv)
        let features = csv.isEmpty ? [] : csv.split(separator: ",").map(String.init)
        return LicenseInfo(
            licenseId: cTupleToString(raw.license_id),
            appId: cTupleToString(raw.app_id),
            modelId: cTupleToString(raw.model_id),
            tier: cTupleToString(raw.tier),
            deviceHash: cTupleToString(raw.device_hash),
            features: features,
            renewalUrl: cTupleToString(raw.renewal_url),
            issuedAt: raw.issued_at,
            expiresAt: raw.expires_at,
            leaseExpiresAt: raw.lease_expires_at,
            limits: LicenseLimits(
                maxRequests: raw.limits.max_requests,
                maxInputTokens: raw.limits.max_input_tokens,
                maxOutputTokens: raw.limits.max_output_tokens,
                maxTotalTokens: raw.limits.max_total_tokens
            )
        )
    }

    public func usage() throws -> UsageSnapshot {
        var raw = mg_usage_t()
        let st = mg_gate_get_usage(handle, &raw)
        if st != MG_OK { throw ModelGateError(status: st) }
        return UsageSnapshot(
            requestsUsed: raw.requests_used,
            totalTokensUsed: raw.total_tokens_used,
            lastSeenTimestamp: raw.last_seen_timestamp
        )
    }

    public func infer(
        prompt: String,
        estimatedInputTokens: UInt64 = 0,
        maxOutputTokens: UInt64 = 0,
        requiredFeature: String? = nil,
        engine: ModelInferenceEngine
    ) throws -> InferenceOutput {
        let box = InferenceCallBox(engine: engine)
        let boxPtr = Unmanaged.passUnretained(box).toOpaque()
        var cb = mg_inference_cb_t(user_data: boxPtr, run: cRunInference)
        var res = mg_inference_result_t()

        let st: mg_status_t = prompt.withCString { promptCStr in
            let featPtr = requiredFeature.flatMap { strdup($0) }
            defer { if let featPtr { free(featPtr) } }

            var req = mg_inference_request_t(
                prompt: promptCStr,
                estimated_input_tokens: estimatedInputTokens,
                max_output_tokens: maxOutputTokens,
                required_feature: featPtr.map { UnsafePointer($0) }
            )
            return mg_gate_infer(handle, &req, &cb, &res)
        }

        if st != MG_OK { throw ModelGateError(status: st) }
        defer { mg_inference_result_free(&res) }

        let text = res.output_text.map { String(cString: $0) } ?? ""
        return InferenceOutput(
            text: text,
            inputTokens: res.input_tokens,
            outputTokens: res.output_tokens
        )
    }

    public func decryptModelToMemory(encryptedPath: String) throws -> Data {
        var buf: UnsafeMutablePointer<UInt8>?
        var len: Int = 0
        let st = encryptedPath.withCString {
            mg_gate_decrypt_model_to_memory(handle, $0, &buf, &len)
        }
        if st != MG_OK { throw ModelGateError(status: st) }
        defer { mg_free_secure_buffer(buf, len) }
        guard let buf, len > 0 else { return Data() }
        return Data(bytes: buf, count: len)
    }

    public func decryptModelStream(encryptedPath: String, onChunk: @escaping (Data) throws -> Void) throws {
        let box = ChunkCallBox(onChunk)
        let boxPtr = Unmanaged.passUnretained(box).toOpaque()
        var cb = mg_chunk_cb_t(user_data: boxPtr, on_chunk: cOnDecryptChunk)
        let st = encryptedPath.withCString {
            mg_gate_decrypt_model_stream(handle, $0, &cb)
        }
        if st != MG_OK { throw ModelGateError(status: st) }
    }

    /// Utility helper for tests and dev tooling.
    public static func generateKeypair() throws -> (publicKey: String, secretKey: String) {
        var pub = [CChar](repeating: 0, count: 128)
        var sec = [CChar](repeating: 0, count: 256)
        let st = mg_keygen(&pub, pub.count, &sec, sec.count)
        if st != MG_OK { throw ModelGateError(status: st) }
        return (String(cString: pub), String(cString: sec))
    }

    public static func hashDeviceId(_ rawId: String) throws -> String {
        var hex = [CChar](repeating: 0, count: 128)
        let st = rawId.withCString { mg_hash_device_id($0, &hex, hex.count) }
        if st != MG_OK { throw ModelGateError(status: st) }
        return String(cString: hex)
    }

    public static func signToken(payloadJSON: String, secretKey: String) throws -> String {
        var tok = [CChar](repeating: 0, count: 8192)
        let st = payloadJSON.withCString { p in
            secretKey.withCString { s in
                mg_sign_token(p, s, &tok, tok.count)
            }
        }
        if st != MG_OK { throw ModelGateError(status: st) }
        return String(cString: tok)
    }

    public static func generateModelKey() throws -> String {
        var key = [CChar](repeating: 0, count: 128)
        let st = mg_generate_model_key(&key, key.count)
        if st != MG_OK { throw ModelGateError(status: st) }
        return String(cString: key)
    }

    public static func encryptModelFile(inputPath: String, outputPath: String, modelKey: String) throws {
        let st = inputPath.withCString { i in
            outputPath.withCString { o in
                modelKey.withCString { k in
                    mg_encrypt_model_file(i, o, k)
                }
            }
        }
        if st != MG_OK { throw ModelGateError(status: st) }
    }
}
