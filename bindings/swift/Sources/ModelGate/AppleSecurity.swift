import CryptoKit
import Foundation
import Security

#if canImport(DeviceCheck)
import DeviceCheck
#endif

/// Production Keychain-backed state store using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
/// so local usage counters and clock high-water marks stay device-local and survive app restarts.
public final class KeychainStateStore: LicenseStateStore {
    private let service: String
    private let accessGroup: String?

    public init(service: String = "com.modelgate.sdk.state", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    private func baseQuery(for key: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        if let accessGroup {
            q[kSecAttrAccessGroup as String] = accessGroup
        }
        return q
    }

    public func read(key: String) -> Data? {
        var query = baseQuery(for: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    public func write(key: String, data: Data) -> Bool {
        let query = baseQuery(for: key)
        let updateAttrs: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return true
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
        }
        return false
    }
}

/// Generates and persists a random 32-byte per-install `state_mac_secret` inside the Apple Keychain.
public enum KeychainSecretProvider {
    public static func getOrCreateStateMacSecret(
        service: String = "com.modelgate.sdk.secrets",
        account: String = "state_mac_secret",
        accessGroup: String? = nil
    ) throws -> String {
        let store = KeychainStateStore(service: service, accessGroup: accessGroup)
        if let existing = store.read(key: account),
           let str = String(data: existing, encoding: .utf8),
           !str.isEmpty {
            return str
        }

        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw ModelGateError.cryptoError
        }
        let secret = Data(bytes).base64EncodedString()
        guard let data = secret.data(using: .utf8), store.write(key: account, data: data) else {
            throw ModelGateError.ioError
        }
        return secret
    }
}

/// Production HTTPS lease sync client calling your ModelGate server's `/v1/leases/refresh` endpoint.
public final class URLSessionLeaseSync: LeaseSyncProvider {
    private let endpoint: URL
    private let bearerToken: String?
    private let session: URLSession
    private let timeout: TimeInterval

    public init(
        refreshEndpoint: URL,
        bearerToken: String? = nil,
        session: URLSession = .shared,
        timeout: TimeInterval = 15
    ) {
        self.endpoint = refreshEndpoint
        self.bearerToken = bearerToken
        self.session = session
        self.timeout = timeout
    }

    public func refreshLease(requestJSON: String) throws -> String {
        var req = URLRequest(url: endpoint, timeoutInterval: timeout)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let bearerToken {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = requestJSON.data(using: .utf8)

        let sem = DispatchSemaphore(value: 0)
        var responseData: Data?
        var responseError: Error?
        var statusCode = 0

        let task = session.dataTask(with: req) { data, resp, err in
            responseData = data
            responseError = err
            statusCode = (resp as? HTTPURLResponse)?.statusCode ?? 0
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            task.cancel()
            throw ModelGateError.syncFailed
        }
        if responseError != nil || statusCode != 200 {
            throw ModelGateError.syncFailed
        }
        guard let data = responseData,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let token = json["token"] as? String,
              !token.isEmpty else {
            throw ModelGateError.syncFailed
        }
        return token
    }
}

/// Apple App Attest provider that binds lease refresh challenges to hardware-backed key assertions.
public final class AppAttestProvider: AttestationProvider {
    private let keyId: String

    /// Pass an App Attest `keyId` previously generated & attested via `DCAppAttestService.shared`.
    public init(keyId: String) {
        self.keyId = keyId
    }

    public func attest(challengeJSON: String) throws -> String {
        guard let data = challengeJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let licenseId = obj["license_id"] as? String,
              let appId = obj["app_id"] as? String,
              let deviceHash = obj["device_hash"] as? String,
              let timestamp = obj["timestamp"] as? Int64 else {
            throw ModelGateError.attestationFailed
        }

        let nonceInput = "\(licenseId):\(appId):\(deviceHash):\(timestamp)"
        let digest = Data(SHA256.hash(data: Data(nonceInput.utf8)))
        let nonceB64Url = digest.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        #if canImport(DeviceCheck) && !targetEnvironment(simulator)
        if #available(iOS 14.0, macOS 11.0, *), DCAppAttestService.shared.isSupported {
            let sem = DispatchSemaphore(value: 0)
            var assertionData: Data?
            var attestErr: Error?
            DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: digest) { data, err in
                assertionData = data
                attestErr = err
                sem.signal()
            }
            _ = sem.wait(timeout: .now() + 10)
            guard attestErr == nil, let assertion = assertionData else {
                throw ModelGateError.attestationFailed
            }
            let payload: [String: Any] = [
                "platform": "apple_app_attest",
                "key_id": keyId,
                "nonce": nonceB64Url,
                "timestamp": timestamp,
                "assertion": assertion.base64EncodedString()
            ]
            let out = try JSONSerialization.data(withJSONObject: payload)
            return String(decoding: out, as: UTF8.self)
        }
        #endif

        throw ModelGateError.attestationFailed
    }
}

public extension ModelGate {
    /// Zero-boilerplate 1-call setup for iOS/macOS apps.
    /// Automatically wires Keychain persistence, a per-install Keychain MAC secret,
    /// `Bundle.main.bundleIdentifier`, and optional HTTPS lease sync.
    static func quickStart(
        publicKey: String,
        license: String,
        modelId: String = "default",
        appId: String? = nil,
        deviceId: String? = nil,
        refreshURL: URL? = nil,
        appAttestKeyId: String? = nil,
        useKeychain: Bool = true
    ) throws -> ModelGate {
        let resolvedAppId = appId ?? Bundle.main.bundleIdentifier ?? "com.modelgate.app"
        let store: LicenseStateStore = useKeychain ? KeychainStateStore() : InMemoryStateStore()
        let macSecret = useKeychain ? try KeychainSecretProvider.getOrCreateStateMacSecret() : nil
        let sync = refreshURL.map { URLSessionLeaseSync(refreshEndpoint: $0) }
        let attest = appAttestKeyId.map { AppAttestProvider(keyId: $0) }

        let gate = try ModelGate(configuration: ModelGateConfiguration(
            publicKeyBase64URL: publicKey,
            appId: resolvedAppId,
            modelId: modelId,
            deviceFingerprint: deviceId,
            stateMacSecret: macSecret,
            stateStore: store,
            leaseSync: sync,
            attestation: attest
        ))
        try gate.setLicense(license)
        return gate
    }

    /// 1-line wrapper around any Swift closure / local model runner.
    func wrap(
        _ runner: @escaping (_ prompt: String, _ maxOutputTokens: UInt64) throws -> InferenceOutput
    ) -> (_ prompt: String, _ maxOutputTokens: UInt64, _ requiredFeature: String?) throws -> InferenceOutput {
        final class ClosureEngine: ModelInferenceEngine {
            let fn: (String, UInt64) throws -> InferenceOutput
            init(_ fn: @escaping (String, UInt64) throws -> InferenceOutput) { self.fn = fn }
            func run(prompt: String, maxOutputTokens: UInt64) throws -> InferenceOutput {
                try fn(prompt, maxOutputTokens)
            }
        }
        let engine = ClosureEngine(runner)
        return { prompt, maxOutputTokens, requiredFeature in
            try self.infer(
                prompt: prompt,
                estimatedInputTokens: UInt64(max(1, prompt.count / 4)),
                maxOutputTokens: maxOutputTokens,
                requiredFeature: requiredFeature,
                engine: engine
            )
        }
    }
}
