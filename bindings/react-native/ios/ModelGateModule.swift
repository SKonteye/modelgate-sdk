import Foundation
import ModelGate

/// React Native iOS Native Module bridging JS/TS directly to the native Swift/C++ ModelGate SDK
/// with Apple Keychain state persistence, per-install MAC secret, and optional App Attest.
@objc(ModelGateRNModule)
final class ModelGateRNModule: NSObject {
    private var gate: ModelGate?

    @objc
    static func requiresMainQueueSetup() -> Bool { false }

    @objc(configure:appId:modelId:deviceFingerprint:refreshUrl:appAttestKeyId:resolver:rejecter:)
    func configure(
        publicKey: String,
        appId: String,
        modelId: String,
        deviceFingerprint: String?,
        refreshUrl: String?,
        appAttestKeyId: String?,
        resolver resolve: @escaping (Any?) -> Void,
        rejecter reject: @escaping (String, String, Error?) -> Void
    ) {
        do {
            let secret = try KeychainSecretProvider.getOrCreateStateMacSecret()
            let store = KeychainStateStore()
            let sync = refreshUrl.flatMap(URL.init(string:)).map { URLSessionLeaseSync(refreshEndpoint: $0) }
            let attest = appAttestKeyId.map { AppAttestProvider(keyId: $0) }

            self.gate = try ModelGate(configuration: ModelGateConfiguration(
                publicKeyBase64URL: publicKey,
                appId: appId,
                modelId: modelId,
                deviceFingerprint: deviceFingerprint,
                stateMacSecret: secret,
                stateStore: store,
                leaseSync: sync,
                attestation: attest
            ))
            resolve(true)
        } catch {
            reject("MG_CONFIG_ERROR", error.localizedDescription, error)
        }
    }

    @objc(setLicense:resolver:rejecter:)
    func setLicense(
        token: String,
        resolver resolve: @escaping (Any?) -> Void,
        rejecter reject: @escaping (String, String, Error?) -> Void
    ) {
        do {
            guard let gate else { throw ModelGateError.notInitialized }
            try gate.setLicense(token)
            resolve(true)
        } catch {
            reject("MG_LICENSE_ERROR", error.localizedDescription, error)
        }
    }

    @objc(validate:resolver:rejecter:)
    func validate(
        requiredFeature: String?,
        resolver resolve: @escaping (Any?) -> Void,
        rejecter reject: @escaping (String, String, Error?) -> Void
    ) {
        do {
            guard let gate else { throw ModelGateError.notInitialized }
            try gate.validate(requiredFeature: requiredFeature)
            resolve(true)
        } catch {
            reject("MG_VALIDATE_ERROR", error.localizedDescription, error)
        }
    }

    @objc(decryptModelToBase64:resolver:rejecter:)
    func decryptModelToBase64(
        encryptedPath: String,
        resolver resolve: @escaping (Any?) -> Void,
        rejecter reject: @escaping (String, String, Error?) -> Void
    ) {
        do {
            guard let gate else { throw ModelGateError.notInitialized }
            let data = try gate.decryptModelToMemory(encryptedPath: encryptedPath)
            resolve(data.base64EncodedString())
        } catch {
            reject("MG_DECRYPT_ERROR", error.localizedDescription, error)
        }
    }
}
