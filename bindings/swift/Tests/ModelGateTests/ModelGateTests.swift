import Foundation
import XCTest
@testable import ModelGate

private final class EchoEngine: ModelInferenceEngine {
    func run(prompt: String, maxOutputTokens: UInt64) throws -> InferenceOutput {
        InferenceOutput(text: "local-reply:\(prompt)", inputTokens: 8, outputTokens: 16)
    }
}

final class ModelGateTests: XCTestCase {
    func testEndToEndSignedLicenseAndQuota() throws {
        let keys = try ModelGate.generateKeypair()
        let deviceId = "ios-vendor-uuid-999"
        let deviceHash = try ModelGate.hashDeviceId(deviceId)
        let now = Int64(Date().timeIntervalSince1970)

        let payload = """
        {
          "v": 1,
          "lic_id": "lic_swift_1",
          "app_id": "com.example.localai",
          "model_id": "phi-3-mini",
          "device_hash": "\(deviceHash)",
          "tier": "pro",
          "features": ["chat", "summarize"],
          "issued_at": \(now),
          "expires_at": \(now + 86400 * 30),
          "lease_expires_at": \(now + 86400),
          "limits": {
            "max_requests": 2,
            "max_input_tokens": 512,
            "max_output_tokens": 256,
            "max_total_tokens": 1000
          }
        }
        """
        let token = try ModelGate.signToken(payloadJSON: payload, secretKey: keys.secretKey)

        let store = InMemoryStateStore()
        let gate = try ModelGate(configuration: ModelGateConfiguration(
            publicKeyBase64URL: keys.publicKey,
            appId: "com.example.localai",
            modelId: "phi-3-mini",
            deviceFingerprint: deviceId,
            stateMacSecret: "ios-keychain-mac-secret",
            stateStore: store
        ))

        try gate.setLicense(token)
        let info = try gate.licenseInfo()
        XCTAssertEqual(info.tier, "pro")
        XCTAssertEqual(info.features, ["chat", "summarize"])

        XCTAssertThrowsError(try gate.validate(requiredFeature: "vision")) { err in
            XCTAssertEqual(err as? ModelGateError, .featureDenied)
        }

        let engine = EchoEngine()
        let out1 = try gate.infer(prompt: "hello", estimatedInputTokens: 8, maxOutputTokens: 128, requiredFeature: "chat", engine: engine)
        XCTAssertEqual(out1.text, "local-reply:hello")

        _ = try gate.infer(prompt: "second", estimatedInputTokens: 8, maxOutputTokens: 128, requiredFeature: "chat", engine: engine)

        let usage = try gate.usage()
        XCTAssertEqual(usage.requestsUsed, 2)
        XCTAssertEqual(usage.totalTokensUsed, 48)

        XCTAssertThrowsError(
            try gate.infer(prompt: "third", estimatedInputTokens: 8, maxOutputTokens: 128, requiredFeature: "chat", engine: engine)
        ) { err in
            XCTAssertEqual(err as? ModelGateError, .quotaRequestsExceeded)
        }
    }

    func testEncryptedModelWeightsAndAttestedRefresh() throws {
        final class MockAttest: AttestationProvider {
            var calls = 0
            func attest(challengeJSON: String) throws -> String {
                calls += 1
                XCTAssertTrue(challengeJSON.contains("\"license_id\""))
                return #"{"platform":"apple_app_attest","key_id":"k1","assertion":"sig"}"#
            }
        }
        final class MockSync: LeaseSyncProvider {
            let nextToken: String
            var sawAttestation = false
            init(nextToken: String) { self.nextToken = nextToken }
            func refreshLease(requestJSON: String) throws -> String {
                sawAttestation = requestJSON.contains("\"attestation\"")
                return nextToken
            }
        }

        let keys = try ModelGate.generateKeypair()
        let modelKey = try ModelGate.generateModelKey()
        let now = Int64(Date().timeIntervalSince1970)

        let payload = """
        {
          "v": 1,
          "lic_id": "lic_swift_enc",
          "app_id": "com.example.localai",
          "model_id": "phi-3-mini",
          "tier": "pro",
          "features": ["chat"],
          "model_key": "\(modelKey)",
          "issued_at": \(now),
          "expires_at": \(now + 86400 * 30),
          "lease_expires_at": \(now + 86400)
        }
        """
        let token = try ModelGate.signToken(payloadJSON: payload, secretKey: keys.secretKey)

        let rawURL = FileManager.default.temporaryDirectory.appendingPathComponent("swift_raw.bin")
        let encURL = FileManager.default.temporaryDirectory.appendingPathComponent("swift_enc.mgenc")
        defer {
            try? FileManager.default.removeItem(at: rawURL)
            try? FileManager.default.removeItem(at: encURL)
        }

        let original = Data((0..<90_000).map { UInt8($0 & 0xFF) })
        try original.write(to: rawURL)
        try ModelGate.encryptModelFile(inputPath: rawURL.path, outputPath: encURL.path, modelKey: modelKey)

        let attest = MockAttest()
        let sync = MockSync(nextToken: token)
        let gate = try ModelGate(configuration: ModelGateConfiguration(
            publicKeyBase64URL: keys.publicKey,
            appId: "com.example.localai",
            modelId: "phi-3-mini",
            leaseSync: sync,
            attestation: attest
        ))
        try gate.setLicense(token)

        let decrypted = try gate.decryptModelToMemory(encryptedPath: encURL.path)
        XCTAssertEqual(decrypted, original)

        var streamed = Data()
        try gate.decryptModelStream(encryptedPath: encURL.path) { chunk in
            streamed.append(chunk)
        }
        XCTAssertEqual(streamed, original)

        try gate.refreshLease()
        XCTAssertEqual(attest.calls, 1)
        XCTAssertTrue(sync.sawAttestation)
    }
}
