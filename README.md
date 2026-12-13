# ModelGate SDK

A cross-platform, runtime-agnostic mobile SDK for licensing and enforcing usage limits on local on-device AI models (llama.cpp, MLX, CoreML, LiteRT, ONNX Runtime, ExecuTorch, WebLLM, etc.).

## 3-Line Quick Start

Run the full interactive end-to-end demo (starts the hybrid license server, mints a signed license, enforces quotas & features, refreshes the lease, and tests revocation):

```bash
node demo/run_demo.mjs
```

Or run `./quickstart.sh` to generate a keypair and sample signed license token in 1 second, then drop it into your app:

**React Native / React / TypeScript**
```ts
import { protectModel, fromLlamaRn } from '@modelgate/react-native';

const run = await protectModel({ publicKey, license }, fromLlamaRn(llamaContext));
const reply = await run('Summarize this note');
```

**Flutter / Dart**
```dart
import 'package:modelgate_sdk/modelgate_sdk.dart';

final gate = ModelGate.quickStart(publicKey: publicKey, license: license);
final run = gate.wrap((prompt, maxTokens) => myModel.generate(prompt, maxTokens));
final reply = run('Summarize this note');
```

**iOS / Swift** *(auto-wires Keychain + per-install MAC secret)*
```swift
import ModelGate

let gate = try ModelGate.quickStart(publicKey: publicKey, license: license)
let run = gate.wrap { prompt, maxTokens in try myModel.generate(prompt, maxTokens) }
let reply = try run("Summarize this note", 256, nil)
```

**Android / Kotlin** *(auto-wires Android Keystore + EncryptedSharedPreferences)*
```kotlin
import com.modelgate.sdk.*

val gate = ModelGate.quickStart(context, publicKey = publicKey, license = license)
val run = gate.wrap { prompt, maxTokens -> myModel.generate(prompt, maxTokens) }
val reply = run("Summarize this note", 256, null)
```

## Architecture

```
+-------------------------------------------------------------------+
|  Mobile / Web App (Swift / Kotlin / Flutter / React Native / Web) |
|   - 1-line `.wrap(...)` around ANY model format                   |
|     (GGUF, ONNX, LiteRT/TFLite, CoreML, MLX, ExecuTorch, WebLLM)  |
|   - Keychain / Android Keystore state & per-install MAC secret    |
|   - App Attest / Play Integrity device attestation                |
+---------------------------------+---------------------------------+
                                  |
    Swift / Kotlin JNI / Dart FFI / RN Bridge / WebCrypto TS Core
                                  v
+-------------------------------------------------------------------+
|  ModelGate Core (C++17 + Stable C ABI, libsodium)                 |
|   - Ed25519 signed license & offline lease verification           |
|   - App, Model, and SHA-256 Device binding                        |
|   - Feature tier gating & per-lease request/token quotas          |
|   - Clock rollback detection (monotonic high-water mark)          |
|   - BLAKE2b MAC-authenticated local usage state                   |
|   - Hybrid lease refresh (proactive + on-expiry)                  |
+-------------------------------------------------------------------+
```

## License Token Format

Tokens use a compact, JWS-like format:

```
MG1.<base64url(payload_json)>.<base64url(ed25519_signature)>
```

Example payload:

```json
{
  "v": 1,
  "lic_id": "lic_001",
  "app_id": "com.acme.localai",
  "model_id": "llama-3.2-3b-q4",
  "device_hash": "<sha256-hex-of-device-id>",
  "tier": "pro",
  "features": ["chat", "vision"],
  "issued_at": 1735000000,
  "expires_at": 1737592000,
  "lease_expires_at": 1735086400,
  "limits": {
    "max_requests": 500,
    "max_input_tokens": 4096,
    "max_output_tokens": 1024,
    "max_total_tokens": 250000
  }
}
```

## Quick Start

### 1. Build C++ Core, CLI, and Run Tests

Requires `cmake`, a C++17 compiler, and `libsodium` (`brew install libsodium` on macOS).

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

### 2. Mint & Verify a License with `mg-cli`

```bash
./build/mg-cli keygen
./build/mg-cli issue \
  --secret <SECRET_KEY> \
  --lic-id lic_001 \
  --app-id com.acme.localai \
  --model-id llama-3.2-3b \
  --device-id ios-device-uuid \
  --tier pro \
  --features chat,summarize \
  --ttl-days 30 \
  --lease-hours 24 \
  --max-requests 100 \
  --max-total-tokens 50000
```

### 3. Run Swift SDK Tests

```bash
cd bindings/swift
swift test
```

### 4. Run Flutter / Dart FFI & React Native / TypeScript Tests

```bash
# Flutter / Dart FFI
cd bindings/flutter && dart run test/modelgate_test.dart

# React Native / React / Node TypeScript (cross-tests tokens minted by C++ mg-cli)
cd bindings/react-native && node --test test/modelgate.test.ts
```

### 5. Run the Reference Hybrid License Server

```bash
node server/license_server.mjs
```

## Integrating a Local Model Engine

### Swift (iOS / macOS)

```swift
import ModelGate

final class LlamaCppEngine: ModelInferenceEngine {
    func run(prompt: String, maxOutputTokens: UInt64) throws -> InferenceOutput {
        // Call your llama.cpp / MLX / CoreML runner here
        return InferenceOutput(text: "...", inputTokens: 12, outputTokens: 42)
    }
}

let gate = try ModelGate(configuration: ModelGateConfiguration(
    publicKeyBase64URL: "<EMBEDDED_ED25519_PUBLIC_KEY>",
    appId: Bundle.main.bundleIdentifier!,
    modelId: "llama-3.2-3b",
    deviceFingerprint: UIDevice.current.identifierForVendor?.uuidString,
    stateMacSecret: keychainSecret,
    stateStore: myKeychainStateStore,
    leaseSync: myURLSessionLeaseSync
))

try gate.setLicense(signedToken)
let output = try gate.infer(
    prompt: "Summarize this note",
    estimatedInputTokens: 12,
    maxOutputTokens: 256,
    requiredFeature: "summarize",
    engine: llamaEngine
)
```

### Kotlin (Android)

```kotlin
val gate = ModelGate(ModelGateConfig(
    publicKeyBase64Url = "<EMBEDDED_ED25519_PUBLIC_KEY>",
    appId = context.packageName,
    modelId = "llama-3.2-3b",
    deviceFingerprint = androidDeviceId,
    stateMacSecret = keystoreDerivedSecret,
    stateStore = encryptedPrefsStateStore,
    leaseSync = okHttpLeaseSync
))

gate.setLicense(signedToken)
val output = gate.infer(
    prompt = "Summarize this note",
    estimatedInputTokens = 12,
    maxOutputTokens = 256,
    requiredFeature = "summarize",
    engine = myLocalEngine
)
```

### Flutter / Dart (iOS, Android, macOS, Linux, Windows via `dart:ffi`)

```dart
import 'package:modelgate_sdk/modelgate_sdk.dart';

final gate = ModelGate(ModelGateConfig(
  publicKeyBase64Url: '<EMBEDDED_ED25519_PUBLIC_KEY>',
  appId: 'com.acme.flutterai',
  modelId: 'gemma-2b-tflite',
  stateStore: myFlutterSecureStorageStore,
  leaseSync: myLeaseSync,
));
gate.setLicense(signedToken);

// 1-line wrap around ANY local runner (llama_cpp_dart, tflite_flutter, onnxruntime)
final run = gate.wrap((prompt, maxTokens) => InferenceOutput(
  text: myLocalModel.generate(prompt, maxTokens: maxTokens),
  inputTokens: 12,
  outputTokens: 48,
));

final out = run('Summarize this note', requiredFeature: 'summarize');
// Decrypt any protected model file (.gguf, .tflite, .onnx, .pte) directly into memory:
final weightsBytes = gate.decryptModelToMemory('/path/to/model.mgenc');
```

### React Native & React (iOS, Android, Expo, Web)

```tsx
import { ModelGate, fromLlamaRn, fromChatCompletion, fromTensorModel } from '@modelgate/react-native';
import { useModelGate } from '@modelgate/react-native/react';

// Works with ANY format:
const llamaRunner = fromLlamaRn(llamaContext);              // GGUF (llama.rn)
const webRunner   = fromChatCompletion(p => webllm.chat(p)); // WebLLM / Transformers.js / Ollama
const onnxRunner  = fromTensorModel({ encode, run, decode }); // ONNX / TFLite / ExecuTorch

// React / React Native hook:
const { infer, licenseInfo, usage, isReady, error } = useModelGate(config, signedToken, llamaRunner);
const reply = await infer('Summarize this note', { requiredFeature: 'summarize' });
```

## Production Security Features (Built-In)

- **Keychain / Keystore State Persistence**:
  - **iOS/macOS**: `KeychainStateStore` (uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) in `bindings/swift/Sources/ModelGate/AppleSecurity.swift`.
  - **Android**: `EncryptedPrefsStateStore` (AndroidX `EncryptedSharedPreferences` + hardware-backed Android Keystore `MasterKey`) in `bindings/android/src/main/kotlin/com/modelgate/sdk/AndroidSecurity.kt`.
- **Per-Install State MAC Secret**:
  - **iOS/macOS**: `KeychainSecretProvider.getOrCreateStateMacSecret()` generates a 32-byte `SecRandomCopyBytes` secret stored in Keychain.
  - **Android**: `AndroidKeystoreSecretProvider.getOrCreateStateMacSecret(context)` generates a 32-byte `SecureRandom` secret stored in encrypted prefs.
- **Hardware Device Attestation**:
  - **iOS**: `AppAttestProvider` wraps `DCAppAttestService` and binds a `SHA-256(license_id:app_id:device_hash:timestamp)` nonce into every `/v1/leases/refresh` call.
  - **Android**: `PlayIntegrityAttestationProvider` wraps Google Play Integrity `IntegrityManager` with the same nonce binding.
  - **Server**: `server/license_server.mjs` validates attestation structure, platform, nonce binding, and timestamp freshness (set `REQUIRE_ATTESTATION=1` to enforce globally).
- **Model Weight AEAD Protection (`crypto_secretstream_xchacha20poly1305`)**:
  - Encrypt raw GGUF/ONNX/CoreML model files at build time with `mg-cli model-keygen` and `mg-cli encrypt-model --in raw.gguf --out model.mgenc --key <MODEL_KEY>`.
  - Deliver `<MODEL_KEY>` inside the signed license (`--model-key <MODEL_KEY>`) and decrypt directly into memory or stream chunks via `decryptModelToMemory` / `decryptModelStream` (zeroing key and buffer memory with `sodium_memzero` on release).
