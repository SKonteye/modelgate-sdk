import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../lib/modelgate_sdk.dart';

void expect(bool condition, String message) {
  if (!condition) throw AssertionError('FAILED: $message');
}

void main() {
  final libPath = '${Directory.current.path}/../../build/libmodelgate.dylib';
  final keys = ModelGate.generateKeypair(nativeLibraryPath: libPath);
  final modelKey = ModelGate.generateModelKey(nativeLibraryPath: libPath);
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;

  final payload = jsonEncode({
    'v': 1,
    'lic_id': 'lic_flutter_1',
    'app_id': 'com.acme.flutterai',
    'model_id': 'gemma-2b-tflite',
    'tier': 'pro',
    'features': ['chat', 'summarize'],
    'model_key': modelKey,
    'issued_at': now,
    'expires_at': now + 86400 * 30,
    'lease_expires_at': now + 86400,
    'limits': {
      'max_requests': 2,
      'max_input_tokens': 512,
      'max_output_tokens': 256,
      'max_total_tokens': 2000,
    },
  });
  final token = ModelGate.signToken(payload, keys.secretKey, nativeLibraryPath: libPath);

  final store = InMemoryStateStore();
  final gate = ModelGate(ModelGateConfig(
    publicKeyBase64Url: keys.publicKey,
    appId: 'com.acme.flutterai',
    modelId: 'gemma-2b-tflite',
    stateMacSecret: 'flutter-secure-storage-secret',
    stateStore: store,
    nativeLibraryPath: libPath,
  ));

  gate.setLicense(token);
  final info = gate.licenseInfo();
  expect(info.tier == 'pro', 'tier should be pro');
  expect(info.features.contains('summarize'), 'features should include summarize');

  // 1-line wrap around ANY local model runner
  final guardedRun = gate.wrap((prompt, maxTokens) => InferenceOutput(
        text: 'flutter-local:$prompt',
        inputTokens: 6,
        outputTokens: 14,
      ));

  final out1 = guardedRun('hi flutter', estimatedInputTokens: 6, maxOutputTokens: 64, requiredFeature: 'chat');
  expect(out1.text == 'flutter-local:hi flutter', 'unexpected inference output');

  guardedRun('second call', estimatedInputTokens: 6, maxOutputTokens: 64, requiredFeature: 'chat');
  expect(gate.usage().requestsUsed == 2, 'requestsUsed should be 2');

  // 3rd call must be blocked by quota
  var blocked = false;
  try {
    guardedRun('third call', requiredFeature: 'chat');
  } on ModelGateException catch (e) {
    blocked = e.status == ModelGateStatus.quotaRequestsExceeded;
  }
  expect(blocked, '3rd request should throw quotaRequestsExceeded');

  // Protected model encryption/decryption (format-agnostic: .gguf, .tflite, .onnx, .pte)
  final tmpDir = Directory.systemTemp.createTempSync('mg_dart_');
  final rawFile = File('${tmpDir.path}/model.tflite');
  final encFile = File('${tmpDir.path}/model.tflite.mgenc');
  final sampleWeights = Uint8List.fromList(List.generate(80000, (i) => (i * 13) & 0xFF));
  rawFile.writeAsBytesSync(sampleWeights);

  ModelGate.encryptModelFile(rawFile.path, encFile.path, modelKey, nativeLibraryPath: libPath);
  final decrypted = gate.decryptModelToMemory(encFile.path);
  expect(decrypted.length == sampleWeights.length, 'decrypted length mismatch');
  expect(decrypted[1234] == sampleWeights[1234], 'decrypted content mismatch');

  tmpDir.deleteSync(recursive: true);
  gate.dispose();
  print('All ModelGate Flutter/Dart FFI tests passed!');
}
