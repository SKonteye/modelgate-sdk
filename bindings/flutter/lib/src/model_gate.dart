import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'ffi_bindings.dart';

enum ModelGateStatus {
  ok(0),
  invalidArg(1),
  invalidTokenFormat(2),
  invalidSignature(3),
  licenseExpired(4),
  leaseExpired(5),
  clockRollback(6),
  appMismatch(7),
  modelMismatch(8),
  deviceMismatch(9),
  featureDenied(10),
  quotaRequestsExceeded(11),
  quotaInputTokensExceeded(12),
  quotaOutputTokensExceeded(13),
  quotaTotalTokensExceeded(14),
  stateTampered(15),
  syncFailed(16),
  inferenceFailed(17),
  cryptoError(18),
  notInitialized(19),
  bufferTooSmall(20),
  modelKeyMissing(21),
  modelDecryptFailed(22),
  ioError(23),
  attestationFailed(24);

  final int code;
  const ModelGateStatus(this.code);

  static ModelGateStatus fromCode(int code) {
    for (final s in values) {
      if (s.code == code) return s;
    }
    return ModelGateStatus.cryptoError;
  }
}

class ModelGateException implements Exception {
  final ModelGateStatus status;
  ModelGateException(this.status);

  @override
  String toString() => 'ModelGateException(${status.name}, code=${status.code})';
}

class LicenseLimits {
  final int maxRequests;
  final int maxInputTokens;
  final int maxOutputTokens;
  final int maxTotalTokens;

  const LicenseLimits({
    required this.maxRequests,
    required this.maxInputTokens,
    required this.maxOutputTokens,
    required this.maxTotalTokens,
  });
}

class LicenseInfo {
  final String licenseId;
  final String appId;
  final String modelId;
  final String tier;
  final String deviceHash;
  final List<String> features;
  final String renewalUrl;
  final int issuedAt;
  final int expiresAt;
  final int leaseExpiresAt;
  final LicenseLimits limits;

  const LicenseInfo({
    required this.licenseId,
    required this.appId,
    required this.modelId,
    required this.tier,
    required this.deviceHash,
    required this.features,
    this.renewalUrl = '',
    required this.issuedAt,
    required this.expiresAt,
    required this.leaseExpiresAt,
    required this.limits,
  });
}

enum LicenseLifecycleState {
  notLoaded(0),
  active(1),
  expiringSoon(2),
  expired(3),
  clockRollback(4);

  final int code;
  const LicenseLifecycleState(this.code);

  static LicenseLifecycleState fromCode(int code) {
    for (final s in values) {
      if (s.code == code) return s;
    }
    return LicenseLifecycleState.notLoaded;
  }
}

class LicenseStatus {
  final LicenseLifecycleState state;
  final int secondsRemaining;
  final int daysRemaining;
  final String renewalUrl;

  const LicenseStatus({
    required this.state,
    required this.secondsRemaining,
    required this.daysRemaining,
    required this.renewalUrl,
  });
}

class UsageSnapshot {
  final int requestsUsed;
  final int totalTokensUsed;
  final int lastSeenTimestamp;

  const UsageSnapshot({
    required this.requestsUsed,
    required this.totalTokensUsed,
    required this.lastSeenTimestamp,
  });
}

class InferenceOutput {
  final String text;
  final int inputTokens;
  final int outputTokens;

  const InferenceOutput({
    required this.text,
    required this.inputTokens,
    required this.outputTokens,
  });
}

/// Plug in ANY local model format (GGUF / llama.cpp, LiteRT / TFLite, ONNX, CoreML, ExecuTorch).
abstract class ModelInferenceEngine {
  InferenceOutput run(String prompt, int maxOutputTokens);
}

class FunctionInferenceEngine implements ModelInferenceEngine {
  final InferenceOutput Function(String prompt, int maxOutputTokens) _fn;
  FunctionInferenceEngine(this._fn);

  @override
  InferenceOutput run(String prompt, int maxOutputTokens) => _fn(prompt, maxOutputTokens);
}

/// Back with `flutter_secure_storage` in production so usage state lives in Keychain/Keystore.
abstract class LicenseStateStore {
  Uint8List? read(String key);
  bool write(String key, Uint8List data);
}

class InMemoryStateStore implements LicenseStateStore {
  final Map<String, Uint8List> _map = {};

  @override
  Uint8List? read(String key) => _map[key];

  @override
  bool write(String key, Uint8List data) {
    _map[key] = Uint8List.fromList(data);
    return true;
  }
}

abstract class LeaseSyncProvider {
  String refreshLease(String requestJson);
}

abstract class AttestationProvider {
  String attest(String challengeJson);
}

class ModelGateConfig {
  final String publicKeyBase64Url;
  final String appId;
  final String modelId;
  final String? deviceFingerprint;
  final String? stateMacSecret;
  final int clockSkewToleranceSec;
  final int leaseRefreshWindowSec;
  final LicenseStateStore? stateStore;
  final LeaseSyncProvider? leaseSync;
  final AttestationProvider? attestation;
  final String? nativeLibraryPath;

  const ModelGateConfig({
    required this.publicKeyBase64Url,
    required this.appId,
    required this.modelId,
    this.deviceFingerprint,
    this.stateMacSecret,
    this.clockSkewToleranceSec = 300,
    this.leaseRefreshWindowSec = 3600,
    this.stateStore,
    this.leaseSync,
    this.attestation,
    this.nativeLibraryPath,
  });
}

class ModelGate {
  final ModelGateNative _native;
  Pointer<Void> _handle = nullptr;

  NativeCallable<ReadStateNative>? _readCb;
  NativeCallable<WriteStateNative>? _writeCb;
  NativeCallable<RefreshLeaseNative>? _syncCb;
  NativeCallable<GetAttestationNative>? _attestCb;

  ModelGate(ModelGateConfig config)
      : _native = ModelGateNative(ModelGateNative.openDefault(config.nativeLibraryPath)) {
    _check(_native.mgInit());

    final cfg = allocZeroed(sizeOf<MgConfig>()).cast<MgConfig>();
    final outStatus = allocZeroed(sizeOf<Int32>()).cast<Int32>();
    final pubPtr = toCString(config.publicKeyBase64Url);
    final appPtr = toCString(config.appId);
    final modelPtr = toCString(config.modelId);
    final devPtr =
        config.deviceFingerprint != null ? toCString(config.deviceFingerprint!) : nullptr;
    final macPtr =
        config.stateMacSecret != null ? toCString(config.stateMacSecret!) : nullptr;

    try {
      cfg.ref.publicKeyB64Url = pubPtr;
      cfg.ref.appId = appPtr;
      cfg.ref.modelId = modelPtr;
      cfg.ref.deviceFingerprint = devPtr;
      cfg.ref.stateMacSecret = macPtr;
      cfg.ref.clockSkewToleranceSec = config.clockSkewToleranceSec;
      cfg.ref.leaseRefreshWindowSec = config.leaseRefreshWindowSec;

      if (config.stateStore != null) {
        final store = config.stateStore!;
        _readCb = NativeCallable<ReadStateNative>.isolateLocal(
          (Pointer<Void> _, Pointer<Uint8> key, Pointer<Uint8> outBuf,
              Pointer<IntPtr> inOutLen) {
            final data = store.read(fromCString(key));
            if (data == null) return 1;
            if (data.length > inOutLen.value) {
              return ModelGateStatus.bufferTooSmall.code;
            }
            outBuf.asTypedList(data.length).setAll(0, data);
            inOutLen.value = data.length;
            return 0;
          },
          exceptionalReturn: 1,
        );
        _writeCb = NativeCallable<WriteStateNative>.isolateLocal(
          (Pointer<Void> _, Pointer<Uint8> key, Pointer<Uint8> data, int len) {
            final copy = Uint8List.fromList(data.asTypedList(len));
            return store.write(fromCString(key), copy) ? 0 : 1;
          },
          exceptionalReturn: 1,
        );
        cfg.ref.stateStore.readState = _readCb!.nativeFunction;
        cfg.ref.stateStore.writeState = _writeCb!.nativeFunction;
      }

      if (config.leaseSync != null) {
        final sync = config.leaseSync!;
        _syncCb = NativeCallable<RefreshLeaseNative>.isolateLocal(
          (Pointer<Void> _, Pointer<Uint8> reqJson, Pointer<Uint8> outBuf,
              Pointer<IntPtr> inOutLen) {
            final tok = sync.refreshLease(fromCString(reqJson));
            final bytes = utf8.encode(tok);
            if (bytes.length > inOutLen.value) {
              return ModelGateStatus.bufferTooSmall.code;
            }
            outBuf.asTypedList(bytes.length).setAll(0, bytes);
            inOutLen.value = bytes.length;
            return 0;
          },
          exceptionalReturn: 1,
        );
        cfg.ref.leaseSync.refreshLease = _syncCb!.nativeFunction;
      }

      if (config.attestation != null) {
        final att = config.attestation!;
        _attestCb = NativeCallable<GetAttestationNative>.isolateLocal(
          (Pointer<Void> _, Pointer<Uint8> chJson, Pointer<Uint8> outBuf,
              Pointer<IntPtr> inOutLen) {
            final json = att.attest(fromCString(chJson));
            final bytes = utf8.encode(json);
            if (bytes.length > inOutLen.value) {
              return ModelGateStatus.bufferTooSmall.code;
            }
            outBuf.asTypedList(bytes.length).setAll(0, bytes);
            inOutLen.value = bytes.length;
            return 0;
          },
          exceptionalReturn: 1,
        );
        cfg.ref.attestation.getAttestation = _attestCb!.nativeFunction;
      }

      _handle = _native.mgGateCreate(cfg, outStatus);
      _check(outStatus.value);
    } finally {
      freePtr(pubPtr);
      freePtr(appPtr);
      freePtr(modelPtr);
      freePtr(devPtr);
      freePtr(macPtr);
      freePtr(outStatus);
      freePtr(cfg);
    }
  }

  void setLicense(String token) {
    final ptr = toCString(token);
    try {
      _check(_native.mgGateSetLicense(_handle, ptr));
    } finally {
      freePtr(ptr);
    }
  }

  /// Hot-swaps a renewed license token for any configured period without restarting the app.
  void renewLicense(String newToken) {
    final ptr = toCString(newToken);
    try {
      _check(_native.mgGateRenewLicense(_handle, ptr));
    } finally {
      freePtr(ptr);
    }
  }

  LicenseStatus licenseStatus({int warningWindowDays = 30}) {
    final st = allocZeroed(sizeOf<MgLicenseStatus>()).cast<MgLicenseStatus>();
    try {
      _check(_native.mgGateGetStatus(_handle, warningWindowDays, st));
      return LicenseStatus(
        state: LicenseLifecycleState.fromCode(st.ref.state),
        secondsRemaining: st.ref.secondsRemaining,
        daysRemaining: st.ref.daysRemaining,
        renewalUrl: fromCArray(st.ref.renewalUrl, 256),
      );
    } finally {
      freePtr(st);
    }
  }

  void validate({String? requiredFeature}) {
    final ptr = requiredFeature != null ? toCString(requiredFeature) : nullptr;
    try {
      _check(_native.mgGateValidate(_handle, ptr));
    } finally {
      freePtr(ptr);
    }
  }

  void refreshLease() => _check(_native.mgGateRefreshLease(_handle));

  LicenseInfo licenseInfo() {
    final info = allocZeroed(sizeOf<MgLicenseInfo>()).cast<MgLicenseInfo>();
    try {
      _check(_native.mgGateGetLicenseInfo(_handle, info));
      final csv = fromCArray(info.ref.featuresCsv, 512);
      return LicenseInfo(
        licenseId: fromCArray(info.ref.licenseId, 128),
        appId: fromCArray(info.ref.appId, 128),
        modelId: fromCArray(info.ref.modelId, 128),
        tier: fromCArray(info.ref.tier, 64),
        deviceHash: fromCArray(info.ref.deviceHash, 128),
        features: csv.isEmpty ? const [] : csv.split(','),
        renewalUrl: fromCArray(info.ref.renewalUrl, 256),
        issuedAt: info.ref.issuedAt,
        expiresAt: info.ref.expiresAt,
        leaseExpiresAt: info.ref.leaseExpiresAt,
        limits: LicenseLimits(
          maxRequests: info.ref.limits.maxRequests,
          maxInputTokens: info.ref.limits.maxInputTokens,
          maxOutputTokens: info.ref.limits.maxOutputTokens,
          maxTotalTokens: info.ref.limits.maxTotalTokens,
        ),
      );
    } finally {
      freePtr(info);
    }
  }

  UsageSnapshot usage() {
    final u = allocZeroed(sizeOf<MgUsage>()).cast<MgUsage>();
    try {
      _check(_native.mgGateGetUsage(_handle, u));
      return UsageSnapshot(
        requestsUsed: u.ref.requestsUsed,
        totalTokensUsed: u.ref.totalTokensUsed,
        lastSeenTimestamp: u.ref.lastSeenTimestamp,
      );
    } finally {
      freePtr(u);
    }
  }

  InferenceOutput infer({
    required String prompt,
    required ModelInferenceEngine engine,
    int estimatedInputTokens = 0,
    int maxOutputTokens = 0,
    String? requiredFeature,
  }) {
    final req = allocZeroed(sizeOf<MgInferenceRequest>()).cast<MgInferenceRequest>();
    final cb = allocZeroed(sizeOf<MgInferenceCb>()).cast<MgInferenceCb>();
    final res = allocZeroed(sizeOf<MgInferenceResult>()).cast<MgInferenceResult>();
    final promptPtr = toCString(prompt);
    final featPtr = requiredFeature != null ? toCString(requiredFeature) : nullptr;

    final runCallable = NativeCallable<RunInferenceNative>.isolateLocal(
      (Pointer<Void> _,
          Pointer<Uint8> cPrompt,
          int maxOut,
          Pointer<Uint8> outTextBuf,
          Pointer<IntPtr> inOutTextLen,
          Pointer<Uint64> outInTok,
          Pointer<Uint64> outOutTok) {
        final out = engine.run(fromCString(cPrompt), maxOut);
        final bytes = utf8.encode(out.text);
        if (bytes.length > inOutTextLen.value) {
          inOutTextLen.value = bytes.length;
          return ModelGateStatus.bufferTooSmall.code;
        }
        outTextBuf.asTypedList(bytes.length).setAll(0, bytes);
        inOutTextLen.value = bytes.length;
        outInTok.value = out.inputTokens;
        outOutTok.value = out.outputTokens;
        return 0;
      },
      exceptionalReturn: 1,
    );

    try {
      req.ref.prompt = promptPtr;
      req.ref.estimatedInputTokens = estimatedInputTokens;
      req.ref.maxOutputTokens = maxOutputTokens;
      req.ref.requiredFeature = featPtr;
      cb.ref.run = runCallable.nativeFunction;

      _check(_native.mgGateInfer(_handle, req, cb, res));
      final output = InferenceOutput(
        text: fromCString(res.ref.outputText),
        inputTokens: res.ref.inputTokens,
        outputTokens: res.ref.outputTokens,
      );
      _native.mgInferenceResultFree(res);
      return output;
    } finally {
      runCallable.close();
      freePtr(promptPtr);
      freePtr(featPtr);
      freePtr(req);
      freePtr(cb);
      freePtr(res);
    }
  }

  /// Ergonomic 1-line wrapper for ANY model format (GGUF, ONNX, TFLite, ExecuTorch, custom).
  InferenceOutput Function(
    String prompt, {
    int estimatedInputTokens,
    int maxOutputTokens,
    String? requiredFeature,
  }) wrap(InferenceOutput Function(String prompt, int maxOutputTokens) runner) {
    final engine = FunctionInferenceEngine(runner);
    return (
      String prompt, {
      int estimatedInputTokens = 0,
      int maxOutputTokens = 0,
      String? requiredFeature,
    }) =>
        infer(
          prompt: prompt,
          engine: engine,
          estimatedInputTokens: estimatedInputTokens,
          maxOutputTokens: maxOutputTokens,
          requiredFeature: requiredFeature,
        );
  }

  /// Decrypts an AEAD-protected model file (any format: .gguf, .onnx, .tflite, .pte) into memory.
  Uint8List decryptModelToMemory(String encryptedPath) {
    final pathPtr = toCString(encryptedPath);
    final outBufPtr = allocZeroed(sizeOf<Pointer<Uint8>>()).cast<Pointer<Uint8>>();
    final outLenPtr = allocZeroed(sizeOf<IntPtr>()).cast<IntPtr>();
    try {
      _check(_native.mgGateDecryptModelToMemory(_handle, pathPtr, outBufPtr, outLenPtr));
      final buf = outBufPtr.value;
      final len = outLenPtr.value;
      final copy = Uint8List.fromList(buf.asTypedList(len));
      _native.mgFreeSecureBuffer(buf, len);
      return copy;
    } finally {
      freePtr(pathPtr);
      freePtr(outBufPtr);
      freePtr(outLenPtr);
    }
  }

  void dispose() {
    if (_handle != nullptr) {
      _native.mgGateDestroy(_handle);
      _handle = nullptr;
    }
    _readCb?.close();
    _writeCb?.close();
    _syncCb?.close();
    _attestCb?.close();
  }

  void _check(int code) {
    if (code != 0) throw ModelGateException(ModelGateStatus.fromCode(code));
  }

  /// Zero-boilerplate 1-call setup for Flutter & Dart apps.
  static ModelGate quickStart({
    required String publicKey,
    required String license,
    String appId = '*',
    String modelId = '*',
    String? deviceId,
    LicenseStateStore? stateStore,
    LeaseSyncProvider? leaseSync,
    AttestationProvider? attestation,
    String? nativeLibraryPath,
  }) {
    final gate = ModelGate(ModelGateConfig(
      publicKeyBase64Url: publicKey,
      appId: appId,
      modelId: modelId,
      deviceFingerprint: deviceId,
      stateStore: stateStore ?? InMemoryStateStore(),
      leaseSync: leaseSync,
      attestation: attestation,
      nativeLibraryPath: nativeLibraryPath,
    ));
    gate.setLicense(license);
    return gate;
  }

  // Static dev/test helpers
  static ({String publicKey, String secretKey}) generateKeypair(
      {String? nativeLibraryPath}) {
    final n = ModelGateNative(ModelGateNative.openDefault(nativeLibraryPath));
    final pub = allocZeroed(128);
    final sec = allocZeroed(256);
    try {
      final st = n.mgKeygen(pub, 128, sec, 256);
      if (st != 0) throw ModelGateException(ModelGateStatus.fromCode(st));
      return (publicKey: fromCString(pub), secretKey: fromCString(sec));
    } finally {
      freePtr(pub);
      freePtr(sec);
    }
  }

  static String generateModelKey({String? nativeLibraryPath}) {
    final n = ModelGateNative(ModelGateNative.openDefault(nativeLibraryPath));
    final key = allocZeroed(128);
    try {
      final st = n.mgGenerateModelKey(key, 128);
      if (st != 0) throw ModelGateException(ModelGateStatus.fromCode(st));
      return fromCString(key);
    } finally {
      freePtr(key);
    }
  }

  static void encryptModelFile(
    String inputPath,
    String outputPath,
    String modelKey, {
    String? nativeLibraryPath,
  }) {
    final n = ModelGateNative(ModelGateNative.openDefault(nativeLibraryPath));
    final i = toCString(inputPath);
    final o = toCString(outputPath);
    final k = toCString(modelKey);
    try {
      final st = n.mgEncryptModelFile(i, o, k);
      if (st != 0) throw ModelGateException(ModelGateStatus.fromCode(st));
    } finally {
      freePtr(i);
      freePtr(o);
      freePtr(k);
    }
  }

  static String signToken(String payloadJson, String secretKey,
      {String? nativeLibraryPath}) {
    final n = ModelGateNative(ModelGateNative.openDefault(nativeLibraryPath));
    final p = toCString(payloadJson);
    final s = toCString(secretKey);
    final out = allocZeroed(8192);
    try {
      final st = n.mgSignToken(p, s, out, 8192);
      if (st != 0) throw ModelGateException(ModelGateStatus.fromCode(st));
      return fromCString(out);
    } finally {
      freePtr(p);
      freePtr(s);
      freePtr(out);
    }
  }
}
