import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

// Zero-dependency libc allocator helpers
final DynamicLibrary _stdlib = Platform.isWindows
    ? DynamicLibrary.open('ucrtbase.dll')
    : DynamicLibrary.process();

final Pointer<Void> Function(int) _calloc = _stdlib
    .lookup<NativeFunction<Pointer<Void> Function(IntPtr)>>('malloc')
    .asFunction();

final void Function(Pointer<Void>) _free = _stdlib
    .lookup<NativeFunction<Void Function(Pointer<Void>)>>('free')
    .asFunction();

Pointer<Uint8> allocZeroed(int byteCount) {
  final ptr = _calloc(byteCount).cast<Uint8>();
  if (ptr == nullptr) throw StateError('Native allocation failed');
  ptr.asTypedList(byteCount).fillRange(0, byteCount, 0);
  return ptr;
}

void freePtr(Pointer ptr) {
  if (ptr != nullptr) _free(ptr.cast<Void>());
}

Pointer<Uint8> toCString(String s) {
  final bytes = utf8.encode(s);
  final ptr = allocZeroed(bytes.length + 1);
  ptr.asTypedList(bytes.length).setAll(0, bytes);
  ptr[bytes.length] = 0;
  return ptr;
}

String fromCString(Pointer<Uint8> ptr, [int? maxLen]) {
  if (ptr == nullptr) return '';
  final bytes = <int>[];
  var i = 0;
  while (maxLen == null || i < maxLen) {
    final b = ptr[i];
    if (b == 0) break;
    bytes.add(b);
    i++;
  }
  return utf8.decode(bytes, allowMalformed: true);
}

String fromCArray(Array<Uint8> arr, int maxLen) {
  final bytes = <int>[];
  for (var i = 0; i < maxLen; i++) {
    final b = arr[i];
    if (b == 0) break;
    bytes.add(b);
  }
  return utf8.decode(bytes, allowMalformed: true);
}

// C struct definitions matching core/include/modelgate.h

final class MgLimits extends Struct {
  @Uint64()
  external int maxRequests;
  @Uint64()
  external int maxInputTokens;
  @Uint64()
  external int maxOutputTokens;
  @Uint64()
  external int maxTotalTokens;
}

final class MgUsage extends Struct {
  @Uint64()
  external int requestsUsed;
  @Uint64()
  external int totalTokensUsed;
  @Int64()
  external int lastSeenTimestamp;
}

final class MgLicenseInfo extends Struct {
  @Array(128)
  external Array<Uint8> licenseId;
  @Array(128)
  external Array<Uint8> appId;
  @Array(128)
  external Array<Uint8> modelId;
  @Array(64)
  external Array<Uint8> tier;
  @Array(128)
  external Array<Uint8> deviceHash;
  @Array(512)
  external Array<Uint8> featuresCsv;
  @Array(256)
  external Array<Uint8> renewalUrl;
  @Int64()
  external int issuedAt;
  @Int64()
  external int expiresAt;
  @Int64()
  external int leaseExpiresAt;
  external MgLimits limits;
}

final class MgLicenseStatus extends Struct {
  @Int32()
  external int state;
  @Int64()
  external int secondsRemaining;
  @Int32()
  external int daysRemaining;
  @Array(256)
  external Array<Uint8> renewalUrl;
}

final class MgInferenceRequest extends Struct {
  external Pointer<Uint8> prompt;
  @Uint64()
  external int estimatedInputTokens;
  @Uint64()
  external int maxOutputTokens;
  external Pointer<Uint8> requiredFeature;
}

final class MgInferenceResult extends Struct {
  external Pointer<Uint8> outputText;
  @Uint64()
  external int inputTokens;
  @Uint64()
  external int outputTokens;
}

typedef ReadStateNative = Int32 Function(
    Pointer<Void>, Pointer<Uint8>, Pointer<Uint8>, Pointer<IntPtr>);
typedef WriteStateNative = Int32 Function(
    Pointer<Void>, Pointer<Uint8>, Pointer<Uint8>, IntPtr);
typedef RefreshLeaseNative = Int32 Function(
    Pointer<Void>, Pointer<Uint8>, Pointer<Uint8>, Pointer<IntPtr>);
typedef NowUnixNative = Int64 Function(Pointer<Void>);
typedef GetAttestationNative = Int32 Function(
    Pointer<Void>, Pointer<Uint8>, Pointer<Uint8>, Pointer<IntPtr>);
typedef RunInferenceNative = Int32 Function(
    Pointer<Void>,
    Pointer<Uint8>,
    Uint64,
    Pointer<Uint8>,
    Pointer<IntPtr>,
    Pointer<Uint64>,
    Pointer<Uint64>);

final class MgStateStoreCb extends Struct {
  external Pointer<Void> userData;
  external Pointer<NativeFunction<ReadStateNative>> readState;
  external Pointer<NativeFunction<WriteStateNative>> writeState;
}

final class MgLeaseSyncCb extends Struct {
  external Pointer<Void> userData;
  external Pointer<NativeFunction<RefreshLeaseNative>> refreshLease;
}

final class MgClockCb extends Struct {
  external Pointer<Void> userData;
  external Pointer<NativeFunction<NowUnixNative>> nowUnixSec;
}

final class MgAttestationCb extends Struct {
  external Pointer<Void> userData;
  external Pointer<NativeFunction<GetAttestationNative>> getAttestation;
}

final class MgInferenceCb extends Struct {
  external Pointer<Void> userData;
  external Pointer<NativeFunction<RunInferenceNative>> run;
}

final class MgConfig extends Struct {
  external Pointer<Uint8> publicKeyB64Url;
  external Pointer<Uint8> appId;
  external Pointer<Uint8> modelId;
  external Pointer<Uint8> deviceFingerprint;
  external Pointer<Uint8> stateMacSecret;
  @Int64()
  external int clockSkewToleranceSec;
  @Int64()
  external int leaseRefreshWindowSec;
  external MgStateStoreCb stateStore;
  external MgLeaseSyncCb leaseSync;
  external MgClockCb clock;
  external MgAttestationCb attestation;
}

class ModelGateNative {
  final DynamicLibrary lib;

  late final int Function() mgInit = lib
      .lookup<NativeFunction<Int32 Function()>>('mg_init')
      .asFunction();

  late final Pointer<Void> Function(Pointer<MgConfig>, Pointer<Int32>) mgGateCreate =
      lib
          .lookup<
              NativeFunction<
                  Pointer<Void> Function(Pointer<MgConfig>, Pointer<Int32>)>>(
              'mg_gate_create')
          .asFunction();

  late final void Function(Pointer<Void>) mgGateDestroy = lib
      .lookup<NativeFunction<Void Function(Pointer<Void>)>>('mg_gate_destroy')
      .asFunction();

  late final int Function(Pointer<Void>, Pointer<Uint8>) mgGateSetLicense = lib
      .lookup<NativeFunction<Int32 Function(Pointer<Void>, Pointer<Uint8>)>>(
          'mg_gate_set_license')
      .asFunction();

  late final int Function(Pointer<Void>, Pointer<Uint8>) mgGateRenewLicense = lib
      .lookup<NativeFunction<Int32 Function(Pointer<Void>, Pointer<Uint8>)>>(
          'mg_gate_renew_license')
      .asFunction();

  late final int Function(Pointer<Void>, int, Pointer<MgLicenseStatus>)
      mgGateGetStatus = lib
          .lookup<
              NativeFunction<
                  Int32 Function(
                      Pointer<Void>, Int32, Pointer<MgLicenseStatus>)>>(
              'mg_gate_get_status')
          .asFunction();

  late final int Function(Pointer<Void>, Pointer<Uint8>) mgGateValidate = lib
      .lookup<NativeFunction<Int32 Function(Pointer<Void>, Pointer<Uint8>)>>(
          'mg_gate_validate')
      .asFunction();

  late final int Function(Pointer<Void>) mgGateRefreshLease = lib
      .lookup<NativeFunction<Int32 Function(Pointer<Void>)>>(
          'mg_gate_refresh_lease')
      .asFunction();

  late final int Function(Pointer<Void>, Pointer<MgLicenseInfo>)
      mgGateGetLicenseInfo = lib
          .lookup<
              NativeFunction<
                  Int32 Function(Pointer<Void>, Pointer<MgLicenseInfo>)>>(
              'mg_gate_get_license_info')
          .asFunction();

  late final int Function(Pointer<Void>, Pointer<MgUsage>) mgGateGetUsage = lib
      .lookup<NativeFunction<Int32 Function(Pointer<Void>, Pointer<MgUsage>)>>(
          'mg_gate_get_usage')
      .asFunction();

  late final int Function(Pointer<Void>, Pointer<MgInferenceRequest>,
          Pointer<MgInferenceCb>, Pointer<MgInferenceResult>) mgGateInfer =
      lib
          .lookup<
              NativeFunction<
                  Int32 Function(
                      Pointer<Void>,
                      Pointer<MgInferenceRequest>,
                      Pointer<MgInferenceCb>,
                      Pointer<MgInferenceResult>)>>('mg_gate_infer')
          .asFunction();

  late final void Function(Pointer<MgInferenceResult>) mgInferenceResultFree =
      lib
          .lookup<NativeFunction<Void Function(Pointer<MgInferenceResult>)>>(
              'mg_inference_result_free')
          .asFunction();

  late final int Function(Pointer<Uint8>, int, Pointer<Uint8>, int) mgKeygen =
      lib
          .lookup<
              NativeFunction<
                  Int32 Function(
                      Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr)>>(
              'mg_keygen')
          .asFunction();

  late final int Function(Pointer<Uint8>, Pointer<Uint8>, int) mgHashDeviceId =
      lib
          .lookup<
              NativeFunction<
                  Int32 Function(Pointer<Uint8>, Pointer<Uint8>, IntPtr)>>(
              'mg_hash_device_id')
          .asFunction();

  late final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>, int)
      mgSignToken = lib
          .lookup<
              NativeFunction<
                  Int32 Function(Pointer<Uint8>, Pointer<Uint8>,
                      Pointer<Uint8>, IntPtr)>>('mg_sign_token')
          .asFunction();

  late final int Function(Pointer<Uint8>, int) mgGenerateModelKey = lib
      .lookup<NativeFunction<Int32 Function(Pointer<Uint8>, IntPtr)>>(
          'mg_generate_model_key')
      .asFunction();

  late final int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>)
      mgEncryptModelFile = lib
          .lookup<
              NativeFunction<
                  Int32 Function(
                      Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>)>>(
              'mg_encrypt_model_file')
          .asFunction();

  late final int Function(
          Pointer<Void>, Pointer<Uint8>, Pointer<Pointer<Uint8>>, Pointer<IntPtr>)
      mgGateDecryptModelToMemory = lib
          .lookup<
              NativeFunction<
                  Int32 Function(Pointer<Void>, Pointer<Uint8>,
                      Pointer<Pointer<Uint8>>, Pointer<IntPtr>)>>(
              'mg_gate_decrypt_model_to_memory')
          .asFunction();

  late final void Function(Pointer<Uint8>, int) mgFreeSecureBuffer = lib
      .lookup<NativeFunction<Void Function(Pointer<Uint8>, IntPtr)>>(
          'mg_free_secure_buffer')
      .asFunction();

  ModelGateNative(this.lib);

  static DynamicLibrary openDefault([String? overridePath]) {
    if (overridePath != null && overridePath.isNotEmpty) {
      return DynamicLibrary.open(overridePath);
    }
    if (Platform.isIOS) return DynamicLibrary.process();
    if (Platform.isMacOS) return DynamicLibrary.open('libmodelgate.dylib');
    if (Platform.isAndroid || Platform.isLinux) {
      return DynamicLibrary.open('libmodelgate.so');
    }
    if (Platform.isWindows) return DynamicLibrary.open('modelgate.dll');
    throw UnsupportedError('Unsupported platform: ${Platform.operatingSystem}');
  }
}
