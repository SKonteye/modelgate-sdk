export const ModelGateStatus = {
  OK: 0,
  INVALID_ARG: 1,
  INVALID_TOKEN_FORMAT: 2,
  INVALID_SIGNATURE: 3,
  LICENSE_EXPIRED: 4,
  LEASE_EXPIRED: 5,
  CLOCK_ROLLBACK: 6,
  APP_MISMATCH: 7,
  MODEL_MISMATCH: 8,
  DEVICE_MISMATCH: 9,
  FEATURE_DENIED: 10,
  QUOTA_REQUESTS_EXCEEDED: 11,
  QUOTA_INPUT_TOKENS_EXCEEDED: 12,
  QUOTA_OUTPUT_TOKENS_EXCEEDED: 13,
  QUOTA_TOTAL_TOKENS_EXCEEDED: 14,
  STATE_TAMPERED: 15,
  SYNC_FAILED: 16,
  INFERENCE_FAILED: 17,
  CRYPTO_ERROR: 18,
  NOT_INITIALIZED: 19,
  BUFFER_TOO_SMALL: 20,
  MODEL_KEY_MISSING: 21,
  MODEL_DECRYPT_FAILED: 22,
  IO_ERROR: 23,
  ATTESTATION_FAILED: 24,
} as const;

export type ModelGateStatus = (typeof ModelGateStatus)[keyof typeof ModelGateStatus];

export class ModelGateError extends Error {
  readonly status: ModelGateStatus;
  constructor(status: ModelGateStatus, message?: string) {
    super(message ?? `ModelGate error (code=${status})`);
    this.name = "ModelGateError";
    this.status = status;
  }
}

export interface LicenseLimits {
  maxRequests: number;
  maxInputTokens: number;
  maxOutputTokens: number;
  maxTotalTokens: number;
}

export interface LicenseInfo {
  licenseId: string;
  appId: string;
  modelId: string;
  tier: string;
  deviceHash: string;
  features: string[];
  renewalUrl: string;
  issuedAt: number;
  expiresAt: number;
  leaseExpiresAt: number;
  limits: LicenseLimits;
}

export const LicenseLifecycleState = {
  NOT_LOADED: "not_loaded",
  ACTIVE: "active",
  EXPIRING_SOON: "expiring_soon",
  EXPIRED: "expired",
  CLOCK_ROLLBACK: "clock_rollback",
} as const;

export type LicenseLifecycleState =
  (typeof LicenseLifecycleState)[keyof typeof LicenseLifecycleState];

export interface LicenseStatus {
  state: LicenseLifecycleState;
  secondsRemaining: number;
  daysRemaining: number;
  renewalUrl: string;
}

export interface UsageSnapshot {
  requestsUsed: number;
  totalTokensUsed: number;
  lastSeenTimestamp: number;
}

export interface InferenceOutput {
  text: string;
  inputTokens: number;
  outputTokens: number;
}

export interface InferenceOptions {
  estimatedInputTokens?: number;
  maxOutputTokens?: number;
  requiredFeature?: string;
}

/** Plug in ANY local model runtime (llama.rn, TFLite, ONNX, ExecuTorch, WebLLM, Transformers.js). */
export type InferenceRunner = (
  prompt: string,
  maxOutputTokens: number
) => Promise<InferenceOutput> | InferenceOutput;

export interface LicenseStateStore {
  read(key: string): Promise<string | null> | string | null;
  write(key: string, value: string): Promise<void> | void;
}

export interface LeaseSyncProvider {
  refreshLease(requestJson: string): Promise<string>;
}

export interface AttestationProvider {
  attest(challengeJson: string): Promise<string>;
}

export interface ModelGateConfig {
  publicKeyBase64Url: string;
  appId: string;
  modelId: string;
  deviceFingerprint?: string;
  stateMacSecret?: string;
  clockSkewToleranceSec?: number;
  leaseRefreshWindowSec?: number;
  stateStore?: LicenseStateStore;
  leaseSync?: LeaseSyncProvider;
  attestation?: AttestationProvider;
  nowUnixSec?: () => number;
}
