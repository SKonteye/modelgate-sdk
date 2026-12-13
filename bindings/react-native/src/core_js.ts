import {
  type InferenceOptions,
  type InferenceOutput,
  type InferenceRunner,
  type LicenseInfo,
  LicenseLifecycleState,
  type LicenseStateStore,
  type LicenseStatus,
  type ModelGateConfig,
  ModelGateError,
  ModelGateStatus,
  type UsageSnapshot,
} from "./types.ts";

const TOKEN_PREFIX = "MG1.";

// 12-byte SPKI header prefix for raw 32-byte Ed25519 public keys (RFC 8410)
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

function b64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(padded, "base64"));
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacHex(payload: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(payload));
  return bytesToHex(new Uint8Array(sig));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export class InMemoryStateStore implements LicenseStateStore {
  private map = new Map<string, string>();
  read(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  write(key: string, value: string): void {
    this.map.set(key, value);
  }
}

interface PersistedState {
  req: number;
  tok: number;
  ts: number;
  iat: number;
  exp: number;
  lexp: number;
}

/**
 * Cross-platform ModelGate engine (wire-compatible with the C++ core MG1.<payload>.<sig> format).
 * Runs natively in React Native (via WebCrypto / quick-crypto or the native TurboModule bridge),
 * React Web, Expo, Electron, and Node.js.
 */
export class ModelGate {
  private readonly config: ModelGateConfig;
  private readonly store: LicenseStateStore;
  private readonly skewTolerance: number;
  private readonly refreshWindow: number;
  private pubCryptoKey: CryptoKey | null = null;
  private deviceHash = "";
  private macSecret = "";
  private claims: LicenseInfo | null = null;
  private state: PersistedState = { req: 0, tok: 0, ts: 0, iat: 0, exp: 0, lexp: 0 };

  constructor(config: ModelGateConfig) {
    this.config = config;
    this.store = config.stateStore ?? new InMemoryStateStore();
    this.skewTolerance = config.clockSkewToleranceSec ?? 300;
    this.refreshWindow = config.leaseRefreshWindowSec ?? 3600;
  }

  private now(): number {
    return this.config.nowUnixSec
      ? this.config.nowUnixSec()
      : Math.floor(Date.now() / 1000);
  }

  private async ensureCryptoReady(): Promise<void> {
    if (this.pubCryptoKey) return;
    const rawPub = b64UrlToBytes(this.config.publicKeyBase64Url);
    if (rawPub.length !== 32) {
      throw new ModelGateError(ModelGateStatus.INVALID_ARG, "Invalid Ed25519 public key length");
    }
    const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + rawPub.length);
    spki.set(ED25519_SPKI_PREFIX, 0);
    spki.set(rawPub, ED25519_SPKI_PREFIX.length);
    this.pubCryptoKey = await globalThis.crypto.subtle.importKey(
      "spki",
      spki,
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    if (this.config.deviceFingerprint) {
      this.deviceHash = await sha256Hex(this.config.deviceFingerprint);
    }
    this.macSecret =
      this.config.stateMacSecret ??
      `${this.config.publicKeyBase64Url}:${this.config.appId}:${this.deviceHash}`;
  }

  private async loadState(licId: string): Promise<PersistedState> {
    const raw = await this.store.read(`mg_state_${licId}`);
    if (!raw) return { req: 0, tok: 0, ts: 0, iat: 0, exp: 0, lexp: 0 };
    const sep = raw.indexOf("|");
    if (sep <= 0) throw new ModelGateError(ModelGateStatus.STATE_TAMPERED);
    const mac = raw.slice(0, sep);
    const payload = raw.slice(sep + 1);
    const expected = await hmacHex(payload, this.macSecret);
    if (!constantTimeEqual(mac, expected)) {
      throw new ModelGateError(ModelGateStatus.STATE_TAMPERED);
    }
    return JSON.parse(payload) as PersistedState;
  }

  private async saveState(licId: string, st: PersistedState): Promise<void> {
    const payload = JSON.stringify(st);
    const mac = await hmacHex(payload, this.macSecret);
    await this.store.write(`mg_state_${licId}`, `${mac}|${payload}`);
  }

  async setLicense(token: string): Promise<void> {
    await this.ensureCryptoReady();
    if (!token.startsWith(TOKEN_PREFIX)) {
      throw new ModelGateError(ModelGateStatus.INVALID_TOKEN_FORMAT);
    }
    const rest = token.slice(TOKEN_PREFIX.length);
    const parts = rest.split(".");
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      throw new ModelGateError(ModelGateStatus.INVALID_TOKEN_FORMAT);
    }
    const [payloadB64, sigB64] = parts;
    const sigBytes = b64UrlToBytes(sigB64);
    const payloadAscii = new TextEncoder().encode(payloadB64);

    const valid = await globalThis.crypto.subtle.verify(
      "Ed25519",
      this.pubCryptoKey!,
      sigBytes,
      payloadAscii
    );
    if (!valid) throw new ModelGateError(ModelGateStatus.INVALID_SIGNATURE);

    const payloadJson = new TextDecoder().decode(b64UrlToBytes(payloadB64));
    const parsed = JSON.parse(payloadJson);
    if (parsed.v !== 1 || !parsed.lic_id || !parsed.app_id || !parsed.model_id) {
      throw new ModelGateError(ModelGateStatus.INVALID_TOKEN_FORMAT);
    }

    if (parsed.app_id !== "*" && parsed.app_id !== this.config.appId) {
      throw new ModelGateError(ModelGateStatus.APP_MISMATCH);
    }
    if (parsed.model_id !== "*" && parsed.model_id !== this.config.modelId) {
      throw new ModelGateError(ModelGateStatus.MODEL_MISMATCH);
    }
    if (parsed.device_hash && !constantTimeEqual(parsed.device_hash, this.deviceHash)) {
      throw new ModelGateError(ModelGateStatus.DEVICE_MISMATCH);
    }

    const info: LicenseInfo = {
      licenseId: parsed.lic_id,
      appId: parsed.app_id,
      modelId: parsed.model_id,
      tier: parsed.tier ?? "standard",
      deviceHash: parsed.device_hash ?? "",
      features: Array.isArray(parsed.features) ? parsed.features : [],
      renewalUrl: parsed.renewal_url ?? "",
      issuedAt: Number(parsed.issued_at ?? 0),
      expiresAt: Number(parsed.expires_at ?? 0),
      leaseExpiresAt: Number(parsed.lease_expires_at ?? 0),
      limits: {
        maxRequests: Number(parsed.limits?.max_requests ?? 0),
        maxInputTokens: Number(parsed.limits?.max_input_tokens ?? 0),
        maxOutputTokens: Number(parsed.limits?.max_output_tokens ?? 0),
        maxTotalTokens: Number(parsed.limits?.max_total_tokens ?? 0),
      },
    };

    const loaded = await this.loadState(info.licenseId);
    const isFirst = loaded.iat === 0 && (loaded.exp ?? 0) === 0 && loaded.lexp === 0;
    const newerLease = info.leaseExpiresAt > loaded.lexp && info.issuedAt >= loaded.iat;
    const newerExpiry = info.expiresAt > (loaded.exp ?? 0) && info.issuedAt >= loaded.iat;

    if (isFirst) {
      loaded.iat = info.issuedAt;
      loaded.exp = info.expiresAt;
      loaded.lexp = info.leaseExpiresAt;
    } else if (newerLease || newerExpiry) {
      loaded.req = 0;
      loaded.tok = 0;
      loaded.iat = info.issuedAt;
      loaded.exp = info.expiresAt;
      loaded.lexp = info.leaseExpiresAt;
    }
    if (this.claims && this.state.ts > loaded.ts) {
      loaded.ts = this.state.ts;
    }

    this.claims = info;
    this.state = loaded;
    await this.saveState(info.licenseId, loaded);
  }

  /** Hot-swaps a renewed license token (any configured period) without restarting the app. */
  async renewLicense(newToken: string): Promise<void> {
    await this.setLicense(newToken);
    await this.validate();
  }

  async getLicenseStatus(warningWindowDays = 30): Promise<LicenseStatus> {
    if (!this.claims) {
      return {
        state: LicenseLifecycleState.NOT_LOADED,
        secondsRemaining: 0,
        daysRemaining: 0,
        renewalUrl: "",
      };
    }
    const now = this.now();
    if (this.state.ts > 0 && now + this.skewTolerance < this.state.ts) {
      return {
        state: LicenseLifecycleState.CLOCK_ROLLBACK,
        secondsRemaining: 0,
        daysRemaining: 0,
        renewalUrl: this.claims.renewalUrl,
      };
    }
    if (now > this.state.ts) {
      this.state.ts = now;
      await this.saveState(this.claims.licenseId, this.state);
    }
    if (this.claims.expiresAt <= 0) {
      return {
        state: LicenseLifecycleState.ACTIVE,
        secondsRemaining: -1,
        daysRemaining: -1,
        renewalUrl: this.claims.renewalUrl,
      };
    }
    const remaining = this.claims.expiresAt - now;
    if (remaining <= 0) {
      return {
        state: LicenseLifecycleState.EXPIRED,
        secondsRemaining: 0,
        daysRemaining: 0,
        renewalUrl: this.claims.renewalUrl,
      };
    }
    const warnSec = (warningWindowDays > 0 ? warningWindowDays : 30) * 86400;
    return {
      state:
        remaining <= warnSec
          ? LicenseLifecycleState.EXPIRING_SOON
          : LicenseLifecycleState.ACTIVE,
      secondsRemaining: remaining,
      daysRemaining: Math.ceil(remaining / 86400),
      renewalUrl: this.claims.renewalUrl,
    };
  }

  async refreshLease(): Promise<void> {
    if (!this.claims) throw new ModelGateError(ModelGateStatus.NOT_INITIALIZED);
    if (!this.config.leaseSync) throw new ModelGateError(ModelGateStatus.SYNC_FAILED);

    const now = this.now();
    let attestation: unknown = undefined;
    if (this.config.attestation) {
      try {
        const challenge = JSON.stringify({
          license_id: this.claims.licenseId,
          app_id: this.config.appId,
          device_hash: this.deviceHash,
          timestamp: now,
        });
        const attStr = await this.config.attestation.attest(challenge);
        attestation = JSON.parse(attStr);
      } catch {
        throw new ModelGateError(ModelGateStatus.ATTESTATION_FAILED);
      }
    }

    const reqBody = JSON.stringify({
      license_id: this.claims.licenseId,
      app_id: this.config.appId,
      model_id: this.config.modelId,
      device_hash: this.deviceHash,
      requests_used: this.state.req,
      total_tokens_used: this.state.tok,
      client_time: now,
      ...(attestation ? { attestation } : {}),
    });

    const newToken = await this.config.leaseSync.refreshLease(reqBody);
    await this.setLicense(newToken);
  }

  async validate(requiredFeature?: string): Promise<void> {
    if (!this.claims) throw new ModelGateError(ModelGateStatus.NOT_INITIALIZED);
    const now = this.now();

    if (this.state.ts > 0 && now + this.skewTolerance < this.state.ts) {
      throw new ModelGateError(ModelGateStatus.CLOCK_ROLLBACK);
    }
    if (now > this.state.ts) {
      this.state.ts = now;
      await this.saveState(this.claims.licenseId, this.state);
    }

    if (this.claims.expiresAt > 0 && now > this.claims.expiresAt) {
      throw new ModelGateError(ModelGateStatus.LICENSE_EXPIRED);
    }

    if (this.claims.leaseExpiresAt > 0) {
      if (now > this.claims.leaseExpiresAt) {
        if (!this.config.leaseSync) {
          throw new ModelGateError(ModelGateStatus.LEASE_EXPIRED);
        }
        try {
          await this.refreshLease();
        } catch {
          throw new ModelGateError(ModelGateStatus.LEASE_EXPIRED);
        }
        if (this.claims.leaseExpiresAt > 0 && now > this.claims.leaseExpiresAt) {
          throw new ModelGateError(ModelGateStatus.LEASE_EXPIRED);
        }
      } else if (
        this.config.leaseSync &&
        this.claims.leaseExpiresAt - now <= this.refreshWindow
      ) {
        try {
          await this.refreshLease();
        } catch {
          // Offline grace: keep using valid lease
        }
      }
    }

    if (requiredFeature) {
      const allowed = this.claims.features.includes("*") || this.claims.features.includes(requiredFeature);
      if (!allowed) throw new ModelGateError(ModelGateStatus.FEATURE_DENIED);
    }
  }

  getLicenseInfo(): LicenseInfo {
    if (!this.claims) throw new ModelGateError(ModelGateStatus.NOT_INITIALIZED);
    return { ...this.claims, limits: { ...this.claims.limits }, features: [...this.claims.features] };
  }

  getUsage(): UsageSnapshot {
    if (!this.claims) throw new ModelGateError(ModelGateStatus.NOT_INITIALIZED);
    return {
      requestsUsed: this.state.req,
      totalTokensUsed: this.state.tok,
      lastSeenTimestamp: this.state.ts,
    };
  }

  async infer(
    prompt: string,
    runner: InferenceRunner,
    options: InferenceOptions = {}
  ): Promise<InferenceOutput> {
    await this.validate(options.requiredFeature);
    const lim = this.claims!.limits;
    const estIn = options.estimatedInputTokens ?? 0;
    const reqMaxOut = options.maxOutputTokens ?? 0;

    if (lim.maxRequests > 0 && this.state.req >= lim.maxRequests) {
      throw new ModelGateError(ModelGateStatus.QUOTA_REQUESTS_EXCEEDED);
    }
    if (lim.maxInputTokens > 0 && estIn > lim.maxInputTokens) {
      throw new ModelGateError(ModelGateStatus.QUOTA_INPUT_TOKENS_EXCEEDED);
    }
    if (lim.maxOutputTokens > 0 && reqMaxOut > lim.maxOutputTokens) {
      throw new ModelGateError(ModelGateStatus.QUOTA_OUTPUT_TOKENS_EXCEEDED);
    }
    if (lim.maxTotalTokens > 0 && this.state.tok + estIn > lim.maxTotalTokens) {
      throw new ModelGateError(ModelGateStatus.QUOTA_TOTAL_TOKENS_EXCEEDED);
    }

    const effectiveMaxOut = reqMaxOut > 0 ? reqMaxOut : lim.maxOutputTokens;
    let out: InferenceOutput;
    try {
      out = await runner(prompt, effectiveMaxOut);
    } catch {
      throw new ModelGateError(ModelGateStatus.INFERENCE_FAILED);
    }

    this.state.req += 1;
    this.state.tok += (out.inputTokens ?? estIn) + (out.outputTokens ?? 0);
    await this.saveState(this.claims!.licenseId, this.state);
    return out;
  }

  /** Ergonomic 1-line wrapper for ANY model format (llama.rn, ONNX, TFLite, WebLLM, Transformers.js). */
  wrap(runner: InferenceRunner) {
    return (prompt: string, options?: InferenceOptions): Promise<InferenceOutput> =>
      this.infer(prompt, runner, options);
  }
}

export function createModelGate(config: ModelGateConfig): ModelGate {
  return new ModelGate(config);
}

/** Built-in fetch-based HTTPS lease sync provider for React Native, Expo, Web, and Node. */
export class HttpLeaseSyncProvider {
  private readonly url: string;
  private readonly bearerToken?: string;

  constructor(refreshUrl: string, bearerToken?: string) {
    this.url = refreshUrl;
    this.bearerToken = bearerToken;
  }

  async refreshLease(requestJson: string): Promise<string> {
    const res = await fetch(this.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.bearerToken ? { Authorization: `Bearer ${this.bearerToken}` } : {}),
      },
      body: requestJson,
    });
    if (!res.ok) throw new ModelGateError(ModelGateStatus.SYNC_FAILED);
    const data = (await res.json()) as { token?: string };
    if (!data.token) throw new ModelGateError(ModelGateStatus.SYNC_FAILED);
    return data.token;
  }
}

export interface ProtectModelOptions {
  publicKey: string;
  license: string;
  appId?: string;
  modelId?: string;
  deviceId?: string;
  refreshUrl?: string;
  bearerToken?: string;
  stateStore?: LicenseStateStore;
}

/**
 * 1-call entry point: wraps ANY local model function with license & usage enforcement.
 *
 * Example:
 *   const run = await protectModel({ publicKey, license }, fromLlamaRn(ctx));
 *   const out = await run("Hello!");
 */
export async function protectModel(
  opts: ProtectModelOptions,
  runner: InferenceRunner
) {
  const gate = new ModelGate({
    publicKeyBase64Url: opts.publicKey,
    appId: opts.appId ?? "*",
    modelId: opts.modelId ?? "*",
    deviceFingerprint: opts.deviceId,
    stateStore: opts.stateStore,
    leaseSync: opts.refreshUrl
      ? new HttpLeaseSyncProvider(opts.refreshUrl, opts.bearerToken)
      : undefined,
  });
  await gate.setLicense(opts.license);
  const run = gate.wrap(runner);
  return Object.assign(run, { gate });
}
