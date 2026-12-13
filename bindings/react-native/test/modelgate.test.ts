import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  InMemoryStateStore,
  LicenseLifecycleState,
  ModelGate,
  ModelGateError,
  ModelGateStatus,
  fromChatCompletion,
  fromLlamaRn,
  fromTensorModel,
  protectModel,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(__dirname, "../../../build/mg-cli");

function generateKeysFromCppCli() {
  const out = execFileSync(cliPath, ["keygen"], { encoding: "utf8" });
  const pub = out.match(/PUBLIC_KEY=(\S+)/)?.[1];
  const sec = out.match(/SECRET_KEY=(\S+)/)?.[1];
  assert.ok(pub && sec, "mg-cli keygen failed");
  return { pub, sec };
}

function issueTokenFromCppCli(args: string[]): string {
  return execFileSync(cliPath, ["issue", ...args], { encoding: "utf8" }).trim();
}

test("cross-language C++ CLI token -> React Native/TS SDK enforcement + multi-format adapters", async () => {
  const { pub, sec } = generateKeysFromCppCli();
  const deviceId = "rn-device-42";

  const token = issueTokenFromCppCli([
    "--secret", sec,
    "--lic-id", "lic_rn_1",
    "--app-id", "com.acme.rnai",
    "--model-id", "llama-3.2-3b.gguf",
    "--device-id", deviceId,
    "--tier", "pro",
    "--features", "chat,vision",
    "--ttl-days", "30",
    "--lease-hours", "24",
    "--max-requests", "3",
    "--max-total-tokens", "5000",
  ]);

  let fakeNow = Math.floor(Date.now() / 1000);
  const store = new InMemoryStateStore();
  const gate = new ModelGate({
    publicKeyBase64Url: pub,
    appId: "com.acme.rnai",
    modelId: "llama-3.2-3b.gguf",
    deviceFingerprint: deviceId,
    stateMacSecret: "rn-keychain-secret",
    stateStore: store,
    nowUnixSec: () => fakeNow,
  });

  await gate.setLicense(token);
  const info = gate.getLicenseInfo();
  assert.equal(info.tier, "pro");
  assert.deepEqual(info.features, ["chat", "vision"]);

  // 1. Wrap a llama.rn GGUF context
  const llamaRun = gate.wrap(
    fromLlamaRn({
      completion: async ({ prompt }) => ({
        text: `gguf:${prompt}`,
        tokens_evaluated: 5,
        tokens_predicted: 12,
      }),
    })
  );
  const r1 = await llamaRun("hello gguf", { requiredFeature: "chat" });
  assert.equal(r1.text, "gguf:hello gguf");

  // 2. Wrap a WebLLM / Transformers.js / Ollama chat function
  const chatRun = gate.wrap(fromChatCompletion(async (p) => `webllm:${p}`));
  const r2 = await chatRun("hello webllm", { requiredFeature: "vision" });
  assert.equal(r2.text, "webllm:hello webllm");

  // 3. Wrap an ONNX / TFLite tensor model
  const tensorRun = gate.wrap(
    fromTensorModel({
      encode: (p) => new Float32Array([p.length]),
      run: async (t) => new Float32Array([t[0] * 2]),
      decode: (o) => `tensor:${o[0]}`,
    })
  );
  const r3 = await tensorRun("abc", { requiredFeature: "chat" });
  assert.equal(r3.text, "tensor:6");
  assert.equal(gate.getUsage().requestsUsed, 3);

  // 4. 4th request exceeds max_requests=3
  await assert.rejects(
    () => llamaRun("fourth", { requiredFeature: "chat" }),
    (err: unknown) => err instanceof ModelGateError && err.status === ModelGateStatus.QUOTA_REQUESTS_EXCEEDED
  );

  // 5. Feature gating blocks unlicensed feature
  await assert.rejects(
    () => gate.validate("audio_gen"),
    (err: unknown) => err instanceof ModelGateError && err.status === ModelGateStatus.FEATURE_DENIED
  );

  // 6. Clock rollback detected
  fakeNow -= 2000;
  await assert.rejects(
    () => gate.validate("chat"),
    (err: unknown) => err instanceof ModelGateError && err.status === ModelGateStatus.CLOCK_ROLLBACK
  );
});

test("1-call protectModel quickStart works out of the box", async () => {
  const { pub, sec } = generateKeysFromCppCli();
  const token = issueTokenFromCppCli([
    "--secret", sec,
    "--lic-id", "lic_quick_1",
    "--app-id", "*",
    "--model-id", "*",
    "--max-requests", "1",
  ]);

  const run = await protectModel(
    { publicKey: pub, license: token },
    fromChatCompletion(async (p) => `ok:${p}`)
  );
  const res = await run("hi");
  assert.equal(res.text, "ok:hi");

  await assert.rejects(
    () => run("second"),
    (err: unknown) => err instanceof ModelGateError && err.status === ModelGateStatus.QUOTA_REQUESTS_EXCEEDED
  );
});

test("configurable period lifecycle: active -> expiring_soon -> expired -> renewLicense", async () => {
  const { pub, sec } = generateKeysFromCppCli();
  const baseNow = Math.floor(Date.now() / 1000);
  let fakeNow = baseNow;

  const token90d = issueTokenFromCppCli([
    "--secret", sec,
    "--lic-id", "lic_90d",
    "--app-id", "*",
    "--model-id", "*",
    "--ttl-days", "90",
    "--lease-hours", "0",
    "--renewal-url", "https://acme.ai/renew",
  ]);

  const gate = new ModelGate({
    publicKeyBase64Url: pub,
    appId: "com.acme.app",
    modelId: "model-x",
    nowUnixSec: () => fakeNow,
  });
  await gate.setLicense(token90d);

  // Day 1: active
  let status = await gate.getLicenseStatus(14);
  assert.equal(status.state, LicenseLifecycleState.ACTIVE);
  assert.equal(status.renewalUrl, "https://acme.ai/renew");

  // Day 80: expiring_soon (within 14-day warning window)
  fakeNow = baseNow + 80 * 86400;
  status = await gate.getLicenseStatus(14);
  assert.equal(status.state, LicenseLifecycleState.EXPIRING_SOON);

  // Day 91: expired -> infer stops
  fakeNow = baseNow + 91 * 86400;
  status = await gate.getLicenseStatus(14);
  assert.equal(status.state, LicenseLifecycleState.EXPIRED);
  await assert.rejects(
    () => gate.infer("hi", fromChatCompletion(async (p) => p)),
    (err: unknown) => err instanceof ModelGateError && err.status === ModelGateStatus.LICENSE_EXPIRED
  );

  // Renew with a 365-day license -> active immediately
  const token365d = issueTokenFromCppCli([
    "--secret", sec,
    "--lic-id", "lic_90d",
    "--app-id", "*",
    "--model-id", "*",
    "--ttl-days", "365",
    "--lease-hours", "0",
    "--renewal-url", "https://acme.ai/renew",
  ]);
  await gate.renewLicense(token365d);
  status = await gate.getLicenseStatus(30);
  assert.equal(status.state, LicenseLifecycleState.ACTIVE);
});
