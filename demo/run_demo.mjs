#!/usr/bin/env node
/**
 * ModelGate End-to-End Interactive Demo
 *
 * Demonstrates the full hybrid lifecycle in ~1 second:
 *  1. Boots the local Ed25519 license server (server/license_server.mjs)
 *  2. Issues a signed license (max 2 requests per lease, features: ["chat", "summarize"])
 *  3. Wraps a simulated local GGUF model with 1 call: protectModel(...)
 *  4. Runs 2 offline inferences and prints live usage
 *  5. Shows feature gating blocking unlicensed "vision"
 *  6. Shows quota enforcement blocking the 3rd request
 *  7. Refreshes the hybrid lease -> resets quota -> 3rd request succeeds
 *  8. Revokes the license on the server -> next lease refresh is denied
 *
 * Run:
 *   node demo/run_demo.mjs
 */

import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ModelGateError,
  fromChatCompletion,
  protectModel,
} from "../bindings/react-native/src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverScript = path.resolve(__dirname, "../server/license_server.mjs");
const PORT = 18787;
const BASE_URL = `http://127.0.0.1:${PORT}`;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForServer() {
  for (let i = 0; i < 30; i++) {
    try {
      const res = await fetch(`${BASE_URL}/v1/public-key`);
      if (res.ok) return await res.json();
    } catch {
      await sleep(100);
    }
  }
  throw new Error("License server failed to start");
}

console.log("\n=== ModelGate SDK End-to-End Demo ===\n");

const serverProc = spawn(process.execPath, [serverScript], {
  env: { ...process.env, PORT: String(PORT) },
  stdio: ["ignore", "pipe", "pipe"],
});

try {
  // 1. Fetch embedded public key from server
  const { public_key_b64url: publicKey } = await waitForServer();
  console.log(`1. Server online at ${BASE_URL}`);
  console.log(`   Ed25519 Public Key: ${publicKey}\n`);

  // 2. Issue a signed license for this device
  const issueRes = await fetch(`${BASE_URL}/v1/licenses/issue`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      lic_id: "lic_demo_user_1",
      app_id: "com.acme.localai",
      model_id: "llama-3.2-3b.gguf",
      tier: "pro",
      features: ["chat", "summarize"],
      ttl_days: 30,
      lease_hours: 1,
      limits: { max_requests: 2, max_total_tokens: 5000 },
    }),
  });
  const { token } = await issueRes.json();
  console.log(`2. Issued signed license token (${token.length} chars):`);
  console.log(`   ${token.slice(0, 64)}...\n`);

  // 3. Wrap a local model in 1 call with protectModel(...)
  const runLocalModel = await protectModel(
    {
      publicKey,
      license: token,
      appId: "com.acme.localai",
      modelId: "llama-3.2-3b.gguf",
      refreshUrl: `${BASE_URL}/v1/leases/refresh`,
    },
    fromChatCompletion(async (prompt) => `[Local GGUF Reply] Answer to: "${prompt}"`)
  );
  console.log("3. Local model wrapped with ModelGate. Active license:");
  console.log("  ", runLocalModel.gate.getLicenseInfo(), "\n");

  // 4. Run 2 offline inferences
  console.log("4. Running 2 offline inferences:");
  const r1 = await runLocalModel("What is on-device AI?", { requiredFeature: "chat" });
  console.log("   #1:", r1.text);
  const r2 = await runLocalModel("Summarize this note.", { requiredFeature: "summarize" });
  console.log("   #2:", r2.text);
  console.log("   Usage:", runLocalModel.gate.getUsage(), "\n");

  // 5. Try an unlicensed feature
  console.log("5. Attempting unlicensed feature 'vision':");
  try {
    await runLocalModel("Describe image", { requiredFeature: "vision" });
  } catch (err) {
    if (err instanceof ModelGateError) {
      console.log(`   Blocked as expected -> ${err.message}\n`);
    }
  }

  // 6. Hit per-lease request quota (max_requests = 2)
  console.log("6. Attempting 3rd inference (exceeds max_requests=2):");
  try {
    await runLocalModel("One more question", { requiredFeature: "chat" });
  } catch (err) {
    if (err instanceof ModelGateError) {
      console.log(`   Blocked as expected -> ${err.message}\n`);
    }
  }

  // 7. Refresh hybrid lease (wait 1.1s so new lease_expires_at is strictly newer)
  console.log("7. Syncing usage & refreshing hybrid lease from server...");
  await sleep(1100);
  await runLocalModel.gate.refreshLease();
  const r3 = await runLocalModel("Now that lease refreshed, hello!", { requiredFeature: "chat" });
  console.log("   #3 succeeded:", r3.text);
  console.log("   Reset usage:", runLocalModel.gate.getUsage(), "\n");

  // 8. Revoke license on server -> next refresh is rejected
  console.log("8. Revoking license on server and attempting refresh:");
  await fetch(`${BASE_URL}/v1/licenses/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ license_id: "lic_demo_user_1" }),
  });
  try {
    await runLocalModel.gate.refreshLease();
  } catch (err) {
    if (err instanceof ModelGateError) {
      console.log(`   Refresh denied as expected -> ${err.message}\n`);
    }
  }

  console.log("=== Demo Complete ===\n");
} finally {
  serverProc.kill("SIGTERM");
}
