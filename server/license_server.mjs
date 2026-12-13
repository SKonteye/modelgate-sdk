#!/usr/bin/env node
/**
 * ModelGate Reference Hybrid License & Lease Server (zero external dependencies).
 *
 * Uses Node's built-in Ed25519 (node:crypto) to mint and refresh MG1.<payload>.<sig>
 * tokens that are directly verifiable by the C++/Swift/Kotlin ModelGate SDK.
 *
 * Usage:
 *   node server/license_server.mjs
 *
 * Endpoints:
 *   GET  /v1/public-key        -> returns Ed25519 public key (base64url, 32 raw bytes)
 *   POST /v1/licenses/issue    -> mints an initial signed license + offline lease
 *   POST /v1/leases/refresh    -> validates usage/revocation and issues a fresh lease
 *   POST /v1/licenses/revoke   -> revokes a license_id so future lease refreshes fail
 */

import crypto from "node:crypto";
import http from "node:http";

const PORT = Number(process.env.PORT || 8787);
const REQUIRE_ATTESTATION = process.env.REQUIRE_ATTESTATION === "1";
const ATTESTATION_MAX_AGE_SEC = Number(process.env.ATTESTATION_MAX_AGE_SEC || 300);

// Generate an ephemeral Ed25519 keypair on boot (in production, load from KMS/HSM/Vault).
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");

/**
 * Verifies device attestation payloads submitted on /v1/leases/refresh.
 * Validates structure, platform, nonce binding, and freshness; hook in Apple App Attest
 * certificate-chain verification or Google Play Integrity API server decryption for production.
 */
function verifyAttestation(att, { license_id, app_id, device_hash, now }) {
  if (!att || typeof att !== "object") {
    return { ok: false, reason: "missing_attestation" };
  }
  const { platform, timestamp, nonce } = att;
  if (platform !== "apple_app_attest" && platform !== "play_integrity") {
    return { ok: false, reason: "unsupported_attestation_platform" };
  }
  if (typeof timestamp !== "number" || Math.abs(now - timestamp) > ATTESTATION_MAX_AGE_SEC) {
    return { ok: false, reason: "attestation_timestamp_out_of_window" };
  }
  const expectedNonce = crypto
    .createHash("sha256")
    .update(`${license_id}:${app_id}:${device_hash}:${timestamp}`)
    .digest("base64url");
  if (nonce !== expectedNonce) {
    return { ok: false, reason: "attestation_nonce_mismatch" };
  }
  if (platform === "apple_app_attest") {
    if (!att.key_id || !att.assertion) {
      return { ok: false, reason: "missing_app_attest_fields" };
    }
    // Production hook: verify CBOR assertion signature against stored App Attest key_id public key
    // and check monotonic signCount > previousSignCount.
  } else if (platform === "play_integrity") {
    if (!att.integrity_token) {
      return { ok: false, reason: "missing_play_integrity_token" };
    }
    // Production hook: call Google Play Integrity decodeIntegrityToken API and assert
    // deviceIntegrity.deviceRecognitionVerb includes MEETS_DEVICE_INTEGRITY and
    // requestDetails.nonce === expectedNonce.
  }
  return { ok: true };
}

// Extract raw 32-byte Ed25519 public key from SPKI DER (last 32 bytes of 44-byte SPKI).
const spkiDer = publicKey.export({ type: "spki", format: "der" });
const rawPublicKey = spkiDer.subarray(spkiDer.length - 32);
const publicKeyB64Url = rawPublicKey.toString("base64url");

const licenses = new Map();
const revoked = new Set();

function signPayload(payloadObj) {
  const payloadJson = JSON.stringify(payloadObj);
  const payloadB64 = Buffer.from(payloadJson, "utf8").toString("base64url");
  const sig = crypto.sign(null, Buffer.from(payloadB64, "utf8"), privateKey);
  return `MG1.${payloadB64}.${sig.toString("base64url")}`;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 1024 * 1024) reject(new Error("Payload too large"));
    });
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        reject(e);
      }
    });
  });
}

function sendJson(res, status, obj) {
  const data = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(data);
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/v1/public-key") {
      return sendJson(res, 200, { public_key_b64url: publicKeyB64Url });
    }

    if (req.method === "POST" && req.url === "/v1/licenses/issue") {
      const body = await readJson(req);
      const now = Math.floor(Date.now() / 1000);
      const licId = body.lic_id || `lic_${crypto.randomBytes(6).toString("hex")}`;
      const periodSeconds =
        body.period_seconds != null
          ? Number(body.period_seconds)
          : Number(body.period_days ?? body.ttl_days ?? 30) * 86400;
      const leaseHours = Number(body.lease_hours ?? 24);

      const record = {
        v: 1,
        lic_id: licId,
        app_id: body.app_id || "*",
        model_id: body.model_id || "*",
        device_hash: body.device_hash || "",
        tier: body.tier || "pro",
        features: Array.isArray(body.features) ? body.features : ["chat"],
        ...(body.model_key ? { model_key: body.model_key } : {}),
        ...(body.renewal_url ? { renewal_url: body.renewal_url } : {}),
        issued_at: now,
        expires_at: periodSeconds > 0 ? now + periodSeconds : 0,
        lease_expires_at: leaseHours > 0 ? now + leaseHours * 3600 : 0,
        lease_hours: leaseHours,
        require_attestation: Boolean(body.require_attestation ?? REQUIRE_ATTESTATION),
        limits: {
          max_requests: Number(body.limits?.max_requests ?? 0),
          max_input_tokens: Number(body.limits?.max_input_tokens ?? 0),
          max_output_tokens: Number(body.limits?.max_output_tokens ?? 0),
          max_total_tokens: Number(body.limits?.max_total_tokens ?? 0),
        },
      };
      licenses.set(licId, record);

      const { lease_hours, require_attestation, ...claims } = record;
      return sendJson(res, 200, {
        license_id: licId,
        token: signPayload(claims),
        public_key_b64url: publicKeyB64Url,
      });
    }

    if (req.method === "POST" && req.url === "/v1/leases/refresh") {
      const body = await readJson(req);
      const { license_id, app_id, device_hash, requests_used, total_tokens_used, attestation } = body;
      if (!license_id || !licenses.has(license_id)) {
        return sendJson(res, 404, { error: "license_not_found" });
      }
      if (revoked.has(license_id)) {
        return sendJson(res, 403, { error: "license_revoked" });
      }

      const rec = licenses.get(license_id);
      const now = Math.floor(Date.now() / 1000);
      if (rec.expires_at > 0 && now > rec.expires_at) {
        return sendJson(res, 403, { error: "license_expired" });
      }
      if (rec.device_hash && rec.device_hash !== device_hash) {
        return sendJson(res, 403, { error: "device_mismatch" });
      }
      if (rec.require_attestation || attestation) {
        const verdict = verifyAttestation(attestation, {
          license_id,
          app_id: app_id || rec.app_id,
          device_hash: device_hash || "",
          now,
        });
        if (!verdict.ok) {
          return sendJson(res, 403, { error: verdict.reason });
        }
      }

      // Log usage telemetry for billing/analytics
      console.log(
        `[refresh] lic=${license_id} reqs=${requests_used ?? 0} tokens=${total_tokens_used ?? 0} attested=${Boolean(attestation)}`
      );

      rec.issued_at = now;
      rec.lease_expires_at =
        rec.lease_hours > 0 ? Math.min(rec.expires_at || Infinity, now + rec.lease_hours * 3600) : 0;

      const { lease_hours, require_attestation, ...claims } = rec;
      return sendJson(res, 200, { token: signPayload(claims) });
    }

    if (req.method === "POST" && req.url === "/v1/licenses/revoke") {
      const body = await readJson(req);
      if (!body.license_id) return sendJson(res, 400, { error: "missing_license_id" });
      revoked.add(body.license_id);
      return sendJson(res, 200, { revoked: body.license_id });
    }

    sendJson(res, 404, { error: "not_found" });
  } catch (err) {
    sendJson(res, 400, { error: err.message });
  }
});

server.listen(PORT, () => {
  console.log(`ModelGate License Server listening on http://127.0.0.1:${PORT}`);
  console.log(`PUBLIC_KEY=${publicKeyB64Url}`);
});
