#include "modelgate.h"
#include "mini_json.hpp"

#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr const char* kTokenPrefix = "MG1.";
constexpr const char kModelMagic[6] = {'M', 'G', 'E', 'N', 'C', '1'};
constexpr size_t kModelChunkSize = 65536;
constexpr int64_t kDefaultClockSkewSec = 300;
constexpr int64_t kDefaultLeaseRefreshWindowSec = 3600;
constexpr size_t kInitialInferenceBufSize = 65536;

void copy_str(char* dst, size_t cap, const std::string& src) {
    if (!dst || cap == 0) return;
    size_t n = std::min(cap - 1, src.size());
    std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

bool b64url_encode(const uint8_t* data, size_t len, std::string& out) {
    size_t max_len = sodium_base64_encoded_len(len, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    std::vector<char> buf(max_len);
    if (!sodium_bin2base64(buf.data(), buf.size(), data, len,
                           sodium_base64_VARIANT_URLSAFE_NO_PADDING)) {
        return false;
    }
    out.assign(buf.data());
    return true;
}

bool b64url_decode(const std::string& b64, std::vector<uint8_t>& out) {
    if (b64.empty()) {
        out.clear();
        return true;
    }
    out.resize(b64.size());
    size_t bin_len = 0;
    if (sodium_base642bin(out.data(), out.size(), b64.c_str(), b64.size(),
                          nullptr, &bin_len, nullptr,
                          sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0) {
        return false;
    }
    out.resize(bin_len);
    return true;
}

std::string sha256_hex(const std::string& input) {
    uint8_t hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash, reinterpret_cast<const unsigned char*>(input.data()), input.size());
    char hex[crypto_hash_sha256_BYTES * 2 + 1];
    sodium_bin2hex(hex, sizeof(hex), hash, sizeof(hash));
    return std::string(hex);
}

std::string compute_state_mac_hex(const std::string& payload, const std::string& secret) {
    uint8_t key[crypto_generichash_KEYBYTES];
    crypto_hash_sha256(key, reinterpret_cast<const unsigned char*>(secret.data()), secret.size());

    uint8_t mac[crypto_generichash_BYTES];
    crypto_generichash(mac, sizeof(mac),
                       reinterpret_cast<const unsigned char*>(payload.data()), payload.size(),
                       key, sizeof(key));
    char hex[crypto_generichash_BYTES * 2 + 1];
    sodium_bin2hex(hex, sizeof(hex), mac, sizeof(mac));
    return std::string(hex);
}

bool constant_time_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

struct LicenseClaims {
    int64_t version = 0;
    std::string license_id;
    std::string app_id;
    std::string model_id;
    std::string device_hash;
    std::string tier;
    std::vector<std::string> features;
    std::string model_key_b64url;
    std::string renewal_url;
    int64_t issued_at = 0;
    int64_t expires_at = 0;
    int64_t lease_expires_at = 0;
    mg_limits_t limits = {0, 0, 0, 0};
};

struct PersistedState {
    uint64_t requests_used = 0;
    uint64_t total_tokens_used = 0;
    int64_t last_seen_timestamp = 0;
    int64_t last_monotonic_sec = 0;
    int64_t active_issued_at = 0;
    int64_t active_expires_at = 0;
    int64_t active_lease_expires_at = 0;
};

int64_t monotonic_uptime_sec() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::seconds>(now).count();
}

} // namespace

struct mg_gate_t {
    std::mutex mu;

    uint8_t public_key[crypto_sign_PUBLICKEYBYTES] = {0};
    std::string app_id;
    std::string model_id;
    std::string device_hash;
    std::string state_mac_secret;
    int64_t clock_skew_tolerance_sec = kDefaultClockSkewSec;
    int64_t lease_refresh_window_sec = kDefaultLeaseRefreshWindowSec;

    mg_state_store_cb_t state_store = {nullptr, nullptr, nullptr};
    mg_lease_sync_cb_t lease_sync = {nullptr, nullptr};
    mg_clock_cb_t clock = {nullptr, nullptr};
    mg_attestation_cb_t attestation = {nullptr, nullptr};

    ~mg_gate_t() {
        if (!state_mac_secret.empty()) {
            sodium_memzero(state_mac_secret.data(), state_mac_secret.size());
        }
        if (!claims.model_key_b64url.empty()) {
            sodium_memzero(claims.model_key_b64url.data(), claims.model_key_b64url.size());
        }
    }

    std::unordered_map<std::string, std::string> memory_store;

    bool has_license = false;
    LicenseClaims claims;
    PersistedState state;

    int64_t now_unix() const {
        if (clock.now_unix_sec) {
            return clock.now_unix_sec(clock.user_data);
        }
        return static_cast<int64_t>(std::time(nullptr));
    }

    std::string state_key(const std::string& lic_id) const {
        return "mg_state_" + lic_id;
    }

    bool read_raw_state(const std::string& key, std::string& out) {
        if (state_store.read_state) {
            size_t len = 4096;
            std::vector<char> buf(len);
            int rc = state_store.read_state(state_store.user_data, key.c_str(), buf.data(), &len);
            if (rc != 0) return false;
            out.assign(buf.data(), len);
            return true;
        }
        auto it = memory_store.find(key);
        if (it == memory_store.end()) return false;
        out = it->second;
        return true;
    }

    bool write_raw_state(const std::string& key, const std::string& data) {
        if (state_store.write_state) {
            return state_store.write_state(state_store.user_data, key.c_str(),
                                           data.data(), data.size()) == 0;
        }
        memory_store[key] = data;
        return true;
    }

    mg_status_t load_state(const std::string& lic_id, PersistedState& out_state) {
        std::string raw;
        if (!read_raw_state(state_key(lic_id), raw) || raw.empty()) {
            out_state = PersistedState{};
            return MG_OK;
        }
        // Format: <mac_hex>|<json_payload>
        size_t sep = raw.find('|');
        if (sep == std::string::npos) {
            return MG_ERR_STATE_TAMPERED;
        }
        std::string stored_mac = raw.substr(0, sep);
        std::string payload = raw.substr(sep + 1);
        std::string expected_mac = compute_state_mac_hex(payload, state_mac_secret);
        if (!constant_time_eq(stored_mac, expected_mac)) {
            return MG_ERR_STATE_TAMPERED;
        }

        modelgate::json::Value root;
        modelgate::json::Parser parser(payload);
        if (!parser.parse(root) || !root.is_object()) {
            return MG_ERR_STATE_TAMPERED;
        }
        out_state.requests_used = root.get_uint("req");
        out_state.total_tokens_used = root.get_uint("tok");
        out_state.last_seen_timestamp = root.get_int("ts");
        out_state.last_monotonic_sec = root.get_int("mono");
        out_state.active_issued_at = root.get_int("iat");
        out_state.active_expires_at = root.get_int("exp");
        out_state.active_lease_expires_at = root.get_int("lexp");
        return MG_OK;
    }

    bool save_state(const std::string& lic_id, const PersistedState& st) {
        std::ostringstream oss;
        oss << "{\"req\":" << st.requests_used
            << ",\"tok\":" << st.total_tokens_used
            << ",\"ts\":" << st.last_seen_timestamp
            << ",\"mono\":" << st.last_monotonic_sec
            << ",\"iat\":" << st.active_issued_at
            << ",\"exp\":" << st.active_expires_at
            << ",\"lexp\":" << st.active_lease_expires_at
            << "}";
        std::string payload = oss.str();
        std::string mac = compute_state_mac_hex(payload, state_mac_secret);
        return write_raw_state(state_key(lic_id), mac + "|" + payload);
    }

    mg_status_t parse_and_verify_token(const std::string& token, LicenseClaims& out_claims) const {
        if (token.compare(0, std::strlen(kTokenPrefix), kTokenPrefix) != 0) {
            return MG_ERR_INVALID_TOKEN_FORMAT;
        }
        size_t p1 = std::strlen(kTokenPrefix);
        size_t dot = token.find('.', p1);
        if (dot == std::string::npos || dot == p1 || dot + 1 >= token.size()) {
            return MG_ERR_INVALID_TOKEN_FORMAT;
        }
        // Ensure no extra dots
        if (token.find('.', dot + 1) != std::string::npos) {
            return MG_ERR_INVALID_TOKEN_FORMAT;
        }

        std::string payload_b64 = token.substr(p1, dot - p1);
        std::string sig_b64 = token.substr(dot + 1);

        std::vector<uint8_t> sig_bytes;
        if (!b64url_decode(sig_b64, sig_bytes) || sig_bytes.size() != crypto_sign_BYTES) {
            return MG_ERR_INVALID_SIGNATURE;
        }

        if (crypto_sign_ed25519_verify_detached(
                sig_bytes.data(),
                reinterpret_cast<const unsigned char*>(payload_b64.data()),
                payload_b64.size(),
                public_key) != 0) {
            return MG_ERR_INVALID_SIGNATURE;
        }

        std::vector<uint8_t> payload_bytes;
        if (!b64url_decode(payload_b64, payload_bytes)) {
            return MG_ERR_INVALID_TOKEN_FORMAT;
        }
        std::string payload_json(reinterpret_cast<const char*>(payload_bytes.data()),
                                 payload_bytes.size());

        modelgate::json::Value root;
        modelgate::json::Parser parser(payload_json);
        if (!parser.parse(root) || !root.is_object()) {
            return MG_ERR_INVALID_TOKEN_FORMAT;
        }

        LicenseClaims c;
        c.version = root.get_int("v", 1);
        if (c.version != 1) {
            return MG_ERR_INVALID_TOKEN_FORMAT;
        }
        c.license_id = root.get_string("lic_id");
        c.app_id = root.get_string("app_id");
        c.model_id = root.get_string("model_id");
        c.device_hash = root.get_string("device_hash");
        c.tier = root.get_string("tier", "standard");
        c.model_key_b64url = root.get_string("model_key");
        c.renewal_url = root.get_string("renewal_url");
        c.issued_at = root.get_int("issued_at", 0);
        c.expires_at = root.get_int("expires_at", 0);
        c.lease_expires_at = root.get_int("lease_expires_at", 0);

        if (c.license_id.empty() || c.app_id.empty() || c.model_id.empty()) {
            return MG_ERR_INVALID_TOKEN_FORMAT;
        }

        if (const auto* feats = root.get("features"); feats && feats->is_array()) {
            for (const auto& f : feats->arr_val) {
                if (f.is_string()) c.features.push_back(f.str_val);
            }
        }

        if (const auto* lim = root.get("limits"); lim && lim->is_object()) {
            c.limits.max_requests = lim->get_uint("max_requests", 0);
            c.limits.max_input_tokens = lim->get_uint("max_input_tokens", 0);
            c.limits.max_output_tokens = lim->get_uint("max_output_tokens", 0);
            c.limits.max_total_tokens = lim->get_uint("max_total_tokens", 0);
        }

        // Static binding checks
        if (c.app_id != "*" && c.app_id != app_id) {
            return MG_ERR_APP_MISMATCH;
        }
        if (c.model_id != "*" && c.model_id != model_id) {
            return MG_ERR_MODEL_MISMATCH;
        }
        if (!c.device_hash.empty()) {
            if (device_hash.empty() || !constant_time_eq(c.device_hash, device_hash)) {
                return MG_ERR_DEVICE_MISMATCH;
            }
        }

        out_claims = std::move(c);
        return MG_OK;
    }

    mg_status_t apply_license_locked(const std::string& token) {
        LicenseClaims new_claims;
        mg_status_t st = parse_and_verify_token(token, new_claims);
        if (st != MG_OK) return st;

        PersistedState loaded;
        st = load_state(new_claims.license_id, loaded);
        if (st != MG_OK) return st;

        // If this is a newer lease window OR a renewed license with a strictly newer expires_at,
        // reset usage counters while keeping last_seen_timestamp monotonic.
        bool is_first = (loaded.active_issued_at == 0 && loaded.active_expires_at == 0 &&
                         loaded.active_lease_expires_at == 0);
        bool newer_lease = (new_claims.lease_expires_at > loaded.active_lease_expires_at &&
                            new_claims.issued_at >= loaded.active_issued_at);
        bool newer_expiry = (new_claims.expires_at > loaded.active_expires_at &&
                             new_claims.issued_at >= loaded.active_issued_at);

        if (is_first) {
            loaded.active_issued_at = new_claims.issued_at;
            loaded.active_expires_at = new_claims.expires_at;
            loaded.active_lease_expires_at = new_claims.lease_expires_at;
        } else if (newer_lease || newer_expiry) {
            loaded.requests_used = 0;
            loaded.total_tokens_used = 0;
            loaded.active_issued_at = new_claims.issued_at;
            loaded.active_expires_at = new_claims.expires_at;
            loaded.active_lease_expires_at = new_claims.lease_expires_at;
        }

        // Preserve wall-clock watermark across license ID changes (e.g. renewed with new lic_id)
        if (has_license && state.last_seen_timestamp > loaded.last_seen_timestamp) {
            loaded.last_seen_timestamp = state.last_seen_timestamp;
        }

        claims = std::move(new_claims);
        state = loaded;
        has_license = true;
        save_state(claims.license_id, state);
        return MG_OK;
    }

    mg_status_t refresh_lease_locked() {
        if (!has_license) return MG_ERR_NOT_INITIALIZED;
        if (!lease_sync.refresh_lease) return MG_ERR_SYNC_FAILED;

        int64_t now = now_unix();
        std::string attestation_json;
        if (attestation.get_attestation) {
            std::ostringstream ch;
            ch << "{"
               << "\"license_id\":" << modelgate::json::escape_string(claims.license_id) << ","
               << "\"app_id\":" << modelgate::json::escape_string(app_id) << ","
               << "\"device_hash\":" << modelgate::json::escape_string(device_hash) << ","
               << "\"timestamp\":" << now
               << "}";
            std::string ch_str = ch.str();
            size_t att_len = 8192;
            std::vector<char> att_buf(att_len);
            int arc = attestation.get_attestation(attestation.user_data, ch_str.c_str(),
                                                  att_buf.data(), &att_len);
            if (arc != 0 || att_len == 0) {
                return MG_ERR_ATTESTATION_FAILED;
            }
            attestation_json.assign(att_buf.data(), att_len);
        }

        std::ostringstream oss;
        oss << "{"
            << "\"license_id\":" << modelgate::json::escape_string(claims.license_id) << ","
            << "\"app_id\":" << modelgate::json::escape_string(app_id) << ","
            << "\"model_id\":" << modelgate::json::escape_string(model_id) << ","
            << "\"device_hash\":" << modelgate::json::escape_string(device_hash) << ","
            << "\"requests_used\":" << state.requests_used << ","
            << "\"total_tokens_used\":" << state.total_tokens_used << ","
            << "\"client_time\":" << now;
        if (!attestation_json.empty()) {
            oss << ",\"attestation\":" << attestation_json;
        }
        oss << "}";
        std::string req_json = oss.str();

        size_t buf_len = 8192;
        std::vector<char> token_buf(buf_len);
        int rc = lease_sync.refresh_lease(lease_sync.user_data, req_json.c_str(),
                                          token_buf.data(), &buf_len);
        if (rc != 0 || buf_len == 0) {
            return MG_ERR_SYNC_FAILED;
        }

        std::string new_token(token_buf.data(), buf_len);
        return apply_license_locked(new_token);
    }

    mg_status_t check_and_advance_clock_locked(int64_t& out_now) {
        int64_t now = now_unix();
        out_now = now;

        if (state.last_seen_timestamp > 0 &&
            now + clock_skew_tolerance_sec < state.last_seen_timestamp) {
            return MG_ERR_CLOCK_ROLLBACK;
        }

        // Offline monotonic uptime check (when using real system wall clock):
        // If device hasn't rebooted (cur_mono >= last_mono), wall clock must have advanced
        // by at least (elapsed_mono - skew_tolerance).
        if (!clock.now_unix_sec) {
            int64_t cur_mono = monotonic_uptime_sec();
            if (state.last_seen_timestamp > 0 && state.last_monotonic_sec > 0 &&
                cur_mono >= state.last_monotonic_sec) {
                int64_t elapsed_mono = cur_mono - state.last_monotonic_sec;
                int64_t expected_min_now = state.last_seen_timestamp + elapsed_mono;
                if (now + clock_skew_tolerance_sec < expected_min_now) {
                    return MG_ERR_CLOCK_ROLLBACK;
                }
            }
            state.last_monotonic_sec = cur_mono;
        }

        if (now > state.last_seen_timestamp) {
            state.last_seen_timestamp = now;
            save_state(claims.license_id, state);
        }
        return MG_OK;
    }

    mg_status_t validate_locked(const char* required_feature) {
        if (!has_license) return MG_ERR_NOT_INITIALIZED;

        int64_t now = 0;
        mg_status_t clk_st = check_and_advance_clock_locked(now);
        if (clk_st != MG_OK) return clk_st;

        if (claims.expires_at > 0 && now > claims.expires_at) {
            return MG_ERR_LICENSE_EXPIRED;
        }

        if (claims.lease_expires_at > 0) {
            if (now > claims.lease_expires_at) {
                if (lease_sync.refresh_lease) {
                    mg_status_t rst = refresh_lease_locked();
                    if (rst != MG_OK || (claims.lease_expires_at > 0 && now > claims.lease_expires_at)) {
                        return MG_ERR_LEASE_EXPIRED;
                    }
                    if (claims.expires_at > 0 && now > claims.expires_at) {
                        return MG_ERR_LICENSE_EXPIRED;
                    }
                } else {
                    return MG_ERR_LEASE_EXPIRED;
                }
            } else if (lease_sync.refresh_lease &&
                       (claims.lease_expires_at - now) <= lease_refresh_window_sec) {
                // Opportunistic proactive refresh; ignore failure while offline lease is still valid
                (void)refresh_lease_locked();
            }
        }

        if (required_feature && required_feature[0] != '\0') {
            bool allowed = false;
            for (const auto& f : claims.features) {
                if (f == "*" || f == required_feature) {
                    allowed = true;
                    break;
                }
            }
            if (!allowed) return MG_ERR_FEATURE_DENIED;
        }

        return MG_OK;
    }
};

extern "C" {

mg_status_t mg_init(void) {
    if (sodium_init() < 0) {
        return MG_ERR_CRYPTO_ERROR;
    }
    return MG_OK;
}

const char* mg_status_string(mg_status_t status) {
    switch (status) {
        case MG_OK: return "ok";
        case MG_ERR_INVALID_ARG: return "invalid_argument";
        case MG_ERR_INVALID_TOKEN_FORMAT: return "invalid_token_format";
        case MG_ERR_INVALID_SIGNATURE: return "invalid_signature";
        case MG_ERR_LICENSE_EXPIRED: return "license_expired";
        case MG_ERR_LEASE_EXPIRED: return "lease_expired";
        case MG_ERR_CLOCK_ROLLBACK: return "clock_rollback_detected";
        case MG_ERR_APP_MISMATCH: return "app_id_mismatch";
        case MG_ERR_MODEL_MISMATCH: return "model_id_mismatch";
        case MG_ERR_DEVICE_MISMATCH: return "device_binding_mismatch";
        case MG_ERR_FEATURE_DENIED: return "feature_not_licensed";
        case MG_ERR_QUOTA_REQUESTS_EXCEEDED: return "quota_requests_exceeded";
        case MG_ERR_QUOTA_INPUT_TOKENS_EXCEEDED: return "quota_input_tokens_exceeded";
        case MG_ERR_QUOTA_OUTPUT_TOKENS_EXCEEDED: return "quota_output_tokens_exceeded";
        case MG_ERR_QUOTA_TOTAL_TOKENS_EXCEEDED: return "quota_total_tokens_exceeded";
        case MG_ERR_STATE_TAMPERED: return "local_state_tampered";
        case MG_ERR_SYNC_FAILED: return "lease_sync_failed";
        case MG_ERR_INFERENCE_FAILED: return "inference_engine_failed";
        case MG_ERR_CRYPTO_ERROR: return "crypto_error";
        case MG_ERR_NOT_INITIALIZED: return "license_not_loaded";
        case MG_ERR_BUFFER_TOO_SMALL: return "buffer_too_small";
        case MG_ERR_MODEL_KEY_MISSING: return "model_key_missing_from_license";
        case MG_ERR_MODEL_DECRYPT_FAILED: return "model_decryption_failed";
        case MG_ERR_IO_ERROR: return "io_error";
        case MG_ERR_ATTESTATION_FAILED: return "device_attestation_failed";
        default: return "unknown_error";
    }
}

mg_gate_t* mg_gate_create(const mg_config_t* config, mg_status_t* out_status) {
    auto set_st = [&](mg_status_t s) {
        if (out_status) *out_status = s;
    };

    if (sodium_init() < 0) {
        set_st(MG_ERR_CRYPTO_ERROR);
        return nullptr;
    }

    if (!config || !config->public_key_b64url || !config->app_id || !config->model_id) {
        set_st(MG_ERR_INVALID_ARG);
        return nullptr;
    }

    std::vector<uint8_t> pk;
    if (!b64url_decode(config->public_key_b64url, pk) || pk.size() != crypto_sign_PUBLICKEYBYTES) {
        set_st(MG_ERR_INVALID_ARG);
        return nullptr;
    }

    auto* gate = new mg_gate_t();
    std::memcpy(gate->public_key, pk.data(), crypto_sign_PUBLICKEYBYTES);
    gate->app_id = config->app_id;
    gate->model_id = config->model_id;
    if (config->device_fingerprint && config->device_fingerprint[0] != '\0') {
        gate->device_hash = sha256_hex(config->device_fingerprint);
    }
    if (config->state_mac_secret && config->state_mac_secret[0] != '\0') {
        gate->state_mac_secret = config->state_mac_secret;
    } else {
        // Fallback deterministic key derived from public key + app_id + device_hash
        gate->state_mac_secret = std::string(config->public_key_b64url) + ":" +
                                 gate->app_id + ":" + gate->device_hash;
    }
    gate->clock_skew_tolerance_sec =
        config->clock_skew_tolerance_sec > 0 ? config->clock_skew_tolerance_sec : kDefaultClockSkewSec;
    gate->lease_refresh_window_sec =
        config->lease_refresh_window_sec > 0 ? config->lease_refresh_window_sec : kDefaultLeaseRefreshWindowSec;
    gate->state_store = config->state_store;
    gate->lease_sync = config->lease_sync;
    gate->clock = config->clock;
    gate->attestation = config->attestation;

    set_st(MG_OK);
    return gate;
}

void mg_gate_destroy(mg_gate_t* gate) {
    delete gate;
}

mg_status_t mg_gate_set_license(mg_gate_t* gate, const char* license_token) {
    if (!gate || !license_token) return MG_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(gate->mu);
    return gate->apply_license_locked(license_token);
}

mg_status_t mg_gate_renew_license(mg_gate_t* gate, const char* new_license_token) {
    if (!gate || !new_license_token) return MG_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(gate->mu);
    mg_status_t st = gate->apply_license_locked(new_license_token);
    if (st != MG_OK) return st;
    return gate->validate_locked(nullptr);
}

mg_status_t mg_gate_validate(mg_gate_t* gate, const char* required_feature) {
    if (!gate) return MG_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(gate->mu);
    return gate->validate_locked(required_feature);
}

mg_status_t mg_gate_refresh_lease(mg_gate_t* gate) {
    if (!gate) return MG_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(gate->mu);
    return gate->refresh_lease_locked();
}

mg_status_t mg_gate_get_license_info(const mg_gate_t* gate, mg_license_info_t* out_info) {
    if (!gate || !out_info) return MG_ERR_INVALID_ARG;
    auto* mutable_gate = const_cast<mg_gate_t*>(gate);
    std::lock_guard<std::mutex> lock(mutable_gate->mu);
    if (!gate->has_license) return MG_ERR_NOT_INITIALIZED;

    std::memset(out_info, 0, sizeof(*out_info));
    copy_str(out_info->license_id, sizeof(out_info->license_id), gate->claims.license_id);
    copy_str(out_info->app_id, sizeof(out_info->app_id), gate->claims.app_id);
    copy_str(out_info->model_id, sizeof(out_info->model_id), gate->claims.model_id);
    copy_str(out_info->tier, sizeof(out_info->tier), gate->claims.tier);
    copy_str(out_info->device_hash, sizeof(out_info->device_hash), gate->claims.device_hash);

    std::string csv;
    for (size_t i = 0; i < gate->claims.features.size(); ++i) {
        if (i > 0) csv.push_back(',');
        csv += gate->claims.features[i];
    }
    copy_str(out_info->features_csv, sizeof(out_info->features_csv), csv);
    copy_str(out_info->renewal_url, sizeof(out_info->renewal_url), gate->claims.renewal_url);

    out_info->issued_at = gate->claims.issued_at;
    out_info->expires_at = gate->claims.expires_at;
    out_info->lease_expires_at = gate->claims.lease_expires_at;
    out_info->limits = gate->claims.limits;
    return MG_OK;
}

mg_status_t mg_gate_get_status(mg_gate_t* gate,
                               int32_t warning_window_days,
                               mg_license_status_t* out_status) {
    if (!gate || !out_status) return MG_ERR_INVALID_ARG;
    std::memset(out_status, 0, sizeof(*out_status));

    std::lock_guard<std::mutex> lock(gate->mu);
    if (!gate->has_license) {
        out_status->state = MG_LIFECYCLE_NOT_LOADED;
        return MG_OK;
    }

    copy_str(out_status->renewal_url, sizeof(out_status->renewal_url), gate->claims.renewal_url);

    int64_t now = 0;
    if (gate->check_and_advance_clock_locked(now) == MG_ERR_CLOCK_ROLLBACK) {
        out_status->state = MG_LIFECYCLE_CLOCK_ROLLBACK;
        out_status->seconds_remaining = 0;
        out_status->days_remaining = 0;
        return MG_OK;
    }

    if (gate->claims.expires_at <= 0) {
        out_status->state = MG_LIFECYCLE_ACTIVE;
        out_status->seconds_remaining = -1;
        out_status->days_remaining = -1;
        return MG_OK;
    }

    int64_t remaining = gate->claims.expires_at - now;
    if (remaining <= 0) {
        out_status->state = MG_LIFECYCLE_EXPIRED;
        out_status->seconds_remaining = 0;
        out_status->days_remaining = 0;
        return MG_OK;
    }

    int32_t warn_days = warning_window_days > 0 ? warning_window_days : 30;
    int64_t warn_sec = static_cast<int64_t>(warn_days) * 86400;
    out_status->seconds_remaining = remaining;
    out_status->days_remaining = static_cast<int32_t>((remaining + 86399) / 86400);
    out_status->state = (remaining <= warn_sec) ? MG_LIFECYCLE_EXPIRING_SOON : MG_LIFECYCLE_ACTIVE;
    return MG_OK;
}

mg_status_t mg_gate_get_usage(const mg_gate_t* gate, mg_usage_t* out_usage) {
    if (!gate || !out_usage) return MG_ERR_INVALID_ARG;
    auto* mutable_gate = const_cast<mg_gate_t*>(gate);
    std::lock_guard<std::mutex> lock(mutable_gate->mu);
    if (!gate->has_license) return MG_ERR_NOT_INITIALIZED;

    out_usage->requests_used = gate->state.requests_used;
    out_usage->total_tokens_used = gate->state.total_tokens_used;
    out_usage->last_seen_timestamp = gate->state.last_seen_timestamp;
    return MG_OK;
}

mg_status_t mg_gate_infer(mg_gate_t* gate,
                          const mg_inference_request_t* req,
                          const mg_inference_cb_t* engine,
                          mg_inference_result_t* out_result) {
    if (!gate || !req || !req->prompt || !engine || !engine->run || !out_result) {
        return MG_ERR_INVALID_ARG;
    }
    std::memset(out_result, 0, sizeof(*out_result));

    uint64_t effective_max_out = req->max_output_tokens;
    {
        std::lock_guard<std::mutex> lock(gate->mu);
        mg_status_t st = gate->validate_locked(req->required_feature);
        if (st != MG_OK) return st;

        const auto& lim = gate->claims.limits;
        if (lim.max_requests > 0 && gate->state.requests_used >= lim.max_requests) {
            return MG_ERR_QUOTA_REQUESTS_EXCEEDED;
        }
        if (lim.max_input_tokens > 0 && req->estimated_input_tokens > lim.max_input_tokens) {
            return MG_ERR_QUOTA_INPUT_TOKENS_EXCEEDED;
        }
        if (lim.max_output_tokens > 0) {
            if (req->max_output_tokens > lim.max_output_tokens) {
                return MG_ERR_QUOTA_OUTPUT_TOKENS_EXCEEDED;
            }
            if (effective_max_out == 0) {
                effective_max_out = lim.max_output_tokens;
            }
        }
        if (lim.max_total_tokens > 0 &&
            (gate->state.total_tokens_used + req->estimated_input_tokens) > lim.max_total_tokens) {
            return MG_ERR_QUOTA_TOTAL_TOKENS_EXCEEDED;
        }
    }

    // Execute inference outside the gate mutex so long-running model calls don't block getters.
    size_t buf_len = kInitialInferenceBufSize;
    std::vector<char> out_buf(buf_len);
    uint64_t actual_in = req->estimated_input_tokens;
    uint64_t actual_out = 0;

    int rc = engine->run(engine->user_data, req->prompt, effective_max_out,
                         out_buf.data(), &buf_len, &actual_in, &actual_out);
    if (rc == MG_ERR_BUFFER_TOO_SMALL && buf_len > out_buf.size()) {
        out_buf.resize(buf_len + 1);
        rc = engine->run(engine->user_data, req->prompt, effective_max_out,
                         out_buf.data(), &buf_len, &actual_in, &actual_out);
    }
    if (rc != 0) {
        return MG_ERR_INFERENCE_FAILED;
    }

    char* heap_text = static_cast<char*>(std::malloc(buf_len + 1));
    if (!heap_text) return MG_ERR_INFERENCE_FAILED;
    std::memcpy(heap_text, out_buf.data(), buf_len);
    heap_text[buf_len] = '\0';

    out_result->output_text = heap_text;
    out_result->input_tokens = actual_in;
    out_result->output_tokens = actual_out;

    {
        std::lock_guard<std::mutex> lock(gate->mu);
        gate->state.requests_used += 1;
        gate->state.total_tokens_used += (actual_in + actual_out);
        gate->save_state(gate->claims.license_id, gate->state);
    }

    return MG_OK;
}

void mg_inference_result_free(mg_inference_result_t* result) {
    if (!result) return;
    std::free(result->output_text);
    result->output_text = nullptr;
}

mg_status_t mg_keygen(char* out_pub_b64, size_t pub_cap, char* out_sec_b64, size_t sec_cap) {
    if (sodium_init() < 0) return MG_ERR_CRYPTO_ERROR;
    if (!out_pub_b64 || !out_sec_b64) return MG_ERR_INVALID_ARG;

    uint8_t pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t sk[crypto_sign_SECRETKEYBYTES];
    crypto_sign_ed25519_keypair(pk, sk);

    std::string pk_b64, sk_b64;
    if (!b64url_encode(pk, sizeof(pk), pk_b64) || !b64url_encode(sk, sizeof(sk), sk_b64)) {
        return MG_ERR_CRYPTO_ERROR;
    }
    if (pk_b64.size() + 1 > pub_cap || sk_b64.size() + 1 > sec_cap) {
        return MG_ERR_BUFFER_TOO_SMALL;
    }
    copy_str(out_pub_b64, pub_cap, pk_b64);
    copy_str(out_sec_b64, sec_cap, sk_b64);
    return MG_OK;
}

mg_status_t mg_hash_device_id(const char* raw_device_id, char* out_hex, size_t hex_cap) {
    if (sodium_init() < 0) return MG_ERR_CRYPTO_ERROR;
    if (!raw_device_id || !out_hex) return MG_ERR_INVALID_ARG;
    std::string hex = sha256_hex(raw_device_id);
    if (hex.size() + 1 > hex_cap) return MG_ERR_BUFFER_TOO_SMALL;
    copy_str(out_hex, hex_cap, hex);
    return MG_OK;
}

mg_status_t mg_sign_token(const char* payload_json,
                          const char* secret_key_b64url,
                          char* out_token,
                          size_t token_cap) {
    if (sodium_init() < 0) return MG_ERR_CRYPTO_ERROR;
    if (!payload_json || !secret_key_b64url || !out_token) return MG_ERR_INVALID_ARG;

    std::vector<uint8_t> sk;
    if (!b64url_decode(secret_key_b64url, sk) || sk.size() != crypto_sign_SECRETKEYBYTES) {
        return MG_ERR_INVALID_ARG;
    }

    std::string payload_b64;
    if (!b64url_encode(reinterpret_cast<const uint8_t*>(payload_json),
                       std::strlen(payload_json), payload_b64)) {
        return MG_ERR_CRYPTO_ERROR;
    }

    uint8_t sig[crypto_sign_BYTES];
    unsigned long long sig_len = 0;
    if (crypto_sign_ed25519_detached(sig, &sig_len,
                                     reinterpret_cast<const unsigned char*>(payload_b64.data()),
                                     payload_b64.size(), sk.data()) != 0) {
        return MG_ERR_CRYPTO_ERROR;
    }

    std::string sig_b64;
    if (!b64url_encode(sig, sizeof(sig), sig_b64)) {
        return MG_ERR_CRYPTO_ERROR;
    }

    std::string full = std::string(kTokenPrefix) + payload_b64 + "." + sig_b64;
    if (full.size() + 1 > token_cap) return MG_ERR_BUFFER_TOO_SMALL;
    copy_str(out_token, token_cap, full);
    return MG_OK;
}

mg_status_t mg_generate_model_key(char* out_key_b64, size_t key_cap) {
    if (sodium_init() < 0) return MG_ERR_CRYPTO_ERROR;
    if (!out_key_b64) return MG_ERR_INVALID_ARG;

    uint8_t key[crypto_secretstream_xchacha20poly1305_KEYBYTES];
    crypto_secretstream_xchacha20poly1305_keygen(key);
    std::string b64;
    bool ok = b64url_encode(key, sizeof(key), b64);
    sodium_memzero(key, sizeof(key));
    if (!ok) return MG_ERR_CRYPTO_ERROR;
    if (b64.size() + 1 > key_cap) return MG_ERR_BUFFER_TOO_SMALL;
    copy_str(out_key_b64, key_cap, b64);
    return MG_OK;
}

mg_status_t mg_encrypt_model_file(const char* input_path,
                                  const char* output_path,
                                  const char* model_key_b64url) {
    if (sodium_init() < 0) return MG_ERR_CRYPTO_ERROR;
    if (!input_path || !output_path || !model_key_b64url) return MG_ERR_INVALID_ARG;

    std::vector<uint8_t> key;
    if (!b64url_decode(model_key_b64url, key) ||
        key.size() != crypto_secretstream_xchacha20poly1305_KEYBYTES) {
        return MG_ERR_INVALID_ARG;
    }

    std::ifstream in(input_path, std::ios::binary);
    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    if (!in.is_open() || !out.is_open()) {
        sodium_memzero(key.data(), key.size());
        return MG_ERR_IO_ERROR;
    }

    crypto_secretstream_xchacha20poly1305_state state;
    uint8_t header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    crypto_secretstream_xchacha20poly1305_init_push(&state, header, key.data());
    sodium_memzero(key.data(), key.size());

    out.write(kModelMagic, sizeof(kModelMagic));
    out.write(reinterpret_cast<const char*>(header), sizeof(header));

    std::vector<uint8_t> in_buf(kModelChunkSize);
    std::vector<uint8_t> out_buf(kModelChunkSize + crypto_secretstream_xchacha20poly1305_ABYTES);

    while (true) {
        in.read(reinterpret_cast<char*>(in_buf.data()), static_cast<std::streamsize>(in_buf.size()));
        std::streamsize n = in.gcount();
        bool eof = in.eof() || (in.peek() == std::ifstream::traits_type::eof());
        uint8_t tag = eof ? crypto_secretstream_xchacha20poly1305_TAG_FINAL : 0;

        unsigned long long out_len = 0;
        if (crypto_secretstream_xchacha20poly1305_push(
                &state, out_buf.data(), &out_len,
                in_buf.data(), static_cast<unsigned long long>(n),
                nullptr, 0, tag) != 0) {
            return MG_ERR_CRYPTO_ERROR;
        }
        uint32_t frame_len = static_cast<uint32_t>(out_len);
        uint8_t len_le[4] = {
            static_cast<uint8_t>(frame_len & 0xFF),
            static_cast<uint8_t>((frame_len >> 8) & 0xFF),
            static_cast<uint8_t>((frame_len >> 16) & 0xFF),
            static_cast<uint8_t>((frame_len >> 24) & 0xFF)
        };
        out.write(reinterpret_cast<const char*>(len_le), 4);
        out.write(reinterpret_cast<const char*>(out_buf.data()), static_cast<std::streamsize>(out_len));
        if (!out.good()) return MG_ERR_IO_ERROR;
        if (eof) break;
    }

    return MG_OK;
}

mg_status_t mg_gate_decrypt_model_stream(mg_gate_t* gate,
                                         const char* encrypted_path,
                                         const mg_chunk_cb_t* on_chunk) {
    if (!gate || !encrypted_path || !on_chunk || !on_chunk->on_chunk) {
        return MG_ERR_INVALID_ARG;
    }

    std::string key_b64;
    {
        std::lock_guard<std::mutex> lock(gate->mu);
        mg_status_t st = gate->validate_locked(nullptr);
        if (st != MG_OK) return st;
        if (gate->claims.model_key_b64url.empty()) return MG_ERR_MODEL_KEY_MISSING;
        key_b64 = gate->claims.model_key_b64url;
    }

    std::vector<uint8_t> key;
    if (!b64url_decode(key_b64, key) ||
        key.size() != crypto_secretstream_xchacha20poly1305_KEYBYTES) {
        sodium_memzero(key_b64.data(), key_b64.size());
        return MG_ERR_MODEL_DECRYPT_FAILED;
    }
    sodium_memzero(key_b64.data(), key_b64.size());

    std::ifstream in(encrypted_path, std::ios::binary);
    if (!in.is_open()) {
        sodium_memzero(key.data(), key.size());
        return MG_ERR_IO_ERROR;
    }

    char magic[sizeof(kModelMagic)];
    uint8_t header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    in.read(magic, sizeof(magic));
    in.read(reinterpret_cast<char*>(header), sizeof(header));
    if (!in.good() || std::memcmp(magic, kModelMagic, sizeof(kModelMagic)) != 0) {
        sodium_memzero(key.data(), key.size());
        return MG_ERR_MODEL_DECRYPT_FAILED;
    }

    crypto_secretstream_xchacha20poly1305_state state;
    if (crypto_secretstream_xchacha20poly1305_init_pull(&state, header, key.data()) != 0) {
        sodium_memzero(key.data(), key.size());
        return MG_ERR_MODEL_DECRYPT_FAILED;
    }
    sodium_memzero(key.data(), key.size());

    bool saw_final = false;
    while (!saw_final) {
        uint8_t len_le[4];
        in.read(reinterpret_cast<char*>(len_le), 4);
        if (!in.good()) return MG_ERR_MODEL_DECRYPT_FAILED;
        uint32_t frame_len = static_cast<uint32_t>(len_le[0]) |
                             (static_cast<uint32_t>(len_le[1]) << 8) |
                             (static_cast<uint32_t>(len_le[2]) << 16) |
                             (static_cast<uint32_t>(len_le[3]) << 24);
        if (frame_len < crypto_secretstream_xchacha20poly1305_ABYTES ||
            frame_len > kModelChunkSize + crypto_secretstream_xchacha20poly1305_ABYTES + 1024) {
            return MG_ERR_MODEL_DECRYPT_FAILED;
        }

        std::vector<uint8_t> cipher(frame_len);
        in.read(reinterpret_cast<char*>(cipher.data()), static_cast<std::streamsize>(frame_len));
        if (!in.good()) return MG_ERR_MODEL_DECRYPT_FAILED;

        std::vector<uint8_t> plain(frame_len - crypto_secretstream_xchacha20poly1305_ABYTES);
        unsigned long long plain_len = 0;
        uint8_t tag = 0;
        if (crypto_secretstream_xchacha20poly1305_pull(
                &state, plain.data(), &plain_len, &tag,
                cipher.data(), frame_len, nullptr, 0) != 0) {
            return MG_ERR_MODEL_DECRYPT_FAILED;
        }

        if (plain_len > 0) {
            if (on_chunk->on_chunk(on_chunk->user_data, plain.data(), static_cast<size_t>(plain_len)) != 0) {
                sodium_memzero(plain.data(), plain.size());
                return MG_ERR_MODEL_DECRYPT_FAILED;
            }
        }
        sodium_memzero(plain.data(), plain.size());
        if (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
            saw_final = true;
        }
    }

    return MG_OK;
}

mg_status_t mg_gate_decrypt_model_to_memory(mg_gate_t* gate,
                                            const char* encrypted_path,
                                            uint8_t** out_buf,
                                            size_t* out_len) {
    if (!out_buf || !out_len) return MG_ERR_INVALID_ARG;
    *out_buf = nullptr;
    *out_len = 0;

    std::vector<uint8_t> acc;
    auto collect = [](void* ud, const uint8_t* data, size_t len) -> int {
        auto* v = static_cast<std::vector<uint8_t>*>(ud);
        v->insert(v->end(), data, data + len);
        return 0;
    };
    mg_chunk_cb_t cb{&acc, collect};
    mg_status_t st = mg_gate_decrypt_model_stream(gate, encrypted_path, &cb);
    if (st != MG_OK) {
        if (!acc.empty()) sodium_memzero(acc.data(), acc.size());
        return st;
    }

    uint8_t* mem = static_cast<uint8_t*>(std::malloc(acc.size() > 0 ? acc.size() : 1));
    if (!mem) {
        if (!acc.empty()) sodium_memzero(acc.data(), acc.size());
        return MG_ERR_CRYPTO_ERROR;
    }
    if (!acc.empty()) {
        std::memcpy(mem, acc.data(), acc.size());
        sodium_memzero(acc.data(), acc.size());
    }
    *out_buf = mem;
    *out_len = acc.size();
    return MG_OK;
}

void mg_free_secure_buffer(uint8_t* buf, size_t len) {
    if (!buf) return;
    if (len > 0) sodium_memzero(buf, len);
    std::free(buf);
}

} // extern "C"
