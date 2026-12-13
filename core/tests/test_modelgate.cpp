#include "modelgate.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct FakeClock {
    int64_t now = 1700000000;
    static int64_t get(void* ud) {
        return static_cast<FakeClock*>(ud)->now;
    }
};

struct FakeStore {
    std::unordered_map<std::string, std::string> kv;

    static int read(void* ud, const char* key, char* out_buf, size_t* in_out_len) {
        auto* self = static_cast<FakeStore*>(ud);
        auto it = self->kv.find(key);
        if (it == self->kv.end()) return 1;
        if (it->second.size() > *in_out_len) return MG_ERR_BUFFER_TOO_SMALL;
        std::memcpy(out_buf, it->second.data(), it->second.size());
        *in_out_len = it->second.size();
        return 0;
    }

    static int write(void* ud, const char* key, const char* data, size_t len) {
        auto* self = static_cast<FakeStore*>(ud);
        self->kv[key] = std::string(data, len);
        return 0;
    }
};

struct MockInferenceEngine {
    int calls = 0;
    uint64_t simulated_out_tokens = 25;

    static int run(void* ud,
                   const char* prompt,
                   uint64_t /*max_output_tokens*/,
                   char* out_text_buf,
                   size_t* in_out_text_len,
                   uint64_t* out_input_tokens,
                   uint64_t* out_output_tokens) {
        auto* self = static_cast<MockInferenceEngine*>(ud);
        self->calls++;
        std::string reply = std::string("echo:") + prompt;
        if (reply.size() > *in_out_text_len) {
            *in_out_text_len = reply.size();
            return MG_ERR_BUFFER_TOO_SMALL;
        }
        std::memcpy(out_text_buf, reply.data(), reply.size());
        *in_out_text_len = reply.size();
        *out_input_tokens = 10;
        *out_output_tokens = self->simulated_out_tokens;
        return 0;
    }
};

std::string make_token(const std::string& sk,
                       const std::string& lic_id,
                       const std::string& app_id,
                       const std::string& model_id,
                       const std::string& device_hash,
                       const std::string& tier,
                       const std::string& features_json,
                       int64_t issued_at,
                       int64_t expires_at,
                       int64_t lease_expires_at,
                       uint64_t max_req,
                       uint64_t max_in,
                       uint64_t max_out,
                       uint64_t max_tot) {
    std::ostringstream oss;
    oss << "{"
        << "\"v\":1,"
        << "\"lic_id\":\"" << lic_id << "\","
        << "\"app_id\":\"" << app_id << "\","
        << "\"model_id\":\"" << model_id << "\","
        << "\"device_hash\":\"" << device_hash << "\","
        << "\"tier\":\"" << tier << "\","
        << "\"features\":" << features_json << ","
        << "\"issued_at\":" << issued_at << ","
        << "\"expires_at\":" << expires_at << ","
        << "\"lease_expires_at\":" << lease_expires_at << ","
        << "\"limits\":{"
        << "\"max_requests\":" << max_req << ","
        << "\"max_input_tokens\":" << max_in << ","
        << "\"max_output_tokens\":" << max_out << ","
        << "\"max_total_tokens\":" << max_tot
        << "}}";
    char tok[8192];
    mg_status_t st = mg_sign_token(oss.str().c_str(), sk.c_str(), tok, sizeof(tok));
    assert(st == MG_OK);
    return std::string(tok);
}

struct FakeLeaseServer {
    std::string sk;
    std::string device_hash;
    int64_t next_issued_at = 0;
    int64_t next_lease_exp = 0;
    int64_t hard_exp = 0;
    int refresh_calls = 0;
    bool should_fail = false;

    static int refresh(void* ud, const char* req_json, char* out_buf, size_t* in_out_len) {
        auto* self = static_cast<FakeLeaseServer*>(ud);
        self->refresh_calls++;
        assert(std::strstr(req_json, "\"license_id\"") != nullptr);
        if (self->should_fail) return 1;
        std::string tok = make_token(self->sk, "lic-hybrid", "com.acme.app", "llama-3.2-3b",
                                     self->device_hash, "pro", "[\"chat\",\"vision\"]",
                                     self->next_issued_at, self->hard_exp, self->next_lease_exp,
                                     2, 100, 100, 1000);
        if (tok.size() > *in_out_len) return MG_ERR_BUFFER_TOO_SMALL;
        std::memcpy(out_buf, tok.data(), tok.size());
        *in_out_len = tok.size();
        return 0;
    }
};

} // namespace

int main() {
    assert(mg_init() == MG_OK);

    char pub[128], sec[256];
    assert(mg_keygen(pub, sizeof(pub), sec, sizeof(sec)) == MG_OK);

    char dev_hash[128];
    assert(mg_hash_device_id("device-uuid-1234", dev_hash, sizeof(dev_hash)) == MG_OK);

    // 1. Valid license, feature gating, inference, and quotas
    {
        FakeClock clock;
        FakeStore store;
        MockInferenceEngine engine;

        mg_config_t cfg{};
        cfg.public_key_b64url = pub;
        cfg.app_id = "com.acme.app";
        cfg.model_id = "llama-3.2-3b";
        cfg.device_fingerprint = "device-uuid-1234";
        cfg.state_mac_secret = "device-keychain-secret";
        cfg.state_store = {&store, FakeStore::read, FakeStore::write};
        cfg.clock = {&clock, FakeClock::get};

        mg_status_t st = MG_OK;
        mg_gate_t* gate = mg_gate_create(&cfg, &st);
        assert(gate != nullptr && st == MG_OK);

        std::string tok = make_token(sec, "lic-1", "com.acme.app", "llama-3.2-3b", dev_hash,
                                     "pro", "[\"chat\"]",
                                     clock.now, clock.now + 86400 * 30, clock.now + 86400,
                                     2, 50, 100, 100);
        assert(mg_gate_set_license(gate, tok.c_str()) == MG_OK);

        // Tampered token rejected
        std::string bad_tok = tok;
        bad_tok[10] = (bad_tok[10] == 'A') ? 'B' : 'A';
        assert(mg_gate_set_license(gate, bad_tok.c_str()) == MG_ERR_INVALID_SIGNATURE);

        // Feature denied
        assert(mg_gate_validate(gate, "vision") == MG_ERR_FEATURE_DENIED);
        assert(mg_gate_validate(gate, "chat") == MG_OK);

        // Input / output token limits enforced pre-flight
        mg_inference_cb_t cb{&engine, MockInferenceEngine::run};
        mg_inference_result_t res{};

        mg_inference_request_t too_big_in{"hi", 60, 50, "chat"};
        assert(mg_gate_infer(gate, &too_big_in, &cb, &res) == MG_ERR_QUOTA_INPUT_TOKENS_EXCEEDED);

        mg_inference_request_t too_big_out{"hi", 10, 200, "chat"};
        assert(mg_gate_infer(gate, &too_big_out, &cb, &res) == MG_ERR_QUOTA_OUTPUT_TOKENS_EXCEEDED);

        // Valid inference #1 (10 in + 25 out = 35 tokens)
        mg_inference_request_t req{"hello", 10, 50, "chat"};
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_OK);
        assert(std::string(res.output_text) == "echo:hello");
        assert(res.input_tokens == 10 && res.output_tokens == 25);
        mg_inference_result_free(&res);

        // Valid inference #2 (total 70 tokens, 2 requests)
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_OK);
        mg_inference_result_free(&res);

        mg_usage_t usage{};
        assert(mg_gate_get_usage(gate, &usage) == MG_OK);
        assert(usage.requests_used == 2);
        assert(usage.total_tokens_used == 70);

        // Inference #3 exceeds max_requests=2
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_ERR_QUOTA_REQUESTS_EXCEEDED);
        assert(engine.calls == 2);

        // Clock rollback attack detected
        clock.now -= 1000;
        assert(mg_gate_validate(gate, "chat") == MG_ERR_CLOCK_ROLLBACK);

        mg_gate_destroy(gate);
    }

    // 2. Device mismatch, app mismatch, model mismatch
    {
        FakeClock clock;
        mg_config_t cfg{};
        cfg.public_key_b64url = pub;
        cfg.app_id = "com.acme.app";
        cfg.model_id = "llama-3.2-3b";
        cfg.device_fingerprint = "wrong-device";
        cfg.clock = {&clock, FakeClock::get};

        mg_gate_t* gate = mg_gate_create(&cfg, nullptr);
        std::string tok_dev = make_token(sec, "lic-d", "com.acme.app", "llama-3.2-3b", dev_hash,
                                         "pro", "[\"chat\"]", clock.now, clock.now + 3600, 0,
                                         0, 0, 0, 0);
        assert(mg_gate_set_license(gate, tok_dev.c_str()) == MG_ERR_DEVICE_MISMATCH);

        std::string tok_app = make_token(sec, "lic-a", "com.other.app", "llama-3.2-3b", "",
                                         "pro", "[\"chat\"]", clock.now, clock.now + 3600, 0,
                                         0, 0, 0, 0);
        assert(mg_gate_set_license(gate, tok_app.c_str()) == MG_ERR_APP_MISMATCH);

        std::string tok_mod = make_token(sec, "lic-m", "com.acme.app", "other-model", "",
                                         "pro", "[\"chat\"]", clock.now, clock.now + 3600, 0,
                                         0, 0, 0, 0);
        assert(mg_gate_set_license(gate, tok_mod.c_str()) == MG_ERR_MODEL_MISMATCH);

        mg_gate_destroy(gate);
    }

    // 3. Hybrid lease expiration + automatic refresh + counter reset
    {
        FakeClock clock;
        FakeStore store;
        MockInferenceEngine engine;
        FakeLeaseServer server{sec, dev_hash, clock.now + 90000, clock.now + 180000,
                               clock.now + 86400 * 30, 0, false};

        mg_config_t cfg{};
        cfg.public_key_b64url = pub;
        cfg.app_id = "com.acme.app";
        cfg.model_id = "llama-3.2-3b";
        cfg.device_fingerprint = "device-uuid-1234";
        cfg.state_mac_secret = "secret-hybrid";
        cfg.state_store = {&store, FakeStore::read, FakeStore::write};
        cfg.lease_sync = {&server, FakeLeaseServer::refresh};
        cfg.clock = {&clock, FakeClock::get};

        mg_gate_t* gate = mg_gate_create(&cfg, nullptr);
        std::string initial_tok = make_token(sec, "lic-hybrid", "com.acme.app", "llama-3.2-3b",
                                             dev_hash, "pro", "[\"chat\"]",
                                             clock.now, clock.now + 86400 * 30, clock.now + 86400,
                                             2, 100, 100, 1000);
        assert(mg_gate_set_license(gate, initial_tok.c_str()) == MG_OK);

        // Exhaust 2 requests in first lease
        mg_inference_cb_t cb{&engine, MockInferenceEngine::run};
        mg_inference_result_t res{};
        mg_inference_request_t req{"hi", 10, 50, "chat"};
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_OK);
        mg_inference_result_free(&res);
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_OK);
        mg_inference_result_free(&res);
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_ERR_QUOTA_REQUESTS_EXCEEDED);

        // Advance time past lease_expires_at (86400s) -> triggers hybrid lease refresh!
        clock.now += 90000;
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_OK);
        mg_inference_result_free(&res);
        assert(server.refresh_calls == 1);

        // New lease also unlocked "vision" feature and reset counter to 1
        assert(mg_gate_validate(gate, "vision") == MG_OK);
        mg_usage_t usage{};
        assert(mg_gate_get_usage(gate, &usage) == MG_OK);
        assert(usage.requests_used == 1);

        // Advance time past hard license expiry
        clock.now += 86400 * 31;
        assert(mg_gate_validate(gate, "chat") == MG_ERR_LICENSE_EXPIRED);

        mg_gate_destroy(gate);
    }

    // 4. Local state tampering detection
    {
        FakeClock clock;
        FakeStore store;
        mg_config_t cfg{};
        cfg.public_key_b64url = pub;
        cfg.app_id = "com.acme.app";
        cfg.model_id = "llama-3.2-3b";
        cfg.state_mac_secret = "secret-mac";
        cfg.state_store = {&store, FakeStore::read, FakeStore::write};
        cfg.clock = {&clock, FakeClock::get};

        mg_gate_t* gate = mg_gate_create(&cfg, nullptr);
        std::string tok = make_token(sec, "lic-tamper", "com.acme.app", "llama-3.2-3b", "",
                                     "pro", "[\"chat\"]", clock.now, clock.now + 3600, 0,
                                     5, 0, 0, 0);
        assert(mg_gate_set_license(gate, tok.c_str()) == MG_OK);

        // Tamper with persisted state JSON directly
        store.kv["mg_state_lic-tamper"] = "deadbeef|{\"req\":0,\"tok\":0,\"ts\":0,\"iat\":0,\"lexp\":0}";
        assert(mg_gate_set_license(gate, tok.c_str()) == MG_ERR_STATE_TAMPERED);

        mg_gate_destroy(gate);
    }

    // 5. AEAD model weight protection (encrypt -> decrypt to memory & stream + tamper rejection)
    {
        FakeClock clock;
        char model_key[128];
        assert(mg_generate_model_key(model_key, sizeof(model_key)) == MG_OK);

        const std::string raw_path = "/tmp/mg_test_model.bin";
        const std::string enc_path = "/tmp/mg_test_model.mgenc";

        // Multi-chunk payload (> 64KB) to exercise streaming secretstream frames
        std::string original_weights(150000, '\0');
        for (size_t i = 0; i < original_weights.size(); ++i) {
            original_weights[i] = static_cast<char>((i * 31 + 7) & 0xFF);
        }
        {
            std::ofstream ofs(raw_path, std::ios::binary | std::ios::trunc);
            ofs.write(original_weights.data(), static_cast<std::streamsize>(original_weights.size()));
        }

        assert(mg_encrypt_model_file(raw_path.c_str(), enc_path.c_str(), model_key) == MG_OK);

        mg_config_t cfg{};
        cfg.public_key_b64url = pub;
        cfg.app_id = "com.acme.app";
        cfg.model_id = "llama-3.2-3b";
        cfg.clock = {&clock, FakeClock::get};
        mg_gate_t* gate = mg_gate_create(&cfg, nullptr);

        // License without model_key -> MG_ERR_MODEL_KEY_MISSING
        std::string no_key_tok = make_token(sec, "lic-nokey", "com.acme.app", "llama-3.2-3b", "",
                                            "pro", "[\"chat\"]", clock.now, clock.now + 3600, 0,
                                            0, 0, 0, 0);
        assert(mg_gate_set_license(gate, no_key_tok.c_str()) == MG_OK);
        uint8_t* dec_buf = nullptr;
        size_t dec_len = 0;
        assert(mg_gate_decrypt_model_to_memory(gate, enc_path.c_str(), &dec_buf, &dec_len) ==
               MG_ERR_MODEL_KEY_MISSING);

        // License WITH model_key -> decrypts cleanly
        std::ostringstream payload;
        payload << "{\"v\":1,\"lic_id\":\"lic-enc\",\"app_id\":\"com.acme.app\","
                << "\"model_id\":\"llama-3.2-3b\",\"tier\":\"pro\",\"features\":[\"chat\"],"
                << "\"model_key\":\"" << model_key << "\","
                << "\"issued_at\":" << clock.now << ",\"expires_at\":" << (clock.now + 3600) << "}";
        char enc_tok[8192];
        assert(mg_sign_token(payload.str().c_str(), sec, enc_tok, sizeof(enc_tok)) == MG_OK);
        assert(mg_gate_set_license(gate, enc_tok) == MG_OK);

        assert(mg_gate_decrypt_model_to_memory(gate, enc_path.c_str(), &dec_buf, &dec_len) == MG_OK);
        assert(dec_len == original_weights.size());
        assert(std::memcmp(dec_buf, original_weights.data(), dec_len) == 0);
        mg_free_secure_buffer(dec_buf, dec_len);

        // Tamper 1 byte in encrypted model -> AEAD tag fails
        {
            std::fstream fs(enc_path, std::ios::binary | std::ios::in | std::ios::out);
            fs.seekp(64);
            char flipped = 0;
            fs.read(&flipped, 1);
            flipped ^= 0x5A;
            fs.seekp(64);
            fs.write(&flipped, 1);
        }
        assert(mg_gate_decrypt_model_to_memory(gate, enc_path.c_str(), &dec_buf, &dec_len) ==
               MG_ERR_MODEL_DECRYPT_FAILED);

        std::remove(raw_path.c_str());
        std::remove(enc_path.c_str());
        mg_gate_destroy(gate);
    }

    // 6. Device attestation callback attached on hybrid lease refresh
    {
        FakeClock clock;
        struct MockAttest {
            bool fail = false;
            int calls = 0;
            static int get(void* ud, const char* ch, char* out, size_t* len) {
                auto* self = static_cast<MockAttest*>(ud);
                self->calls++;
                assert(std::strstr(ch, "\"license_id\"") != nullptr);
                if (self->fail) return 1;
                std::string json = "{\"platform\":\"apple_app_attest\",\"key_id\":\"k1\",\"assertion\":\"abc\"}";
                std::memcpy(out, json.data(), json.size());
                *len = json.size();
                return 0;
            }
        } attest;

        struct AttestCheckingServer {
            std::string sk;
            int64_t next_iat;
            int64_t next_lexp;
            bool saw_attestation = false;
            static int refresh(void* ud, const char* req_json, char* out, size_t* len) {
                auto* self = static_cast<AttestCheckingServer*>(ud);
                if (std::strstr(req_json, "\"attestation\":{\"platform\":\"apple_app_attest\"") != nullptr) {
                    self->saw_attestation = true;
                }
                std::string tok = make_token(self->sk, "lic-att", "com.acme.app", "llama-3.2-3b", "",
                                             "pro", "[\"chat\"]", self->next_iat, self->next_lexp + 3600,
                                             self->next_lexp, 0, 0, 0, 0);
                std::memcpy(out, tok.data(), tok.size());
                *len = tok.size();
                return 0;
            }
        } server{sec, clock.now + 100, clock.now + 7200, false};

        mg_config_t cfg{};
        cfg.public_key_b64url = pub;
        cfg.app_id = "com.acme.app";
        cfg.model_id = "llama-3.2-3b";
        cfg.lease_sync = {&server, AttestCheckingServer::refresh};
        cfg.attestation = {&attest, MockAttest::get};
        cfg.clock = {&clock, FakeClock::get};

        mg_gate_t* gate = mg_gate_create(&cfg, nullptr);
        std::string tok = make_token(sec, "lic-att", "com.acme.app", "llama-3.2-3b", "",
                                     "pro", "[\"chat\"]", clock.now, clock.now + 7200, clock.now + 60,
                                     0, 0, 0, 0);
        assert(mg_gate_set_license(gate, tok.c_str()) == MG_OK);

        assert(mg_gate_refresh_lease(gate) == MG_OK);
        assert(attest.calls == 1 && server.saw_attestation);

        attest.fail = true;
        assert(mg_gate_refresh_lease(gate) == MG_ERR_ATTESTATION_FAILED);

        mg_gate_destroy(gate);
    }

    // 7. Configurable-period offline lifecycle (active -> expiring_soon -> expired -> renewLicense)
    {
        FakeClock clock;
        FakeStore store;
        MockInferenceEngine engine;
        mg_config_t cfg{};
        cfg.public_key_b64url = pub;
        cfg.app_id = "com.acme.app";
        cfg.model_id = "llama-3.2-3b";
        cfg.state_mac_secret = "offline-secret";
        cfg.state_store = {&store, FakeStore::read, FakeStore::write};
        cfg.clock = {&clock, FakeClock::get};

        mg_gate_t* gate = mg_gate_create(&cfg, nullptr);
        const int64_t period_days = 90; // Configurable period (e.g., 90d, 180d, 365d)
        std::ostringstream p1;
        p1 << "{\"v\":1,\"lic_id\":\"lic-period\",\"app_id\":\"com.acme.app\","
           << "\"model_id\":\"llama-3.2-3b\",\"tier\":\"pro\",\"features\":[\"chat\"],"
           << "\"renewal_url\":\"https://acme.ai/renew?lic=lic-period\","
           << "\"issued_at\":" << clock.now
           << ",\"expires_at\":" << (clock.now + period_days * 86400) << "}";
        char tok1[8192];
        assert(mg_sign_token(p1.str().c_str(), sec, tok1, sizeof(tok1)) == MG_OK);
        assert(mg_gate_set_license(gate, tok1) == MG_OK);

        // Day 1: ACTIVE
        mg_license_status_t st{};
        assert(mg_gate_get_status(gate, 14, &st) == MG_OK);
        assert(st.state == MG_LIFECYCLE_ACTIVE);
        assert(st.days_remaining == 90);
        assert(std::string(st.renewal_url) == "https://acme.ai/renew?lic=lic-period");

        // Day 80 (10 days left, within 14-day warning window): EXPIRING_SOON, inference still works
        clock.now += 80 * 86400;
        assert(mg_gate_get_status(gate, 14, &st) == MG_OK);
        assert(st.state == MG_LIFECYCLE_EXPIRING_SOON);
        assert(st.days_remaining == 10);

        mg_inference_cb_t cb{&engine, MockInferenceEngine::run};
        mg_inference_request_t req{"hello", 5, 20, "chat"};
        mg_inference_result_t res{};
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_OK);
        mg_inference_result_free(&res);

        // Day 91: EXPIRED -> inference stops
        clock.now += 11 * 86400;
        assert(mg_gate_get_status(gate, 14, &st) == MG_OK);
        assert(st.state == MG_LIFECYCLE_EXPIRED);
        assert(st.days_remaining == 0);
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_ERR_LICENSE_EXPIRED);

        // Hot-swap renewLicense with a new 365-day token -> immediately ACTIVE again
        std::ostringstream p2;
        p2 << "{\"v\":1,\"lic_id\":\"lic-period\",\"app_id\":\"com.acme.app\","
           << "\"model_id\":\"llama-3.2-3b\",\"tier\":\"pro\",\"features\":[\"chat\"],"
           << "\"renewal_url\":\"https://acme.ai/renew?lic=lic-period\","
           << "\"issued_at\":" << clock.now
           << ",\"expires_at\":" << (clock.now + 365 * 86400) << "}";
        char tok2[8192];
        assert(mg_sign_token(p2.str().c_str(), sec, tok2, sizeof(tok2)) == MG_OK);
        assert(mg_gate_renew_license(gate, tok2) == MG_OK);

        assert(mg_gate_get_status(gate, 30, &st) == MG_OK);
        assert(st.state == MG_LIFECYCLE_ACTIVE);
        assert(st.days_remaining == 365);
        assert(mg_gate_infer(gate, &req, &cb, &res) == MG_OK);
        mg_inference_result_free(&res);

        mg_gate_destroy(gate);
    }

    std::cout << "All ModelGate C++ core tests passed!\n";
    return 0;
}
