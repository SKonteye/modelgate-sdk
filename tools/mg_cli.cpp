#include "modelgate.h"

#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cerr << "ModelGate CLI - License Keygen, Issuer & Verifier\n\n"
              << "Commands:\n"
              << "  mg-cli keygen\n"
              << "  mg-cli model-keygen\n"
              << "  mg-cli encrypt-model --in <raw_model> --out <enc_model> --key <model_key_b64>\n"
              << "  mg-cli hash-device <raw-device-id>\n"
              << "  mg-cli issue --secret <sk_b64> --lic-id <id> --app-id <app> --model-id <model>\n"
              << "               [--tier pro] [--device-id <raw_id>] [--features chat,vision]\n"
              << "               [--model-key <model_key_b64>] [--renewal-url <https://...>]\n"
              << "               [--ttl-days 365] [--lease-hours 0]\n"
              << "               [--max-requests 100] [--max-input-tokens 4096]\n"
              << "               [--max-output-tokens 1024] [--max-total-tokens 100000]\n"
              << "  mg-cli verify --pub <pk_b64> --app-id <app> --model-id <model>\n"
              << "                [--device-id <raw_id>] --token <MG1...>\n";
}

std::string json_escape(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

} // namespace

int main(int argc, char** argv) {
    if (mg_init() != MG_OK) {
        std::cerr << "Failed to initialize crypto\n";
        return 1;
    }
    if (argc < 2) {
        print_usage();
        return 1;
    }

    std::string cmd = argv[1];
    if (cmd == "keygen") {
        char pub[128], sec[256];
        if (mg_keygen(pub, sizeof(pub), sec, sizeof(sec)) != MG_OK) {
            std::cerr << "Keygen failed\n";
            return 1;
        }
        std::cout << "PUBLIC_KEY=" << pub << "\n";
        std::cout << "SECRET_KEY=" << sec << "\n";
        return 0;
    }

    if (cmd == "model-keygen") {
        char key[128];
        if (mg_generate_model_key(key, sizeof(key)) != MG_OK) {
            std::cerr << "Model keygen failed\n";
            return 1;
        }
        std::cout << "MODEL_KEY=" << key << "\n";
        return 0;
    }

    if (cmd == "encrypt-model") {
        std::string in_path, out_path, key;
        for (int i = 2; i + 1 < argc; i += 2) {
            std::string k = argv[i], v = argv[i + 1];
            if (k == "--in") in_path = v;
            else if (k == "--out") out_path = v;
            else if (k == "--key") key = v;
        }
        if (in_path.empty() || out_path.empty() || key.empty()) {
            std::cerr << "Usage: mg-cli encrypt-model --in <raw> --out <enc> --key <model_key_b64>\n";
            return 1;
        }
        mg_status_t st = mg_encrypt_model_file(in_path.c_str(), out_path.c_str(), key.c_str());
        if (st != MG_OK) {
            std::cerr << "Encryption failed: " << mg_status_string(st) << "\n";
            return 1;
        }
        std::cout << "Encrypted model written to " << out_path << "\n";
        return 0;
    }

    if (cmd == "hash-device" && argc >= 3) {
        char hex[128];
        if (mg_hash_device_id(argv[2], hex, sizeof(hex)) != MG_OK) {
            std::cerr << "Hash failed\n";
            return 1;
        }
        std::cout << hex << "\n";
        return 0;
    }

    if (cmd == "issue") {
        std::string secret, lic_id = "lic_001", app_id = "*", model_id = "*", tier = "pro";
        std::string raw_device_id, features_csv = "chat", model_key, renewal_url;
        int64_t ttl_days = 365;
        int64_t lease_hours = 0;
        uint64_t max_req = 0, max_in = 0, max_out = 0, max_tot = 0;

        for (int i = 2; i + 1 < argc; i += 2) {
            std::string k = argv[i];
            std::string v = argv[i + 1];
            if (k == "--secret") secret = v;
            else if (k == "--lic-id") lic_id = v;
            else if (k == "--app-id") app_id = v;
            else if (k == "--model-id") model_id = v;
            else if (k == "--tier") tier = v;
            else if (k == "--device-id") raw_device_id = v;
            else if (k == "--features") features_csv = v;
            else if (k == "--model-key") model_key = v;
            else if (k == "--renewal-url") renewal_url = v;
            else if (k == "--ttl-days") ttl_days = std::stoll(v);
            else if (k == "--lease-hours") lease_hours = std::stoll(v);
            else if (k == "--max-requests") max_req = std::stoull(v);
            else if (k == "--max-input-tokens") max_in = std::stoull(v);
            else if (k == "--max-output-tokens") max_out = std::stoull(v);
            else if (k == "--max-total-tokens") max_tot = std::stoull(v);
        }
        if (secret.empty()) {
            std::cerr << "Missing --secret\n";
            return 1;
        }

        std::string dev_hash;
        if (!raw_device_id.empty()) {
            char hex[128];
            mg_hash_device_id(raw_device_id.c_str(), hex, sizeof(hex));
            dev_hash = hex;
        }

        int64_t now = static_cast<int64_t>(std::time(nullptr));
        int64_t exp = ttl_days > 0 ? now + ttl_days * 86400 : 0;
        int64_t lexp = lease_hours > 0 ? now + lease_hours * 3600 : 0;

        std::ostringstream feats_json;
        feats_json << "[";
        std::stringstream ss(features_csv);
        std::string item;
        bool first = true;
        while (std::getline(ss, item, ',')) {
            if (item.empty()) continue;
            if (!first) feats_json << ",";
            feats_json << json_escape(item);
            first = false;
        }
        feats_json << "]";

        std::ostringstream payload;
        payload << "{"
                << "\"v\":1,"
                << "\"lic_id\":" << json_escape(lic_id) << ","
                << "\"app_id\":" << json_escape(app_id) << ","
                << "\"model_id\":" << json_escape(model_id) << ","
                << "\"device_hash\":" << json_escape(dev_hash) << ","
                << "\"tier\":" << json_escape(tier) << ","
                << "\"features\":" << feats_json.str() << ",";
        if (!model_key.empty()) {
            payload << "\"model_key\":" << json_escape(model_key) << ",";
        }
        if (!renewal_url.empty()) {
            payload << "\"renewal_url\":" << json_escape(renewal_url) << ",";
        }
        payload << "\"issued_at\":" << now << ","
                << "\"expires_at\":" << exp << ","
                << "\"lease_expires_at\":" << lexp << ","
                << "\"limits\":{"
                << "\"max_requests\":" << max_req << ","
                << "\"max_input_tokens\":" << max_in << ","
                << "\"max_output_tokens\":" << max_out << ","
                << "\"max_total_tokens\":" << max_tot
                << "}}";

        char token[8192];
        mg_status_t st = mg_sign_token(payload.str().c_str(), secret.c_str(), token, sizeof(token));
        if (st != MG_OK) {
            std::cerr << "Signing failed: " << mg_status_string(st) << "\n";
            return 1;
        }
        std::cout << token << "\n";
        return 0;
    }

    if (cmd == "verify") {
        std::string pub, app_id, model_id, device_id, token;
        for (int i = 2; i + 1 < argc; i += 2) {
            std::string k = argv[i];
            std::string v = argv[i + 1];
            if (k == "--pub") pub = v;
            else if (k == "--app-id") app_id = v;
            else if (k == "--model-id") model_id = v;
            else if (k == "--device-id") device_id = v;
            else if (k == "--token") token = v;
        }
        mg_config_t cfg{};
        cfg.public_key_b64url = pub.c_str();
        cfg.app_id = app_id.c_str();
        cfg.model_id = model_id.c_str();
        cfg.device_fingerprint = device_id.empty() ? nullptr : device_id.c_str();

        mg_status_t st = MG_OK;
        mg_gate_t* gate = mg_gate_create(&cfg, &st);
        if (!gate) {
            std::cerr << "Create failed: " << mg_status_string(st) << "\n";
            return 1;
        }
        st = mg_gate_set_license(gate, token.c_str());
        if (st == MG_OK) st = mg_gate_validate(gate, nullptr);
        if (st != MG_OK) {
            std::cerr << "INVALID: " << mg_status_string(st) << "\n";
            mg_gate_destroy(gate);
            return 1;
        }
        mg_license_info_t info{};
        mg_gate_get_license_info(gate, &info);
        std::cout << "VALID\n"
                  << "  license_id:       " << info.license_id << "\n"
                  << "  tier:             " << info.tier << "\n"
                  << "  features:         " << info.features_csv << "\n"
                  << "  expires_at:       " << info.expires_at << "\n"
                  << "  lease_expires_at: " << info.lease_expires_at << "\n"
                  << "  max_requests:     " << info.limits.max_requests << "\n"
                  << "  max_total_tokens: " << info.limits.max_total_tokens << "\n";
        mg_gate_destroy(gate);
        return 0;
    }

    print_usage();
    return 1;
}
