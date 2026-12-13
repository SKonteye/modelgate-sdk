#ifndef MODELGATE_H
#define MODELGATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum mg_status_t {
    MG_OK = 0,
    MG_ERR_INVALID_ARG = 1,
    MG_ERR_INVALID_TOKEN_FORMAT = 2,
    MG_ERR_INVALID_SIGNATURE = 3,
    MG_ERR_LICENSE_EXPIRED = 4,
    MG_ERR_LEASE_EXPIRED = 5,
    MG_ERR_CLOCK_ROLLBACK = 6,
    MG_ERR_APP_MISMATCH = 7,
    MG_ERR_MODEL_MISMATCH = 8,
    MG_ERR_DEVICE_MISMATCH = 9,
    MG_ERR_FEATURE_DENIED = 10,
    MG_ERR_QUOTA_REQUESTS_EXCEEDED = 11,
    MG_ERR_QUOTA_INPUT_TOKENS_EXCEEDED = 12,
    MG_ERR_QUOTA_OUTPUT_TOKENS_EXCEEDED = 13,
    MG_ERR_QUOTA_TOTAL_TOKENS_EXCEEDED = 14,
    MG_ERR_STATE_TAMPERED = 15,
    MG_ERR_SYNC_FAILED = 16,
    MG_ERR_INFERENCE_FAILED = 17,
    MG_ERR_CRYPTO_ERROR = 18,
    MG_ERR_NOT_INITIALIZED = 19,
    MG_ERR_BUFFER_TOO_SMALL = 20,
    MG_ERR_MODEL_KEY_MISSING = 21,
    MG_ERR_MODEL_DECRYPT_FAILED = 22,
    MG_ERR_IO_ERROR = 23,
    MG_ERR_ATTESTATION_FAILED = 24
} mg_status_t;

typedef struct mg_limits_t {
    uint64_t max_requests;
    uint64_t max_input_tokens;
    uint64_t max_output_tokens;
    uint64_t max_total_tokens;
} mg_limits_t;

typedef struct mg_usage_t {
    uint64_t requests_used;
    uint64_t total_tokens_used;
    int64_t last_seen_timestamp;
} mg_usage_t;

typedef struct mg_license_info_t {
    char license_id[128];
    char app_id[128];
    char model_id[128];
    char tier[64];
    char device_hash[128];
    char features_csv[512];
    char renewal_url[256];
    int64_t issued_at;
    int64_t expires_at;
    int64_t lease_expires_at;
    mg_limits_t limits;
} mg_license_info_t;

typedef enum mg_lifecycle_state_t {
    MG_LIFECYCLE_NOT_LOADED = 0,
    MG_LIFECYCLE_ACTIVE = 1,
    MG_LIFECYCLE_EXPIRING_SOON = 2,
    MG_LIFECYCLE_EXPIRED = 3,
    MG_LIFECYCLE_CLOCK_ROLLBACK = 4
} mg_lifecycle_state_t;

typedef struct mg_license_status_t {
    mg_lifecycle_state_t state;
    int64_t seconds_remaining; /* 0 if expired; -1 if perpetual */
    int32_t days_remaining;    /* 0 if expired; -1 if perpetual */
    char renewal_url[256];
} mg_license_status_t;

typedef struct mg_inference_request_t {
    const char* prompt;
    uint64_t estimated_input_tokens;
    uint64_t max_output_tokens;
    const char* required_feature; /* Optional; NULL or "" if none */
} mg_inference_request_t;

typedef struct mg_inference_result_t {
    char* output_text; /* Heap-allocated; free with mg_inference_result_free */
    uint64_t input_tokens;
    uint64_t output_tokens;
} mg_inference_result_t;

/*
 * State persistence callback (e.g., backed by iOS Keychain or Android EncryptedSharedPreferences).
 * Return 0 on success, non-zero on failure or key-not-found (for read_state).
 */
typedef struct mg_state_store_cb_t {
    void* user_data;
    int (*read_state)(void* user_data, const char* key, char* out_buf, size_t* in_out_len);
    int (*write_state)(void* user_data, const char* key, const char* data, size_t len);
} mg_state_store_cb_t;

/*
 * Hybrid lease sync callback (e.g., backed by URLSession on iOS or OkHttp on Android).
 * Receives a JSON payload with license_id, device_hash, requests_used, total_tokens_used.
 * Must write the refreshed signed MG1.<payload>.<sig> token into out_token_buf.
 * Return 0 on success, non-zero on failure.
 */
typedef struct mg_lease_sync_cb_t {
    void* user_data;
    int (*refresh_lease)(void* user_data,
                         const char* request_json,
                         char* out_token_buf,
                         size_t* in_out_len);
} mg_lease_sync_cb_t;

/* Optional monotonic/wall clock override (useful for testing). */
typedef struct mg_clock_cb_t {
    void* user_data;
    int64_t (*now_unix_sec)(void* user_data);
} mg_clock_cb_t;

/*
 * Optional platform device attestation callback (Apple App Attest / Google Play Integrity).
 * Receives a JSON challenge context (license_id, device_hash, timestamp) and writes
 * a JSON object string (e.g. {"platform":"apple_app_attest","assertion":"...","key_id":"..."})
 * into out_attestation_json. Return 0 on success, non-zero on failure.
 */
typedef struct mg_attestation_cb_t {
    void* user_data;
    int (*get_attestation)(void* user_data,
                           const char* challenge_json,
                           char* out_attestation_json,
                           size_t* in_out_len);
} mg_attestation_cb_t;

/* Streaming callback invoked for each decrypted chunk of a protected model file. */
typedef struct mg_chunk_cb_t {
    void* user_data;
    int (*on_chunk)(void* user_data, const uint8_t* data, size_t len);
} mg_chunk_cb_t;

/*
 * Runtime-agnostic inference engine callback.
 * Plug in llama.cpp, MLX, CoreML, ONNX Runtime, LiteRT, etc.
 * Return 0 on success, non-zero on inference failure.
 */
typedef struct mg_inference_cb_t {
    void* user_data;
    int (*run)(void* user_data,
               const char* prompt,
               uint64_t max_output_tokens,
               char* out_text_buf,
               size_t* in_out_text_len,
               uint64_t* out_input_tokens,
               uint64_t* out_output_tokens);
} mg_inference_cb_t;

typedef struct mg_config_t {
    const char* public_key_b64url;
    const char* app_id;
    const char* model_id;
    const char* device_fingerprint; /* Optional raw ID; hashed with SHA-256 internally */
    const char* state_mac_secret;   /* Optional secret for authenticating local state blob */
    int64_t clock_skew_tolerance_sec; /* <= 0 defaults to 300s */
    int64_t lease_refresh_window_sec; /* <= 0 defaults to 3600s */
    mg_state_store_cb_t state_store;
    mg_lease_sync_cb_t lease_sync;
    mg_clock_cb_t clock;
    mg_attestation_cb_t attestation;
} mg_config_t;

typedef struct mg_gate_t mg_gate_t;

mg_status_t mg_init(void);
const char* mg_status_string(mg_status_t status);

mg_gate_t* mg_gate_create(const mg_config_t* config, mg_status_t* out_status);
void mg_gate_destroy(mg_gate_t* gate);

mg_status_t mg_gate_set_license(mg_gate_t* gate, const char* license_token);
mg_status_t mg_gate_renew_license(mg_gate_t* gate, const char* new_license_token);
mg_status_t mg_gate_validate(mg_gate_t* gate, const char* required_feature);
mg_status_t mg_gate_refresh_lease(mg_gate_t* gate);

mg_status_t mg_gate_get_license_info(const mg_gate_t* gate, mg_license_info_t* out_info);
mg_status_t mg_gate_get_status(mg_gate_t* gate,
                               int32_t warning_window_days,
                               mg_license_status_t* out_status);
mg_status_t mg_gate_get_usage(const mg_gate_t* gate, mg_usage_t* out_usage);

mg_status_t mg_gate_infer(mg_gate_t* gate,
                          const mg_inference_request_t* req,
                          const mg_inference_cb_t* engine,
                          mg_inference_result_t* out_result);

void mg_inference_result_free(mg_inference_result_t* result);

/* Key & token helpers */
mg_status_t mg_keygen(char* out_pub_b64, size_t pub_cap, char* out_sec_b64, size_t sec_cap);
mg_status_t mg_hash_device_id(const char* raw_device_id, char* out_hex, size_t hex_cap);
mg_status_t mg_sign_token(const char* payload_json,
                          const char* secret_key_b64url,
                          char* out_token,
                          size_t token_cap);

/* Model weight AEAD protection (XChaCha20-Poly1305 secretstream) */
mg_status_t mg_generate_model_key(char* out_key_b64, size_t key_cap);
mg_status_t mg_encrypt_model_file(const char* input_path,
                                  const char* output_path,
                                  const char* model_key_b64url);
mg_status_t mg_gate_decrypt_model_stream(mg_gate_t* gate,
                                         const char* encrypted_path,
                                         const mg_chunk_cb_t* on_chunk);
mg_status_t mg_gate_decrypt_model_to_memory(mg_gate_t* gate,
                                            const char* encrypted_path,
                                            uint8_t** out_buf,
                                            size_t* out_len);
void mg_free_secure_buffer(uint8_t* buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* MODELGATE_H */
