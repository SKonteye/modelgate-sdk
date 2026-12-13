#include <jni.h>
#include "modelgate.h"

#include <cstring>
#include <string>
#include <vector>

namespace {

struct JniCallbackCtx {
    JavaVM* jvm = nullptr;
    jobject state_store = nullptr;
    jobject lease_sync = nullptr;
    jobject attestation = nullptr;

    JNIEnv* get_env(bool& attached) const {
        JNIEnv* env = nullptr;
        attached = false;
        if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) == JNI_EDETACHED) {
            if (jvm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
                attached = true;
            }
        }
        return env;
    }

    void detach_if_needed(bool attached) const {
        if (attached) jvm->DetachCurrentThread();
    }
};

struct JniInferenceCtx {
    JNIEnv* env;
    jobject engine;
};

int jni_read_state(void* ud, const char* key, char* out_buf, size_t* in_out_len) {
    auto* ctx = static_cast<JniCallbackCtx*>(ud);
    if (!ctx || !ctx->state_store) return 1;
    bool attached = false;
    JNIEnv* env = ctx->get_env(attached);
    if (!env) return 1;

    jclass cls = env->GetObjectClass(ctx->state_store);
    jmethodID mid = env->GetMethodID(cls, "read", "(Ljava/lang/String;)[B");
    jstring jkey = env->NewStringUTF(key);
    auto jbytes = static_cast<jbyteArray>(env->CallObjectMethod(ctx->state_store, mid, jkey));
    env->DeleteLocalRef(jkey);
    env->DeleteLocalRef(cls);

    if (!jbytes) {
        ctx->detach_if_needed(attached);
        return 1;
    }
    jsize len = env->GetArrayLength(jbytes);
    if (static_cast<size_t>(len) > *in_out_len) {
        env->DeleteLocalRef(jbytes);
        ctx->detach_if_needed(attached);
        return MG_ERR_BUFFER_TOO_SMALL;
    }
    env->GetByteArrayRegion(jbytes, 0, len, reinterpret_cast<jbyte*>(out_buf));
    *in_out_len = static_cast<size_t>(len);
    env->DeleteLocalRef(jbytes);
    ctx->detach_if_needed(attached);
    return 0;
}

int jni_write_state(void* ud, const char* key, const char* data, size_t len) {
    auto* ctx = static_cast<JniCallbackCtx*>(ud);
    if (!ctx || !ctx->state_store) return 1;
    bool attached = false;
    JNIEnv* env = ctx->get_env(attached);
    if (!env) return 1;

    jclass cls = env->GetObjectClass(ctx->state_store);
    jmethodID mid = env->GetMethodID(cls, "write", "(Ljava/lang/String;[B)Z");
    jstring jkey = env->NewStringUTF(key);
    jbyteArray jbytes = env->NewByteArray(static_cast<jsize>(len));
    env->SetByteArrayRegion(jbytes, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(data));

    jboolean ok = env->CallBooleanMethod(ctx->state_store, mid, jkey, jbytes);
    env->DeleteLocalRef(jbytes);
    env->DeleteLocalRef(jkey);
    env->DeleteLocalRef(cls);
    ctx->detach_if_needed(attached);
    return ok ? 0 : 1;
}

int jni_refresh_lease(void* ud, const char* req_json, char* out_buf, size_t* in_out_len) {
    auto* ctx = static_cast<JniCallbackCtx*>(ud);
    if (!ctx || !ctx->lease_sync) return 1;
    bool attached = false;
    JNIEnv* env = ctx->get_env(attached);
    if (!env) return 1;

    jclass cls = env->GetObjectClass(ctx->lease_sync);
    jmethodID mid = env->GetMethodID(cls, "refreshLease", "(Ljava/lang/String;)Ljava/lang/String;");
    jstring jreq = env->NewStringUTF(req_json);
    auto jtok = static_cast<jstring>(env->CallObjectMethod(ctx->lease_sync, mid, jreq));
    env->DeleteLocalRef(jreq);
    env->DeleteLocalRef(cls);

    if (env->ExceptionCheck() || !jtok) {
        env->ExceptionClear();
        ctx->detach_if_needed(attached);
        return 1;
    }

    const char* utf = env->GetStringUTFChars(jtok, nullptr);
    size_t len = std::strlen(utf);
    int rc = 0;
    if (len > *in_out_len) {
        rc = MG_ERR_BUFFER_TOO_SMALL;
    } else {
        std::memcpy(out_buf, utf, len);
        *in_out_len = len;
    }
    env->ReleaseStringUTFChars(jtok, utf);
    env->DeleteLocalRef(jtok);
    ctx->detach_if_needed(attached);
    return rc;
}

int jni_get_attestation(void* ud, const char* challenge_json, char* out_buf, size_t* in_out_len) {
    auto* ctx = static_cast<JniCallbackCtx*>(ud);
    if (!ctx || !ctx->attestation) return 1;
    bool attached = false;
    JNIEnv* env = ctx->get_env(attached);
    if (!env) return 1;

    jclass cls = env->GetObjectClass(ctx->attestation);
    jmethodID mid = env->GetMethodID(cls, "attest", "(Ljava/lang/String;)Ljava/lang/String;");
    jstring jch = env->NewStringUTF(challenge_json);
    auto jatt = static_cast<jstring>(env->CallObjectMethod(ctx->attestation, mid, jch));
    env->DeleteLocalRef(jch);
    env->DeleteLocalRef(cls);

    if (env->ExceptionCheck() || !jatt) {
        env->ExceptionClear();
        ctx->detach_if_needed(attached);
        return 1;
    }

    const char* utf = env->GetStringUTFChars(jatt, nullptr);
    size_t len = std::strlen(utf);
    int rc = 0;
    if (len > *in_out_len) {
        rc = MG_ERR_BUFFER_TOO_SMALL;
    } else {
        std::memcpy(out_buf, utf, len);
        *in_out_len = len;
    }
    env->ReleaseStringUTFChars(jatt, utf);
    env->DeleteLocalRef(jatt);
    ctx->detach_if_needed(attached);
    return rc;
}

int jni_run_inference(void* ud,
                      const char* prompt,
                      uint64_t max_out,
                      char* out_text_buf,
                      size_t* in_out_text_len,
                      uint64_t* out_in_tokens,
                      uint64_t* out_out_tokens) {
    auto* ctx = static_cast<JniInferenceCtx*>(ud);
    JNIEnv* env = ctx->env;

    jclass cls = env->GetObjectClass(ctx->engine);
    jmethodID mid = env->GetMethodID(
        cls, "run", "(Ljava/lang/String;J)Lcom/modelgate/sdk/InferenceOutput;");
    jstring jprompt = env->NewStringUTF(prompt);
    jobject result = env->CallObjectMethod(ctx->engine, mid, jprompt, static_cast<jlong>(max_out));
    env->DeleteLocalRef(jprompt);
    env->DeleteLocalRef(cls);

    if (env->ExceptionCheck() || !result) {
        env->ExceptionClear();
        return 1;
    }

    jclass res_cls = env->GetObjectClass(result);
    jmethodID get_text = env->GetMethodID(res_cls, "getText", "()Ljava/lang/String;");
    jmethodID get_in = env->GetMethodID(res_cls, "getInputTokens", "()J");
    jmethodID get_out = env->GetMethodID(res_cls, "getOutputTokens", "()J");

    auto jtext = static_cast<jstring>(env->CallObjectMethod(result, get_text));
    jlong in_tok = env->CallLongMethod(result, get_in);
    jlong out_tok = env->CallLongMethod(result, get_out);

    const char* utf = env->GetStringUTFChars(jtext, nullptr);
    size_t len = std::strlen(utf);
    int rc = 0;
    if (len > *in_out_text_len) {
        *in_out_text_len = len;
        rc = MG_ERR_BUFFER_TOO_SMALL;
    } else {
        std::memcpy(out_text_buf, utf, len);
        *in_out_text_len = len;
        *out_in_tokens = static_cast<uint64_t>(in_tok);
        *out_out_tokens = static_cast<uint64_t>(out_tok);
    }

    env->ReleaseStringUTFChars(jtext, utf);
    env->DeleteLocalRef(jtext);
    env->DeleteLocalRef(res_cls);
    env->DeleteLocalRef(result);
    return rc;
}

struct GateHandleWrapper {
    mg_gate_t* gate = nullptr;
    JniCallbackCtx cb_ctx;
};

std::string to_std_string(JNIEnv* env, jstring s) {
    if (!s) return "";
    const char* c = env->GetStringUTFChars(s, nullptr);
    std::string out(c);
    env->ReleaseStringUTFChars(s, c);
    return out;
}

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL Java_com_modelgate_sdk_ModelGate_nativeCreate(
    JNIEnv* env,
    jobject /*thiz*/,
    jstring jpub,
    jstring japp,
    jstring jmodel,
    jstring jdevice,
    jstring jmac_secret,
    jlong clock_skew_sec,
    jlong lease_refresh_window_sec,
    jobject state_store,
    jobject lease_sync,
    jobject attestation) {
    if (mg_init() != MG_OK) return 0;

    auto* wrapper = new GateHandleWrapper();
    env->GetJavaVM(&wrapper->cb_ctx.jvm);
    if (state_store) wrapper->cb_ctx.state_store = env->NewGlobalRef(state_store);
    if (lease_sync) wrapper->cb_ctx.lease_sync = env->NewGlobalRef(lease_sync);
    if (attestation) wrapper->cb_ctx.attestation = env->NewGlobalRef(attestation);

    std::string pub = to_std_string(env, jpub);
    std::string app = to_std_string(env, japp);
    std::string model = to_std_string(env, jmodel);
    std::string device = to_std_string(env, jdevice);
    std::string mac_secret = to_std_string(env, jmac_secret);

    mg_config_t cfg{};
    cfg.public_key_b64url = pub.c_str();
    cfg.app_id = app.c_str();
    cfg.model_id = model.c_str();
    cfg.device_fingerprint = device.empty() ? nullptr : device.c_str();
    cfg.state_mac_secret = mac_secret.empty() ? nullptr : mac_secret.c_str();
    cfg.clock_skew_tolerance_sec = static_cast<int64_t>(clock_skew_sec);
    cfg.lease_refresh_window_sec = static_cast<int64_t>(lease_refresh_window_sec);

    if (wrapper->cb_ctx.state_store) {
        cfg.state_store = {&wrapper->cb_ctx, jni_read_state, jni_write_state};
    }
    if (wrapper->cb_ctx.lease_sync) {
        cfg.lease_sync = {&wrapper->cb_ctx, jni_refresh_lease};
    }
    if (wrapper->cb_ctx.attestation) {
        cfg.attestation = {&wrapper->cb_ctx, jni_get_attestation};
    }

    mg_status_t st = MG_OK;
    wrapper->gate = mg_gate_create(&cfg, &st);
    if (!wrapper->gate || st != MG_OK) {
        if (wrapper->cb_ctx.state_store) env->DeleteGlobalRef(wrapper->cb_ctx.state_store);
        if (wrapper->cb_ctx.lease_sync) env->DeleteGlobalRef(wrapper->cb_ctx.lease_sync);
        if (wrapper->cb_ctx.attestation) env->DeleteGlobalRef(wrapper->cb_ctx.attestation);
        delete wrapper;
        return 0;
    }
    return reinterpret_cast<jlong>(wrapper);
}

JNIEXPORT void JNICALL Java_com_modelgate_sdk_ModelGate_nativeDestroy(
    JNIEnv* env, jobject /*thiz*/, jlong handle) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    if (!wrapper) return;
    mg_gate_destroy(wrapper->gate);
    if (wrapper->cb_ctx.state_store) env->DeleteGlobalRef(wrapper->cb_ctx.state_store);
    if (wrapper->cb_ctx.lease_sync) env->DeleteGlobalRef(wrapper->cb_ctx.lease_sync);
    if (wrapper->cb_ctx.attestation) env->DeleteGlobalRef(wrapper->cb_ctx.attestation);
    delete wrapper;
}

JNIEXPORT jint JNICALL Java_com_modelgate_sdk_ModelGate_nativeSetLicense(
    JNIEnv* env, jobject /*thiz*/, jlong handle, jstring jtoken) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    if (!wrapper) return MG_ERR_NOT_INITIALIZED;
    std::string token = to_std_string(env, jtoken);
    return static_cast<jint>(mg_gate_set_license(wrapper->gate, token.c_str()));
}

JNIEXPORT jint JNICALL Java_com_modelgate_sdk_ModelGate_nativeRenewLicense(
    JNIEnv* env, jobject /*thiz*/, jlong handle, jstring jtoken) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    if (!wrapper) return MG_ERR_NOT_INITIALIZED;
    std::string token = to_std_string(env, jtoken);
    return static_cast<jint>(mg_gate_renew_license(wrapper->gate, token.c_str()));
}

JNIEXPORT jobject JNICALL Java_com_modelgate_sdk_ModelGate_nativeGetStatus(
    JNIEnv* env, jobject /*thiz*/, jlong handle, jint warning_window_days) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    if (!wrapper) return nullptr;
    mg_license_status_t st{};
    if (mg_gate_get_status(wrapper->gate, static_cast<int32_t>(warning_window_days), &st) != MG_OK) {
        return nullptr;
    }
    jclass cls = env->FindClass("com/modelgate/sdk/LicenseStatus");
    jmethodID ctor = env->GetMethodID(cls, "<init>", "(IJILjava/lang/String;)V");
    jstring jurl = env->NewStringUTF(st.renewal_url);
    jobject obj = env->NewObject(cls, ctor,
                                 static_cast<jint>(st.state),
                                 static_cast<jlong>(st.seconds_remaining),
                                 static_cast<jint>(st.days_remaining),
                                 jurl);
    env->DeleteLocalRef(jurl);
    env->DeleteLocalRef(cls);
    return obj;
}

JNIEXPORT jint JNICALL Java_com_modelgate_sdk_ModelGate_nativeValidate(
    JNIEnv* env, jobject /*thiz*/, jlong handle, jstring jfeature) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    if (!wrapper) return MG_ERR_NOT_INITIALIZED;
    std::string feat = to_std_string(env, jfeature);
    return static_cast<jint>(
        mg_gate_validate(wrapper->gate, feat.empty() ? nullptr : feat.c_str()));
}

JNIEXPORT jint JNICALL Java_com_modelgate_sdk_ModelGate_nativeRefreshLease(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    if (!wrapper) return MG_ERR_NOT_INITIALIZED;
    return static_cast<jint>(mg_gate_refresh_lease(wrapper->gate));
}

JNIEXPORT jobject JNICALL Java_com_modelgate_sdk_ModelGate_nativeInfer(
    JNIEnv* env,
    jobject /*thiz*/,
    jlong handle,
    jstring jprompt,
    jlong estimated_in,
    jlong max_out,
    jstring jfeature,
    jobject engine,
    jintArray out_status) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    jint st = MG_ERR_NOT_INITIALIZED;
    if (!wrapper) {
        env->SetIntArrayRegion(out_status, 0, 1, &st);
        return nullptr;
    }

    std::string prompt = to_std_string(env, jprompt);
    std::string feat = to_std_string(env, jfeature);

    mg_inference_request_t req{};
    req.prompt = prompt.c_str();
    req.estimated_input_tokens = static_cast<uint64_t>(estimated_in);
    req.max_output_tokens = static_cast<uint64_t>(max_out);
    req.required_feature = feat.empty() ? nullptr : feat.c_str();

    JniInferenceCtx ictx{env, engine};
    mg_inference_cb_t cb{&ictx, jni_run_inference};
    mg_inference_result_t res{};

    mg_status_t mst = mg_gate_infer(wrapper->gate, &req, &cb, &res);
    st = static_cast<jint>(mst);
    env->SetIntArrayRegion(out_status, 0, 1, &st);
    if (mst != MG_OK) return nullptr;

    jclass out_cls = env->FindClass("com/modelgate/sdk/InferenceOutput");
    jmethodID ctor = env->GetMethodID(out_cls, "<init>", "(Ljava/lang/String;JJ)V");
    jstring jtext = env->NewStringUTF(res.output_text ? res.output_text : "");
    jobject obj = env->NewObject(out_cls, ctor, jtext,
                                 static_cast<jlong>(res.input_tokens),
                                 static_cast<jlong>(res.output_tokens));
    env->DeleteLocalRef(jtext);
    env->DeleteLocalRef(out_cls);
    mg_inference_result_free(&res);
    return obj;
}

JNIEXPORT jbyteArray JNICALL Java_com_modelgate_sdk_ModelGate_nativeDecryptModelToMemory(
    JNIEnv* env,
    jobject /*thiz*/,
    jlong handle,
    jstring jpath,
    jintArray out_status) {
    auto* wrapper = reinterpret_cast<GateHandleWrapper*>(handle);
    jint st = MG_ERR_NOT_INITIALIZED;
    if (!wrapper) {
        env->SetIntArrayRegion(out_status, 0, 1, &st);
        return nullptr;
    }

    std::string path = to_std_string(env, jpath);
    uint8_t* buf = nullptr;
    size_t len = 0;
    mg_status_t mst = mg_gate_decrypt_model_to_memory(wrapper->gate, path.c_str(), &buf, &len);
    st = static_cast<jint>(mst);
    env->SetIntArrayRegion(out_status, 0, 1, &st);
    if (mst != MG_OK) return nullptr;

    jbyteArray out = env->NewByteArray(static_cast<jsize>(len));
    if (out && len > 0) {
        env->SetByteArrayRegion(out, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(buf));
    }
    mg_free_secure_buffer(buf, len);
    return out;
}

} // extern "C"
