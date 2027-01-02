#include <jni.h>
#include <jvmti.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>

#include "live_binding_manifest.hpp"
#include "live_stack_context.hpp"
#include "live_stack_jni.hpp"
#include "live_startup_binding.hpp"
#include "open_mode.hpp"
#include "private_sha256.hpp"

namespace {

using UnixOpen0 = jint(JNICALL*)(JNIEnv*, jclass, jlong, jint, jint);
using UnixOpenAt0 = jint(JNICALL*)(JNIEnv*, jclass, jint, jlong, jint, jint);
using FisOpen0 = void(JNICALL*)(JNIEnv*, jobject, jstring);
using FosOpen0 = void(JNICALL*)(JNIEnv*, jobject, jstring, jboolean);
using RafOpen0 = void(JNICALL*)(JNIEnv*, jobject, jstring, jint);

std::atomic<bool> live_hooks_ready{false};
jvmtiEnv* global_jvmti = nullptr;
std::atomic<UnixOpen0> original_unix_open0{nullptr};
std::atomic<UnixOpenAt0> original_unix_openat0{nullptr};
std::atomic<FisOpen0> original_fis_open0{nullptr};
std::atomic<FosOpen0> original_fos_open0{nullptr};
std::atomic<RafOpen0> original_raf_open0{nullptr};

struct RawCapture final {
    std::array<jvmtiFrameInfo, 129> frames{};
    jint count = 0;
    bool failed = true;
};

#ifdef MAZEWALL_LIVE_JNI_TEST
thread_local uint64_t test_acquisitions = 0;
#endif

RawCapture acquire_stack(jthread thread) noexcept {
    RawCapture raw;
    if (global_jvmti == nullptr || thread == nullptr) return raw;
#ifdef MAZEWALL_LIVE_JNI_TEST
    ++test_acquisitions;
#endif
    const auto result = global_jvmti->GetStackTrace(
        thread, 0, static_cast<jint>(raw.frames.size()), raw.frames.data(), &raw.count);
    raw.failed = result != JVMTI_ERROR_NONE || raw.count <= 0 || raw.count > static_cast<jint>(raw.frames.size());
    return raw;
}

class LiveInvocationScope final {
public:
    LiveInvocationScope(JNIEnv* env, uint32_t binding, const mazewall::live::Arguments& arguments, bool valid_arguments = true) noexcept {
        mazewall::live::enter();
        guard_owner_ = mazewall::live::jni::begin_activation();
        const bool live_capture = mazewall::live::jni::probe(env);
        if (env->ExceptionCheck()) return;
        if (!live_capture || !mazewall::live::probe_eligible()) return;
        if (!valid_arguments) {
            mazewall::live::jni::publish_capture(binding, nullptr, 0, true, {});
            return;
        }
        current_env_ = env;
        if (global_jvmti != nullptr) (void)global_jvmti->GetCurrentThread(&current_thread_);
        const auto raw = acquire_stack(current_thread_);
        mazewall::live::jni::publish_capture(
            binding, raw.frames.data(), raw.count, raw.failed, arguments);
    }

    ~LiveInvocationScope() {
        mazewall::live::jni::end_activation(guard_owner_);
        if (current_env_ != nullptr && current_thread_ != nullptr) {
            current_env_->DeleteLocalRef(current_thread_);
        }
    }

    LiveInvocationScope(const LiveInvocationScope&) = delete;
    LiveInvocationScope& operator=(const LiveInvocationScope&) = delete;

private:
    JNIEnv* current_env_ = nullptr;
    jthread current_thread_ = nullptr;
    bool guard_owner_ = false;
};

bool hash_jstring_path(JNIEnv* env, jstring name, uint8_t out_digest[32]) noexcept {
    if (env == nullptr || name == nullptr || env->ExceptionCheck()) return false;
    const jsize utf16_len = env->GetStringLength(name);
    if (utf16_len <= 0 || utf16_len > 4095 || env->ExceptionCheck()) return false;
    std::array<jchar, 4095> utf16{};
    env->GetStringRegion(name, 0, utf16_len, utf16.data());
    if (env->ExceptionCheck()) return false;

    std::array<std::uint8_t, 4095> utf8{};
    std::size_t out_len = 0;
    for (jsize i = 0; i < utf16_len; ++i) {
        std::uint32_t cp = utf16[static_cast<std::size_t>(i)];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (i + 1 >= utf16_len) return false;
            const std::uint32_t low = utf16[static_cast<std::size_t>(++i)];
            if (low < 0xDC00u || low > 0xDFFFu) return false;
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return false; // Unpaired low surrogate -> fail closed (never '?' substitute).
        }
        if (cp == 0u) return false;
        if (cp < 0x80u) {
            if (out_len + 1 > utf8.size()) return false;
            utf8[out_len++] = static_cast<std::uint8_t>(cp);
        } else if (cp < 0x800u) {
            if (out_len + 2 > utf8.size()) return false;
            utf8[out_len++] = static_cast<std::uint8_t>(0xC0u | (cp >> 6));
            utf8[out_len++] = static_cast<std::uint8_t>(0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            if (out_len + 3 > utf8.size()) return false;
            utf8[out_len++] = static_cast<std::uint8_t>(0xE0u | (cp >> 12));
            utf8[out_len++] = static_cast<std::uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
            utf8[out_len++] = static_cast<std::uint8_t>(0x80u | (cp & 0x3Fu));
        } else {
            if (out_len + 4 > utf8.size()) return false;
            utf8[out_len++] = static_cast<std::uint8_t>(0xF0u | (cp >> 18));
            utf8[out_len++] = static_cast<std::uint8_t>(0x80u | ((cp >> 12) & 0x3Fu));
            utf8[out_len++] = static_cast<std::uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
            utf8[out_len++] = static_cast<std::uint8_t>(0x80u | (cp & 0x3Fu));
        }
    }
    mazewall::profiler::integrity::Sha256 sha;
    std::array<std::uint8_t, 32> digest{};
    if (!sha.update(utf8.data(), out_len) || !sha.finish(digest)) return false;
    std::memcpy(out_digest, digest.data(), digest.size());
    return true;
}

jint JNICALL proxy_unix_open0(JNIEnv* env, jclass owner, jlong path, jint flags, jint mode) {
    const mazewall::live::Arguments arguments{
        mazewall::live::ArgumentKind::Open0,
        static_cast<uint64_t>(path),
        static_cast<uint32_t>(flags),
        mazewall::live::effective_open_mode(flags, mode),
        0,
        {},
    };
    const int entry_errno = errno;
    jint result;
    int original_errno;
    {
        LiveInvocationScope invocation(env, 1u, arguments);
        const auto original = original_unix_open0.load(std::memory_order_acquire);
        const bool exceptional = env->ExceptionCheck();
#ifdef MAZEWALL_LIVE_JNI_TEST
        if (!exceptional) mazewall::live::jni::test_observe_original();
#endif
        errno = entry_errno;
        result = exceptional || original == nullptr ? -1 : original(env, owner, path, flags, mode);
        original_errno = errno;
    }
    errno = original_errno;
    return result;
}

jint JNICALL proxy_unix_openat0(JNIEnv* env, jclass owner, jint dirfd, jlong path, jint flags, jint mode) {
    const mazewall::live::Arguments arguments{
        mazewall::live::ArgumentKind::Openat0,
        static_cast<uint64_t>(path),
        static_cast<uint32_t>(flags),
        mazewall::live::effective_open_mode(flags, mode),
        static_cast<uint32_t>(dirfd),
        {},
    };
    const int entry_errno = errno;
    jint result;
    int original_errno;
    {
        LiveInvocationScope invocation(env, 2u, arguments);
        const auto original = original_unix_openat0.load(std::memory_order_acquire);
        const bool exceptional = env->ExceptionCheck();
#ifdef MAZEWALL_LIVE_JNI_TEST
        if (!exceptional) mazewall::live::jni::test_observe_original();
#endif
        errno = entry_errno;
        result = exceptional || original == nullptr ? -1 : original(env, owner, dirfd, path, flags, mode);
        original_errno = errno;
    }
    errno = original_errno;
    return result;
}

void JNICALL proxy_fis_open0(JNIEnv* env, jobject thiz, jstring name) {
    const int entry_errno = errno;
    mazewall::live::Arguments arguments{};
    const bool valid = hash_jstring_path(env, name, arguments.path_sha256);
    if (valid) {
        arguments.kind = mazewall::live::ArgumentKind::PathDigest;
        arguments.flags_bits = static_cast<uint32_t>(O_RDONLY);
        arguments.mode_bits = 0u;
    }
    int original_errno;
    {
        LiveInvocationScope invocation(env, mazewall::live::kBindingFisOpen0, arguments, valid);
        const auto original = original_fis_open0.load(std::memory_order_acquire);
        const bool exceptional = env->ExceptionCheck();
        errno = entry_errno;
        if (!exceptional && original != nullptr) {
            original(env, thiz, name);
        }
        original_errno = errno;
    }
    errno = original_errno;
}

void JNICALL proxy_fos_open0(JNIEnv* env, jobject thiz, jstring name, jboolean append) {
    const int entry_errno = errno;
    mazewall::live::Arguments arguments{};
    const bool valid = hash_jstring_path(env, name, arguments.path_sha256);
    if (valid) {
        const jint flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
        arguments.kind = mazewall::live::ArgumentKind::PathDigest;
        arguments.flags_bits = static_cast<uint32_t>(flags);
        arguments.mode_bits = mazewall::live::effective_open_mode(flags, 0666);
    }
    int original_errno;
    {
        LiveInvocationScope invocation(env, mazewall::live::kBindingFosOpen0, arguments, valid);
        const auto original = original_fos_open0.load(std::memory_order_acquire);
        const bool exceptional = env->ExceptionCheck();
        errno = entry_errno;
        if (!exceptional && original != nullptr) {
            original(env, thiz, name, append);
        }
        original_errno = errno;
    }
    errno = original_errno;
}

void JNICALL proxy_raf_open0(JNIEnv* env, jobject thiz, jstring name, jint raf_mode) {
    const int entry_errno = errno;
    mazewall::live::Arguments arguments{};
    const bool mode_valid = raf_mode == 1 || raf_mode == 2 || raf_mode == 6 || raf_mode == 10;
    const bool valid = mode_valid && hash_jstring_path(env, name, arguments.path_sha256);
    if (valid) {
        const jint flags = ((raf_mode & 2) != 0 ? (O_RDWR | O_CREAT) : O_RDONLY)
            | ((raf_mode & 4) != 0 ? O_SYNC : 0)
            | ((raf_mode & 8) != 0 ? O_DSYNC : 0);
        arguments.kind = mazewall::live::ArgumentKind::PathDigest;
        arguments.flags_bits = static_cast<uint32_t>(flags);
        arguments.mode_bits = mazewall::live::effective_open_mode(flags, 0666);
    }
    int original_errno;
    {
        LiveInvocationScope invocation(env, mazewall::live::kBindingRafOpen0, arguments, valid);
        const auto original = original_raf_open0.load(std::memory_order_acquire);
        const bool exceptional = env->ExceptionCheck();
        errno = entry_errno;
        if (!exceptional && original != nullptr) {
            original(env, thiz, name, raf_mode);
        }
        original_errno = errno;
    }
    errno = original_errno;
}

void fail_duplicate_bind(JNIEnv* env, const char* message) noexcept {
    if (env != nullptr) {
        env->FatalError(message);
    } else {
        std::fprintf(stderr, "%s\n", message);
        std::abort();
    }
}

void install_live_proxy(JNIEnv* env, uint32_t selected, void* address, void** new_address) noexcept {
    if (address == nullptr) return;
    if (selected == mazewall::live::kBindingOpen0 && address != reinterpret_cast<void*>(proxy_unix_open0)) {
        UnixOpen0 expected = nullptr;
        if (original_unix_open0.compare_exchange_strong(
                expected, reinterpret_cast<UnixOpen0>(address), std::memory_order_acq_rel)) {
            *new_address = reinterpret_cast<void*>(proxy_unix_open0);
        } else {
            fail_duplicate_bind(env, "mazewall-live-stack: duplicate NativeMethodBind for open0 rejected");
        }
    } else if (selected == mazewall::live::kBindingOpenat0 && address != reinterpret_cast<void*>(proxy_unix_openat0)) {
        UnixOpenAt0 expected = nullptr;
        if (original_unix_openat0.compare_exchange_strong(
                expected, reinterpret_cast<UnixOpenAt0>(address), std::memory_order_acq_rel)) {
            *new_address = reinterpret_cast<void*>(proxy_unix_openat0);
        } else {
            fail_duplicate_bind(env, "mazewall-live-stack: duplicate NativeMethodBind for openat0 rejected");
        }
    } else if (selected == mazewall::live::kBindingFisOpen0 && address != reinterpret_cast<void*>(proxy_fis_open0)) {
        FisOpen0 expected = nullptr;
        if (original_fis_open0.compare_exchange_strong(
                expected, reinterpret_cast<FisOpen0>(address), std::memory_order_acq_rel)) {
            *new_address = reinterpret_cast<void*>(proxy_fis_open0);
        } else {
            fail_duplicate_bind(env, "mazewall-live-stack: duplicate NativeMethodBind for FileInputStream.open0 rejected");
        }
    } else if (selected == mazewall::live::kBindingFosOpen0 && address != reinterpret_cast<void*>(proxy_fos_open0)) {
        FosOpen0 expected = nullptr;
        if (original_fos_open0.compare_exchange_strong(
                expected, reinterpret_cast<FosOpen0>(address), std::memory_order_acq_rel)) {
            *new_address = reinterpret_cast<void*>(proxy_fos_open0);
        } else {
            fail_duplicate_bind(env, "mazewall-live-stack: duplicate NativeMethodBind for FileOutputStream.open0 rejected");
        }
    } else if (selected == mazewall::live::kBindingRafOpen0 && address != reinterpret_cast<void*>(proxy_raf_open0)) {
        RafOpen0 expected = nullptr;
        if (original_raf_open0.compare_exchange_strong(
                expected, reinterpret_cast<RafOpen0>(address), std::memory_order_acq_rel)) {
            *new_address = reinterpret_cast<void*>(proxy_raf_open0);
        } else {
            fail_duplicate_bind(env, "mazewall-live-stack: duplicate NativeMethodBind for RandomAccessFile.open0 rejected");
        }
    }
}

void JNICALL on_native_method_bind(
    jvmtiEnv* jvmti,
    JNIEnv* env,
    jthread,
    jmethodID method,
    void* address,
    void** new_address) noexcept {
    if (new_address == nullptr || address == nullptr) return;
    if (env == nullptr) {
        jvmtiPhase phase = JVMTI_PHASE_LIVE;
        if (jvmti == nullptr || jvmti->GetPhase(&phase) != JVMTI_ERROR_NONE ||
            (phase != JVMTI_PHASE_PRIMORDIAL && phase != JVMTI_PHASE_START)) {
            return;
        }
        Dl_info dl_info{};
        if (dladdr(address, &dl_info) == 0 || dl_info.dli_sname == nullptr || dl_info.dli_fname == nullptr ||
            dl_info.dli_saddr != address) {
            return;
        }
        const uint32_t selected = mazewall::live::binding_for_jdk_symbol(dl_info.dli_sname);
        if (selected != 0u && mazewall::live::is_primordial_bind_allowed(selected, dl_info.dli_fname)) {
            mazewall::live::jni::BindingUpdate update(nullptr, jvmti, method, nullptr, selected);
            if (update.admitted()) {
                install_live_proxy(nullptr, selected, address, new_address);
            }
        }
        return;
    }

    char* name = nullptr;
    char* descriptor = nullptr;
    jclass owner = nullptr;
    char* owner_descriptor = nullptr;
    if (jvmti->GetMethodName(method, &name, &descriptor, nullptr) != JVMTI_ERROR_NONE ||
        jvmti->GetMethodDeclaringClass(method, &owner) != JVMTI_ERROR_NONE ||
        jvmti->GetClassSignature(owner, &owner_descriptor, nullptr) != JVMTI_ERROR_NONE) {
        if (name != nullptr) jvmti->Deallocate(reinterpret_cast<unsigned char*>(name));
        if (descriptor != nullptr) jvmti->Deallocate(reinterpret_cast<unsigned char*>(descriptor));
        if (owner != nullptr) env->DeleteLocalRef(owner);
        return;
    }

    const auto kind = mazewall::live::LiveBindingManifest::classify(owner_descriptor, name, descriptor);
    mazewall::live::jni::observe_helper_binding(env, owner, method);
    uint32_t selected = 0u;
    switch (kind) {
        case mazewall::live::LiveBindingKind::unix_open0: selected = mazewall::live::kBindingOpen0; break;
        case mazewall::live::LiveBindingKind::unix_openat0: selected = mazewall::live::kBindingOpenat0; break;
        case mazewall::live::LiveBindingKind::fis_open0: selected = mazewall::live::kBindingFisOpen0; break;
        case mazewall::live::LiveBindingKind::fos_open0: selected = mazewall::live::kBindingFosOpen0; break;
        case mazewall::live::LiveBindingKind::raf_open0: selected = mazewall::live::kBindingRafOpen0; break;
        case mazewall::live::LiveBindingKind::unsupported: selected = 0u; break;
    }
    if (selected != 0u) {
        mazewall::live::jni::BindingUpdate update(env, jvmti, method, owner, selected);
        if (update.admitted()) {
            install_live_proxy(env, selected, address, new_address);
        }
    }

    jvmti->Deallocate(reinterpret_cast<unsigned char*>(owner_descriptor));
    jvmti->Deallocate(reinterpret_cast<unsigned char*>(descriptor));
    jvmti->Deallocate(reinterpret_cast<unsigned char*>(name));
    env->DeleteLocalRef(owner);
}

void JNICALL on_class_file_load(
    jvmtiEnv*,
    JNIEnv* env,
    jclass class_being_redefined,
    jobject,
    const char*,
    jobject,
    jint,
    const unsigned char*,
    jint*,
    unsigned char**) noexcept {
    if (class_being_redefined != nullptr) {
        mazewall::live::jni::observed_replacement(env, class_being_redefined);
    }
}

void JNICALL on_vm_init(jvmtiEnv* jvmti, JNIEnv* env, jthread) noexcept {
    if (!live_hooks_ready.load() || !mazewall::live::jni::vm_init(env, jvmti)) {
        env->FatalError("mazewall live startup: helper setup failed");
    }
}

void JNICALL on_live_method_entry(jvmtiEnv*, JNIEnv*, jthread, jmethodID method) noexcept {
    mazewall::live::jni::method_entry(method);
}

void JNICALL on_live_thread_end(jvmtiEnv*, JNIEnv*, jthread) noexcept {
    mazewall::live::jni::thread_end();
}

void JNICALL on_live_vm_death(jvmtiEnv*, JNIEnv*) noexcept {
    mazewall::live::shutdown();
}

bool configure_live_events(jvmtiEnv* jvmti) noexcept {
    jvmtiCapabilities capabilities{};
    capabilities.can_generate_native_method_bind_events = 1;
    capabilities.can_tag_objects = 1;
    capabilities.can_support_virtual_threads = 1;
    capabilities.can_generate_all_class_hook_events = 1;
    capabilities.can_retransform_classes = 1;
    capabilities.can_generate_method_entry_events = 1;
    if (jvmti->AddCapabilities(&capabilities) != JVMTI_ERROR_NONE) {
        return false;
    }

    jvmtiCapabilities actual{};
    if (jvmti->GetCapabilities(&actual) != JVMTI_ERROR_NONE ||
        !actual.can_generate_native_method_bind_events || !actual.can_tag_objects ||
        !actual.can_support_virtual_threads || !actual.can_generate_all_class_hook_events ||
        !actual.can_retransform_classes || !actual.can_generate_method_entry_events) {
        return false;
    }

    jvmtiEventCallbacks callbacks{};
    callbacks.NativeMethodBind = on_native_method_bind;
    callbacks.ClassFileLoadHook = on_class_file_load;
    callbacks.VMInit = on_vm_init;
    callbacks.MethodEntry = on_live_method_entry;
    callbacks.ThreadEnd = on_live_thread_end;
    callbacks.VMDeath = on_live_vm_death;
    if (jvmti->SetEventCallbacks(&callbacks, sizeof(callbacks)) != JVMTI_ERROR_NONE) {
        return false;
    }

    const bool enabled =
        jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_INIT, nullptr) == JVMTI_ERROR_NONE &&
        jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr) == JVMTI_ERROR_NONE &&
        jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr) == JVMTI_ERROR_NONE &&
        jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_THREAD_END, nullptr) == JVMTI_ERROR_NONE &&
        jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_DEATH, nullptr) == JVMTI_ERROR_NONE;
    if (enabled) live_hooks_ready.store(true);
    return enabled;
}

struct LiveOnlyOptions final {
    std::string live_dir{mazewall::profiler::integrity::kDefaultLiveDir};
    bool explicit_live_dir = false;
};

bool parse_live_only_options(const char* options, LiveOnlyOptions& out) noexcept {
    if (options == nullptr) return false;
    const std::string_view view(options);
    if (view == "live-stack=only") {
        out.live_dir.assign(mazewall::profiler::integrity::kDefaultLiveDir);
        out.explicit_live_dir = false;
        return true;
    }
    constexpr std::string_view kWithDir = "live-stack=only,live-dir=";
    if (!view.starts_with(kWithDir)) return false;
    const auto dir = view.substr(kWithDir.size());
    if (!mazewall::profiler::integrity::valid_live_dir_path(dir)) return false;
    try {
        out.live_dir.assign(dir);
        out.explicit_live_dir = true;
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace

int mazewall::live::jni::startup_variant() noexcept {
    return live_hooks_ready.load() ? 0 : -1;
}

bool mazewall::live::jni::prepare_diagnostics(JNIEnv*, jthread) noexcept {
    return true;
}

void* mazewall::live::jni::original(uint32_t binding) noexcept {
    if (binding == mazewall::live::kBindingOpen0) return reinterpret_cast<void*>(original_unix_open0.load(std::memory_order_acquire));
    if (binding == mazewall::live::kBindingOpenat0) return reinterpret_cast<void*>(original_unix_openat0.load(std::memory_order_acquire));
    if (binding == mazewall::live::kBindingFisOpen0) return reinterpret_cast<void*>(original_fis_open0.load(std::memory_order_acquire));
    if (binding == mazewall::live::kBindingFosOpen0) return reinterpret_cast<void*>(original_fos_open0.load(std::memory_order_acquire));
    if (binding == mazewall::live::kBindingRafOpen0) return reinterpret_cast<void*>(original_raf_open0.load(std::memory_order_acquire));
    return nullptr;
}

#ifdef MAZEWALL_LIVE_JNI_TEST
uint64_t mazewall::live::jni::test_acquisition_calls() noexcept { return test_acquisitions; }

int mazewall::live::jni::test_invoke_open(JNIEnv* env, jclass owner, const char* path) noexcept {
    const auto result = proxy_unix_open0(env, owner, reinterpret_cast<jlong>(path), 0, 0);
    if (result >= 0 && ::close(result) < 0) {
        const int close_error = errno;
        return -close_error;
    }
    return result;
}

int mazewall::live::jni::test_invoke_openat(JNIEnv* env, jclass owner, const char* path) noexcept {
    const auto result = proxy_unix_openat0(env, owner, -100, reinterpret_cast<jlong>(path), 0, 0);
    if (result >= 0 && ::close(result) < 0) {
        const int close_error = errno;
        return -close_error;
    }
    return result;
}

namespace {
UnixOpen0 test_real_open0 = nullptr;
jint JNICALL test_substituted_open0(JNIEnv* env, jclass owner, jlong path, jint flags, jint mode) {
    return test_real_open0(env, owner, path, flags, mode);
}
} // namespace

void* mazewall::live::jni::substituted_original(uint32_t binding) noexcept {
    if (binding != 1u) return nullptr;
    test_real_open0 = original_unix_open0.load(std::memory_order_acquire);
    return reinterpret_cast<void*>(test_substituted_open0);
}
#endif

extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm, char* options, void*) {
    if (vm == nullptr) {
        std::fprintf(stderr, "mazewall-live-stack: load rejected invalid VM\n");
        return JNI_ERR;
    }
    LiveOnlyOptions parsed_options;
    if (!parse_live_only_options(options, parsed_options)) {
        std::fprintf(stderr, "mazewall-live-stack: load rejected invalid options (requires live-stack=only[,live-dir=<abs>])\n");
        return JNI_ERR;
    }

    mazewall::profiler::integrity::StartupSnapshot snapshot;
    mazewall::profiler::integrity::CaptureResult capture{mazewall::profiler::integrity::CaptureDisposition::Absent, 0};
    try {
        capture = mazewall::profiler::integrity::capture_startup(
            snapshot, parsed_options.live_dir, parsed_options.explicit_live_dir);
    } catch (...) {
        std::fprintf(stderr, "mazewall-live-stack: protected startup capture failed\n");
        return JNI_ERR;
    }
    if (capture.disposition == mazewall::profiler::integrity::CaptureDisposition::Invalid) {
        std::fprintf(stderr, "mazewall-live-stack: protected startup binding rejected (%d)\n", capture.error);
        return JNI_ERR;
    }
#ifndef MAZEWALL_LIVE_JNI_TEST
    if (capture.disposition == mazewall::profiler::integrity::CaptureDisposition::Absent) {
        std::fprintf(stderr, "mazewall-live-stack: protected startup binding absent\n");
        return JNI_ERR;
    }
#endif
    if (capture.disposition == mazewall::profiler::integrity::CaptureDisposition::Ready) {
        try {
            mazewall::profiler::integrity::install_startup_snapshot(std::move(snapshot));
        } catch (...) {
            std::fprintf(stderr, "mazewall-live-stack: protected startup capture failed\n");
            return JNI_ERR;
        }
    }

    jvmtiEnv* jvmti = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&jvmti), JVMTI_VERSION_1_2) != JNI_OK || jvmti == nullptr) {
        std::fprintf(stderr, "mazewall-live-stack: load rejected missing JVMTI 1.2\n");
        return JNI_ERR;
    }

    global_jvmti = jvmti;
    if (!configure_live_events(jvmti)) {
        std::fprintf(stderr, "mazewall-live-stack: load rejected native bind configuration\n");
        return JNI_ERR;
    }
    return JNI_OK;
}

extern "C" JNIEXPORT void JNICALL Agent_OnUnload(JavaVM*) {
    mazewall::live::shutdown();
}
