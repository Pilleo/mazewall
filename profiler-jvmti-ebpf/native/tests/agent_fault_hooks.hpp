#pragma once

#include <jni.h>
#include <jvmti.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <new>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>

#include "binding_manifest.hpp"
#include "lifecycle_barrier.hpp"

namespace mazewall::profiler::test_faults {

inline constexpr const char* FAIL_ALLOC_STACK_PUBLISH = "stack-publish";
inline constexpr const char* FAIL_ALLOC_FRAME_RESERVE = "frame-reserve";
inline constexpr const char* FAIL_ALLOC_EXECUTION_INSERT = "execution-insert";
inline constexpr const char* FAIL_ALLOC_INVOCATION_PUBLISH = "invocation-publish";
inline constexpr const char* FAIL_ALLOC_CANONICAL_INSERT = "canonical-insert";
inline constexpr const char* FAIL_ALLOC_METADATA_INSERT = "metadata-insert";

inline std::unique_ptr<mazewall::profiler::LifecycleBarrier> lifecycle_barrier;
inline std::string lifecycle_barrier_gate_path;
// Test-only fault injection. The marker has already been cleared before
// this can run, so the original native call continues without stale exact state.
inline std::atomic<bool> force_capture_failure_once{false};
inline std::atomic<const char*> fail_alloc_site{nullptr};
inline std::string capture_failure_gate_path;
inline std::atomic<bool> force_exec_once{false};
inline std::atomic<bool> callback_suppression_probe_enabled{false};
inline std::atomic<bool> callback_suppression_probe_fired{false};
inline std::atomic<jclass> callback_suppression_probe_class{nullptr};
inline std::atomic<jmethodID> callback_suppression_probe_method{nullptr};
inline std::atomic<bool> callback_suppression_probe_ready{false};
inline std::string callback_suppression_probe_gate_path;

[[noreturn]] inline void throw_alloc_fault(const char* site) {
    std::fprintf(stderr, "mazewall-jvmti-ebpf-profiler: fail-alloc=contained site=%s\n", site);
    throw std::bad_alloc();
}

inline void take_alloc_fault(const char* site) {
    const char* expected = site;
    if (fail_alloc_site.compare_exchange_strong(expected, nullptr, std::memory_order_acq_rel)) {
        throw_alloc_fault(site);
    }
}

inline bool handle_fault_option(const std::string& option, bool& handled) {
    if (option.starts_with("lifecycle-barrier=")) {
        handled = true;
        const auto path = option.substr(std::strlen("lifecycle-barrier="));
        if (path.empty()) return false;
        try {
            lifecycle_barrier = std::make_unique<mazewall::profiler::LifecycleBarrier>(
                path,
                std::chrono::seconds(10));
        } catch (...) {
            return false;
        }
        return true;
    }
    if (option.starts_with("lifecycle-gate=")) {
        handled = true;
        lifecycle_barrier_gate_path = option.substr(std::strlen("lifecycle-gate="));
        return !lifecycle_barrier_gate_path.empty();
    }
    if (option == "force-capture-failure-once") {
        handled = true;
        force_capture_failure_once.store(true, std::memory_order_release);
        return true;
    }
    if (option.starts_with("fail-alloc=")) {
        handled = true;
        const auto site = option.substr(std::strlen("fail-alloc="));
        const char* known = nullptr;
        if (site == FAIL_ALLOC_STACK_PUBLISH) known = FAIL_ALLOC_STACK_PUBLISH;
        else if (site == FAIL_ALLOC_FRAME_RESERVE) known = FAIL_ALLOC_FRAME_RESERVE;
        else if (site == FAIL_ALLOC_EXECUTION_INSERT) known = FAIL_ALLOC_EXECUTION_INSERT;
        else if (site == FAIL_ALLOC_INVOCATION_PUBLISH) known = FAIL_ALLOC_INVOCATION_PUBLISH;
        else if (site == FAIL_ALLOC_CANONICAL_INSERT) known = FAIL_ALLOC_CANONICAL_INSERT;
        else if (site == FAIL_ALLOC_METADATA_INSERT) known = FAIL_ALLOC_METADATA_INSERT;
        else return false;
        const char* empty = nullptr;
        return fail_alloc_site.compare_exchange_strong(empty, known, std::memory_order_acq_rel);
    }
    if (option.starts_with("capture-failure-gate=")) {
        handled = true;
        capture_failure_gate_path = option.substr(std::strlen("capture-failure-gate="));
        return !capture_failure_gate_path.empty();
    }
    if (option == "force-exec-once") {
        handled = true;
        force_exec_once.store(true, std::memory_order_release);
        return true;
    }
    if (option == "callback-suppression-probe") {
        handled = true;
        callback_suppression_probe_enabled.store(true, std::memory_order_release);
        return true;
    }
    if (option.starts_with("callback-suppression-gate=")) {
        handled = true;
        callback_suppression_probe_gate_path = option.substr(std::strlen("callback-suppression-gate="));
        return !callback_suppression_probe_gate_path.empty();
    }
    handled = false;
    return true;
}

inline bool maybe_force_capture_failure_once(mazewall::profiler::BindingKind binding_kind) noexcept {
    return binding_kind == mazewall::profiler::BindingKind::unix_openat0 &&
        force_capture_failure_once.load(std::memory_order_acquire) &&
        (capture_failure_gate_path.empty() || std::ifstream(capture_failure_gate_path).good()) &&
        force_capture_failure_once.exchange(false, std::memory_order_acq_rel);
}

inline void maybe_wait_lifecycle_barrier(
    mazewall::profiler::BindingKind binding_kind,
    std::atomic<std::uint64_t>& scope_failures) noexcept {
    if (binding_kind == mazewall::profiler::BindingKind::unix_openat0 && lifecycle_barrier != nullptr &&
        !lifecycle_barrier_gate_path.empty() && std::ifstream(lifecycle_barrier_gate_path).good() &&
        !lifecycle_barrier->wait_once()) {
        scope_failures.fetch_add(1, std::memory_order_relaxed);
    }
}

inline void maybe_force_exec_once(
    mazewall::profiler::BindingKind binding_kind,
    std::atomic<std::uint64_t>& scope_failures) noexcept {
    // Test-only lifecycle fault injection. The barrier makes the captured definition
    // observable before replacing the JVM image; exec only returns on failure, in which
    // case the original native operation remains available to continue normally.
    if (binding_kind == mazewall::profiler::BindingKind::unix_openat0 &&
        !lifecycle_barrier_gate_path.empty() && std::ifstream(lifecycle_barrier_gate_path).good() &&
        force_exec_once.exchange(false, std::memory_order_acq_rel)) {
        const char* const arguments[] = {"sh", "-c", "for i in 1 2 3; do :; done; sleep 1", nullptr};
        ::execv("/bin/sh", const_cast<char* const*>(arguments));
        scope_failures.fetch_add(1, std::memory_order_relaxed);
    }
}

template<typename ClearFn, typename SuppressFn>
inline void maybe_invoke_callback_suppression_probe(
    mazewall::profiler::BindingKind binding_kind,
    JNIEnv* env,
    std::atomic<std::uint64_t>& scope_failures,
    ClearFn&& clear_marker,
    SuppressFn&& suppress_scope) noexcept {
    if (binding_kind != mazewall::profiler::BindingKind::unix_openat0 ||
        !callback_suppression_probe_enabled.load(std::memory_order_acquire) ||
        !callback_suppression_probe_ready.load(std::memory_order_acquire) ||
        callback_suppression_probe_gate_path.empty()) {
        return;
    }

    // This test-only path models a supported native wrapper calling back into Java. The
    // outer marker and nesting state must be inactive before gate I/O or arbitrary callback
    // JVM work. A nested proxy may establish its own exact boundary, but this outer scope is
    // never restored implicitly after the callback returns.
    clear_marker();
    suppress_scope();
    if (!std::ifstream(callback_suppression_probe_gate_path).good() ||
        callback_suppression_probe_fired.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    const auto callback_class = callback_suppression_probe_class.load(std::memory_order_acquire);
    const auto callback = callback_suppression_probe_method.load(std::memory_order_acquire);
    if (callback_class == nullptr || callback == nullptr) {
        scope_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    env->CallStaticVoidMethod(callback_class, callback);
    if (env->ExceptionCheck()) {
        // A callback exception belongs to application code and must remain pending.
        scope_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    // A deterministic unsupported syscall for the rootful callback fixture. The marker and
    // registry remain suppressed, so this must be observed as inactive rather than inherit
    // the outer native invocation.
    (void)::syscall(SYS_getpid);
}

inline void JNICALL on_class_prepare(jvmtiEnv* jvmti, JNIEnv* env, jthread, jclass klass) noexcept {
    // An unrelated ClassPrepare must not close an owned retransformation.
    if (!callback_suppression_probe_enabled.load(std::memory_order_acquire) ||
        callback_suppression_probe_class.load(std::memory_order_acquire) != nullptr) {
        return;
    }
    char* signature = nullptr;
    if (jvmti == nullptr || jvmti->GetClassSignature(klass, &signature, nullptr) != JVMTI_ERROR_NONE || signature == nullptr) {
        return;
    }
    const bool is_probe_class = std::strcmp(
        signature,
        "Ldev/mazewall/profiler/jvmtiebpf/stress/TierESharedOpenatOracleWorkload;") == 0;
    (void)jvmti->Deallocate(reinterpret_cast<unsigned char*>(signature));
    if (!is_probe_class) return;
    const auto method = env->GetStaticMethodID(klass, "callbackSuppressionProbe", "()V");
    if (method == nullptr) {
        // Method lookup belongs wholly to this optional test fixture.
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    const auto global_class = static_cast<jclass>(env->NewGlobalRef(klass));
    if (global_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    jclass expected = nullptr;
    if (callback_suppression_probe_class.compare_exchange_strong(expected, global_class, std::memory_order_acq_rel)) {
        callback_suppression_probe_method.store(method, std::memory_order_release);
        callback_suppression_probe_ready.store(true, std::memory_order_release);
    } else {
        env->DeleteGlobalRef(global_class);
    }
}

inline void configure_fault_callbacks(jvmtiEventCallbacks& callbacks) noexcept {
    callbacks.ClassPrepare = on_class_prepare;
}

inline bool enable_fault_events(jvmtiEnv* jvmti) noexcept {
    return jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_PREPARE, nullptr) == JVMTI_ERROR_NONE;
}

inline void cleanup_fault_state(JNIEnv* env) noexcept {
    if (const auto callback_class = callback_suppression_probe_class.exchange(nullptr, std::memory_order_acq_rel);
        callback_class != nullptr) {
        env->DeleteGlobalRef(callback_class);
    }
    callback_suppression_probe_ready.store(false, std::memory_order_release);
    callback_suppression_probe_method.store(nullptr, std::memory_order_release);
}

} // namespace mazewall::profiler::test_faults
