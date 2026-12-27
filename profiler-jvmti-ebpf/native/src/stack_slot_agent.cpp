#include "stack_slot_abi.h"
#include "stack_slot_table.hpp"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <jni.h>
#include <jvmti.h>
#include <mutex>
#include <string>
#include <string_view>
#include <unistd.h>
#include <unordered_map>

namespace {

using namespace mazewall::stack_slot;

struct AgentState {
    JavaVM* vm{nullptr};
    jvmtiEnv* jvmti{nullptr};
    std::string bootstrap_path;
    jmethodID thread_is_virtual{nullptr};
    std::atomic<bool> vm_initialized{false};
    std::atomic<bool> shutting_down{false};
    StackSlotTable table;

    // Original native function pointers saved in NativeMethodBind.
    using Open0Fn = jint(JNICALL*)(JNIEnv*, jclass, jlong, jint, jint);
    using Openat0Fn = jint(JNICALL*)(JNIEnv*, jclass, jint, jlong, jint, jint);
    using Unlink0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong);
    using Unlinkat0Fn = void(JNICALL*)(JNIEnv*, jclass, jint, jlong, jint);
    using Mkdir0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong, jint);
    using Rmdir0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong);
    using Rename0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong, jlong);
    using Renameat0Fn = void(JNICALL*)(JNIEnv*, jclass, jint, jlong, jint, jlong);
    using Chmod0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong, jint);
    using Connect0Fn = jint(JNICALL*)(JNIEnv*, jclass, jboolean, jobject, jobject, jint);
    using Bind0Fn = void(JNICALL*)(JNIEnv*, jclass, jobject, jboolean, jboolean, jobject, jint);
    using ForkAndExecFn = jint(JNICALL*)(
        JNIEnv*, jobject, jint, jbyteArray, jbyteArray, jbyteArray, jint,
        jbyteArray, jint, jbyteArray, jintArray, jboolean);

    std::atomic<Open0Fn> orig_open0{nullptr};
    std::atomic<Openat0Fn> orig_openat0{nullptr};
    std::atomic<Unlink0Fn> orig_unlink0{nullptr};
    std::atomic<Unlinkat0Fn> orig_unlinkat0{nullptr};
    std::atomic<Mkdir0Fn> orig_mkdir0{nullptr};
    std::atomic<Rmdir0Fn> orig_rmdir0{nullptr};
    std::atomic<Rename0Fn> orig_rename0{nullptr};
    std::atomic<Renameat0Fn> orig_renameat0{nullptr};
    std::atomic<Chmod0Fn> orig_chmod0{nullptr};
    std::atomic<Connect0Fn> orig_connect0{nullptr};
    std::atomic<Bind0Fn> orig_bind0{nullptr};
    std::atomic<ForkAndExecFn> orig_fork_and_exec{nullptr};

    // Fast path cache: jmethodID -> dictionary entry id.
    std::mutex method_cache_mutex;
    std::unordered_map<uintptr_t, uint32_t> method_cache;
    uint64_t method_cache_generation{0u};
};

AgentState* g_state = nullptr;

[[nodiscard]] bool parse_agent_options(const char* options, std::string& bootstrap_out) {
    if (options == nullptr || options[0] == '\0') {
        std::fprintf(stderr, "mazewall-stack-slot: missing required option bootstrap=<abs-path>\n");
        return false;
    }

    const std::string_view all(options);
    std::size_t pos = 0;
    bool seen_bootstrap = false;

    while (pos <= all.size()) {
        const std::size_t comma = all.find(',', pos);
        const std::size_t end = (comma == std::string_view::npos) ? all.size() : comma;
        const std::string_view token = all.substr(pos, end - pos);

        if (token.empty()) {
            std::fprintf(stderr, "mazewall-stack-slot: empty option rejected\n");
            return false;
        }

        constexpr std::string_view kPrefix = "bootstrap=";
        if (token.rfind(kPrefix, 0) == 0) {
            if (seen_bootstrap) {
                std::fprintf(stderr, "mazewall-stack-slot: duplicate bootstrap= option\n");
                return false;
            }
            const std::string_view val = token.substr(kPrefix.size());
            if (!validate_bootstrap_path(val)) {
                std::fprintf(stderr, "mazewall-stack-slot: invalid bootstrap path (must be absolute, no '..', no control chars)\n");
                return false;
            }
            bootstrap_out.assign(val);
            seen_bootstrap = true;
        } else {
            std::fprintf(stderr, "mazewall-stack-slot: unknown option rejected: %.*s\n",
                static_cast<int>(token.size()), token.data());
            return false;
        }

        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }

    if (!seen_bootstrap) {
        std::fprintf(stderr, "mazewall-stack-slot: missing required option bootstrap=<abs-path>\n");
        return false;
    }
    return true;
}

[[nodiscard]] std::optional<uint32_t> resolve_or_intern_method(
    AgentState& state,
    jmethodID method,
    uint64_t generation) noexcept {
    const auto key = reinterpret_cast<uintptr_t>(method);

    {
        std::lock_guard<std::mutex> lock(state.method_cache_mutex);
        if (state.method_cache_generation != generation) {
            state.method_cache.clear();
            state.method_cache_generation = generation;
        } else if (const auto it = state.method_cache.find(key); it != state.method_cache.end()) {
            return it->second;
        }
    }

    jclass declaring_class = nullptr;
    if (state.jvmti->GetMethodDeclaringClass(method, &declaring_class) != JVMTI_ERROR_NONE ||
        declaring_class == nullptr) {
        return std::nullopt;
    }

    char* class_sig = nullptr;
    char* method_name = nullptr;
    char* method_desc = nullptr;

    const jvmtiError sig_err = state.jvmti->GetClassSignature(declaring_class, &class_sig, nullptr);
    const jvmtiError name_err = state.jvmti->GetMethodName(method, &method_name, &method_desc, nullptr);

    // Release JNI local reference to declaring_class immediately.
    JNIEnv* env = nullptr;
    if (state.vm != nullptr &&
        state.vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_8) == JNI_OK &&
        env != nullptr) {
        env->DeleteLocalRef(declaring_class);
    }

    std::optional<uint32_t> entry_id;
    if (sig_err == JVMTI_ERROR_NONE && name_err == JVMTI_ERROR_NONE &&
        class_sig != nullptr && method_name != nullptr && method_desc != nullptr) {
        entry_id = state.table.intern_method(class_sig, method_name, method_desc, 0u);
    }

    if (class_sig != nullptr) {
        state.jvmti->Deallocate(reinterpret_cast<unsigned char*>(class_sig));
    }
    if (method_name != nullptr) {
        state.jvmti->Deallocate(reinterpret_cast<unsigned char*>(method_name));
    }
    if (method_desc != nullptr) {
        state.jvmti->Deallocate(reinterpret_cast<unsigned char*>(method_desc));
    }

    if (entry_id.has_value()) {
        std::lock_guard<std::mutex> lock(state.method_cache_mutex);
        if (state.method_cache_generation == generation) {
            state.method_cache.emplace(key, *entry_id);
        }
    }
    return entry_id;
}

[[nodiscard]] bool is_current_thread_virtual(AgentState& state, JNIEnv* env) noexcept {
    if (state.thread_is_virtual == nullptr || env == nullptr || env->ExceptionCheck()) {
        return false;
    }
    jthread current_thread = nullptr;
    if (state.jvmti->GetCurrentThread(&current_thread) != JVMTI_ERROR_NONE ||
        current_thread == nullptr) {
        return false;
    }
    const jboolean is_virt = env->CallBooleanMethod(current_thread, state.thread_is_virtual);
    const bool had_exc = (env->ExceptionCheck() == JNI_TRUE);
    if (had_exc) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(current_thread);
    return !had_exc && (is_virt == JNI_TRUE);
}

// Captures current thread stack into its TLS slot and returns an RAII SlotScope
// that clears ACTIVE on exit. Always preserves caller errno.
[[nodiscard]] mw_stack_slot_v1* enter_boundary(JNIEnv* env, uint32_t binding_kind) noexcept {
    AgentState* state = g_state;
    if (state == nullptr ||
        !state->vm_initialized.load(std::memory_order_acquire) ||
        state->shutting_down.load(std::memory_order_acquire)) {
        return nullptr;
    }

    const int saved_errno = errno;
    const int32_t tid = current_tid();
    mw_stack_slot_v1* slot = state->table.acquire_slot(tid);
    if (slot == nullptr) {
        errno = saved_errno;
        return nullptr;
    }

    const uint64_t invocation_id = state->table.next_invocation_id();
    const uint64_t gen_before = state->table.current_symbol_generation();

    // ADR-003: Never expose carrier thread frames for virtual threads.
    if (is_current_thread_virtual(*state, env)) {
        StackSlotTable::publish_slot(
            *slot,
            MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_VIRTUAL_THREAD,
            invocation_id,
            gen_before,
            binding_kind,
            nullptr,
            0u);
        errno = saved_errno;
        return slot;
    }

    // Platform thread: capture stack frames via JVMTI GetStackTrace.
    jvmtiFrameInfo raw_frames[kMaxFrames + 1u]{};
    jint raw_count = 0;
    const jvmtiError err = state->jvmti->GetStackTrace(
        nullptr,
        0,
        static_cast<jint>(kMaxFrames + 1u),
        raw_frames,
        &raw_count);

    if (err != JVMTI_ERROR_NONE || raw_count < 0) {
        StackSlotTable::publish_slot(
            *slot,
            MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_CAPTURE_FAILED,
            invocation_id,
            gen_before,
            binding_kind,
            nullptr,
            0u);
        errno = saved_errno;
        return slot;
    }

    uint32_t flags = MW_SLOT_FLAG_ACTIVE;
    uint32_t depth = static_cast<uint32_t>(raw_count);
    if (depth > kMaxFrames) {
        flags |= MW_SLOT_FLAG_TRUNCATED;
        depth = kMaxFrames;
    }

    mw_stack_slot_frame_v1 out_frames[kMaxFrames]{};
    uint32_t out_depth = 0u;
    for (uint32_t i = 0; i < depth; ++i) {
        if (raw_frames[i].method == nullptr) {
            flags |= MW_SLOT_FLAG_CAPTURE_FAILED;
            break;
        }
        const auto entry_id = resolve_or_intern_method(*state, raw_frames[i].method, gen_before);
        if (!entry_id.has_value()) {
            flags |= MW_SLOT_FLAG_CAPTURE_FAILED;
            break;
        }
        out_frames[out_depth].method_entry_id = *entry_id;
        out_frames[out_depth].bci = static_cast<int32_t>(raw_frames[i].location);
        ++out_depth;
    }

    const uint64_t gen_after = state->table.current_symbol_generation();
    if (gen_after != gen_before) {
        flags |= MW_SLOT_FLAG_GENERATION_INVALID;
    }

    StackSlotTable::publish_slot(
        *slot,
        flags,
        invocation_id,
        gen_after,
        binding_kind,
        out_frames,
        out_depth);

    errno = saved_errno;
    return slot;
}

// JNI wrapper functions (exact HotSpot JDK 25 signatures).
jint JNICALL wrap_open0(JNIEnv* env, jclass cls, jlong path, jint oflag, jint mode) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_OPEN0));
    auto fn = g_state->orig_open0.load(std::memory_order_acquire);
    return fn(env, cls, path, oflag, mode);
}

jint JNICALL wrap_openat0(JNIEnv* env, jclass cls, jint dfd, jlong path, jint oflag, jint mode) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_OPENAT0));
    auto fn = g_state->orig_openat0.load(std::memory_order_acquire);
    return fn(env, cls, dfd, path, oflag, mode);
}

void JNICALL wrap_unlink0(JNIEnv* env, jclass cls, jlong path) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_UNLINK0));
    auto fn = g_state->orig_unlink0.load(std::memory_order_acquire);
    fn(env, cls, path);
}

void JNICALL wrap_unlinkat0(JNIEnv* env, jclass cls, jint dfd, jlong path, jint flag) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_UNLINKAT0));
    auto fn = g_state->orig_unlinkat0.load(std::memory_order_acquire);
    fn(env, cls, dfd, path, flag);
}

void JNICALL wrap_mkdir0(JNIEnv* env, jclass cls, jlong path, jint mode) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_MKDIR0));
    auto fn = g_state->orig_mkdir0.load(std::memory_order_acquire);
    fn(env, cls, path, mode);
}

void JNICALL wrap_rmdir0(JNIEnv* env, jclass cls, jlong path) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_RMDIR0));
    auto fn = g_state->orig_rmdir0.load(std::memory_order_acquire);
    fn(env, cls, path);
}

void JNICALL wrap_rename0(JNIEnv* env, jclass cls, jlong from, jlong to) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_RENAME0));
    auto fn = g_state->orig_rename0.load(std::memory_order_acquire);
    fn(env, cls, from, to);
}

void JNICALL wrap_renameat0(JNIEnv* env, jclass cls, jint from_fd, jlong from, jint to_fd, jlong to) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_RENAMEAT0));
    auto fn = g_state->orig_renameat0.load(std::memory_order_acquire);
    fn(env, cls, from_fd, from, to_fd, to);
}

void JNICALL wrap_chmod0(JNIEnv* env, jclass cls, jlong path, jint mode) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_CHMOD0));
    auto fn = g_state->orig_chmod0.load(std::memory_order_acquire);
    fn(env, cls, path, mode);
}

jint JNICALL wrap_connect0(JNIEnv* env, jclass cls, jboolean prefer_ipv6, jobject fd, jobject ia, jint port) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_CONNECT0));
    auto fn = g_state->orig_connect0.load(std::memory_order_acquire);
    return fn(env, cls, prefer_ipv6, fd, ia, port);
}

void JNICALL wrap_bind0(JNIEnv* env, jclass cls, jobject fd, jboolean prefer_ipv6, jboolean use_excl_bind, jobject ia, jint port) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_BIND0));
    auto fn = g_state->orig_bind0.load(std::memory_order_acquire);
    fn(env, cls, fd, prefer_ipv6, use_excl_bind, ia, port);
}

jint JNICALL wrap_fork_and_exec(
    JNIEnv* env,
    jobject self,
    jint mode,
    jbyteArray helperpath,
    jbyteArray prog,
    jbyteArray arg_block,
    jint argc,
    jbyteArray env_block,
    jint envc,
    jbyteArray dir,
    jintArray fds,
    jboolean redirect_error_stream) {
    StackSlotTable::SlotScope scope(enter_boundary(env, MW_BINDING_FORK_AND_EXEC));
    auto fn = g_state->orig_fork_and_exec.load(std::memory_order_acquire);
    return fn(env, self, mode, helperpath, prog, arg_block, argc, env_block, envc, dir, fds, redirect_error_stream);
}

void JNICALL on_native_method_bind(
    jvmtiEnv* jvmti,
    JNIEnv* /*env*/,
    jthread /*thread*/,
    jmethodID method,
    void* address,
    void** new_address_ptr) {
    AgentState* state = g_state;
    if (state == nullptr || address == nullptr || new_address_ptr == nullptr) {
        return;
    }

    jclass declaring_class = nullptr;
    if (jvmti->GetMethodDeclaringClass(method, &declaring_class) != JVMTI_ERROR_NONE ||
        declaring_class == nullptr) {
        return;
    }

    char* class_sig = nullptr;
    char* method_name = nullptr;
    char* method_desc = nullptr;

    const jvmtiError sig_err = jvmti->GetClassSignature(declaring_class, &class_sig, nullptr);
    const jvmtiError name_err = jvmti->GetMethodName(method, &method_name, &method_desc, nullptr);

    JNIEnv* env = nullptr;
    if (state->vm != nullptr &&
        state->vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_8) == JNI_OK &&
        env != nullptr) {
        env->DeleteLocalRef(declaring_class);
    }

    if (sig_err == JVMTI_ERROR_NONE && name_err == JVMTI_ERROR_NONE &&
        class_sig != nullptr && method_name != nullptr && method_desc != nullptr) {
        const std::string_view owner(class_sig);
        const std::string_view name(method_name);
        const std::string_view desc(method_desc);

        if (owner == "Lsun/nio/fs/UnixNativeDispatcher;") {
            if (name == "open0" && desc == "(JII)I") {
                state->orig_open0.store(reinterpret_cast<AgentState::Open0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_open0);
            } else if (name == "openat0" && desc == "(IJII)I") {
                state->orig_openat0.store(reinterpret_cast<AgentState::Openat0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_openat0);
            } else if (name == "unlink0" && desc == "(J)V") {
                state->orig_unlink0.store(reinterpret_cast<AgentState::Unlink0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_unlink0);
            } else if (name == "unlinkat0" && desc == "(IJI)V") {
                state->orig_unlinkat0.store(reinterpret_cast<AgentState::Unlinkat0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_unlinkat0);
            } else if (name == "mkdir0" && desc == "(JI)V") {
                state->orig_mkdir0.store(reinterpret_cast<AgentState::Mkdir0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_mkdir0);
            } else if (name == "rmdir0" && desc == "(J)V") {
                state->orig_rmdir0.store(reinterpret_cast<AgentState::Rmdir0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_rmdir0);
            } else if (name == "rename0" && desc == "(JJ)V") {
                state->orig_rename0.store(reinterpret_cast<AgentState::Rename0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_rename0);
            } else if (name == "renameat0" && desc == "(IJIJ)V") {
                state->orig_renameat0.store(reinterpret_cast<AgentState::Renameat0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_renameat0);
            } else if (name == "chmod0" && desc == "(JI)V") {
                state->orig_chmod0.store(reinterpret_cast<AgentState::Chmod0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_chmod0);
            }
        } else if (owner == "Lsun/nio/ch/Net;") {
            if (name == "connect0" && desc == "(ZLjava/io/FileDescriptor;Ljava/net/InetAddress;I)I") {
                state->orig_connect0.store(reinterpret_cast<AgentState::Connect0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_connect0);
            } else if (name == "bind0" && desc == "(Ljava/io/FileDescriptor;ZZLjava/net/InetAddress;I)V") {
                state->orig_bind0.store(reinterpret_cast<AgentState::Bind0Fn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_bind0);
            }
        } else if (owner == "Ljava/lang/ProcessImpl;") {
            if (name == "forkAndExec" && desc == "(I[B[B[BI[BI[B[IZ)I") {
                state->orig_fork_and_exec.store(reinterpret_cast<AgentState::ForkAndExecFn>(address), std::memory_order_release);
                *new_address_ptr = reinterpret_cast<void*>(&wrap_fork_and_exec);
            }
        }
    }

    if (class_sig != nullptr) {
        jvmti->Deallocate(reinterpret_cast<unsigned char*>(class_sig));
    }
    if (method_name != nullptr) {
        jvmti->Deallocate(reinterpret_cast<unsigned char*>(method_name));
    }
    if (method_desc != nullptr) {
        jvmti->Deallocate(reinterpret_cast<unsigned char*>(method_desc));
    }
}

void JNICALL on_class_file_load_hook(
    jvmtiEnv* /*jvmti*/,
    JNIEnv* /*env*/,
    jclass class_being_redefined,
    jobject /*loader*/,
    const char* /*name*/,
    jobject /*protection_domain*/,
    jint /*class_data_len*/,
    const unsigned char* /*class_data*/,
    jint* /*new_class_data_len*/,
    unsigned char** /*new_class_data*/) {
    AgentState* state = g_state;
    if (state != nullptr && class_being_redefined != nullptr) {
        state->table.bump_symbol_generation();
    }
}

void JNICALL on_thread_end(jvmtiEnv* /*jvmti*/, JNIEnv* /*env*/, jthread /*thread*/) {
    AgentState* state = g_state;
    if (state != nullptr) {
        state->table.release_slot(current_tid());
    }
}

void JNICALL on_vm_init(jvmtiEnv* /*jvmti*/, JNIEnv* env, jthread /*thread*/) {
    AgentState* state = g_state;
    if (state == nullptr || env == nullptr) {
        return;
    }

    // Cache java.lang.Thread#isVirtual()Z (fail-closed if unavailable).
    jclass thread_cls = env->FindClass("java/lang/Thread");
    if (thread_cls == nullptr || env->ExceptionCheck()) {
        env->ExceptionClear();
        env->FatalError("mazewall-stack-slot: failed to find java/lang/Thread");
        return;
    }
    jmethodID is_virtual = env->GetMethodID(thread_cls, "isVirtual", "()Z");
    const bool had_exc = (env->ExceptionCheck() == JNI_TRUE);
    if (had_exc) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(thread_cls);

    if (had_exc || is_virtual == nullptr) {
        env->FatalError("mazewall-stack-slot: java.lang.Thread#isVirtual()Z unavailable (fail-closed)");
        return;
    }
    state->thread_is_virtual = is_virtual;

    // Atomically write bootstrap descriptor file (RENAME_NOREPLACE, mode 0600).
    const mw_stack_slot_bootstrap_v1 bootstrap =
        state->table.make_bootstrap(static_cast<uint32_t>(::getpid()));
    std::string err;
    if (!write_bootstrap_file(state->bootstrap_path, bootstrap, &err)) {
        const std::string msg = "mazewall-stack-slot: failed to write bootstrap file: " + err;
        env->FatalError(msg.c_str());
        return;
    }

    state->vm_initialized.store(true, std::memory_order_release);
}

void JNICALL on_vm_death(jvmtiEnv* /*jvmti*/, JNIEnv* /*env*/) {
    if (g_state != nullptr) {
        g_state->shutting_down.store(true, std::memory_order_release);
    }
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm, char* options, void* /*reserved*/) {
    std::string bootstrap_path;
    if (!parse_agent_options(options, bootstrap_path)) {
        return JNI_ERR;
    }

    jvmtiEnv* jvmti = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&jvmti), JVMTI_VERSION_1_2) != JNI_OK || jvmti == nullptr) {
        std::fprintf(stderr, "mazewall-stack-slot: unable to obtain JVMTI environment\n");
        return JNI_ERR;
    }

    jvmtiCapabilities caps{};
    caps.can_generate_native_method_bind_events = 1;
    caps.can_retransform_classes = 1;
    caps.can_redefine_classes = 1;
    if (jvmti->AddCapabilities(&caps) != JVMTI_ERROR_NONE) {
        std::fprintf(stderr, "mazewall-stack-slot: failed to add required JVMTI capabilities\n");
        return JNI_ERR;
    }

    auto* state = new (std::nothrow) AgentState();
    if (state == nullptr) {
        std::fprintf(stderr, "mazewall-stack-slot: out of memory allocating AgentState\n");
        return JNI_ERR;
    }
    state->vm = vm;
    state->jvmti = jvmti;
    state->bootstrap_path = std::move(bootstrap_path);
    g_state = state;

    jvmtiEventCallbacks callbacks{};
    callbacks.VMInit = &on_vm_init;
    callbacks.VMDeath = &on_vm_death;
    callbacks.ThreadEnd = &on_thread_end;
    callbacks.NativeMethodBind = &on_native_method_bind;
    callbacks.ClassFileLoadHook = &on_class_file_load_hook;
    if (jvmti->SetEventCallbacks(&callbacks, static_cast<jint>(sizeof(callbacks))) != JVMTI_ERROR_NONE) {
        std::fprintf(stderr, "mazewall-stack-slot: failed to register JVMTI callbacks\n");
        delete g_state;
        g_state = nullptr;
        return JNI_ERR;
    }

    const jvmtiEvent events[] = {
        JVMTI_EVENT_VM_INIT,
        JVMTI_EVENT_VM_DEATH,
        JVMTI_EVENT_THREAD_END,
        JVMTI_EVENT_NATIVE_METHOD_BIND,
        JVMTI_EVENT_CLASS_FILE_LOAD_HOOK,
    };
    for (const jvmtiEvent ev : events) {
        if (jvmti->SetEventNotificationMode(JVMTI_ENABLE, ev, nullptr) != JVMTI_ERROR_NONE) {
            std::fprintf(stderr, "mazewall-stack-slot: failed to enable JVMTI event %d\n", static_cast<int>(ev));
            delete g_state;
            g_state = nullptr;
            return JNI_ERR;
        }
    }

    return JNI_OK;
}

extern "C" JNIEXPORT void JNICALL Agent_OnUnload(JavaVM* /*vm*/) {
    if (g_state != nullptr) {
        g_state->shutting_down.store(true, std::memory_order_release);
        delete g_state;
        g_state = nullptr;
    }
}
