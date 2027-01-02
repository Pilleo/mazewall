#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "stack_slot_abi.h"
#include "stack_slot_table.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <fcntl.h>
#include <jni.h>
#include <jvmti.h>
#include <mutex>
#include <pthread.h>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>

#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif

namespace {

using namespace mazewall::stack_slot;

// Original native function pointer types (exact HotSpot JDK 25 signatures).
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
using FisOpen0Fn = void(JNICALL*)(JNIEnv*, jobject, jstring);
using FosOpen0Fn = void(JNICALL*)(JNIEnv*, jobject, jstring, jboolean);
using RafOpen0Fn = void(JNICALL*)(JNIEnv*, jobject, jstring, jint);
using UnixDomainConnect0Fn = jint(JNICALL*)(JNIEnv*, jclass, jobject, jbyteArray);
using UnixDomainBind0Fn = void(JNICALL*)(JNIEnv*, jclass, jobject, jbyteArray);
// Expanded JDK 25 control-plane bindings (ABI v4) — libnio.so (static):
using Link0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong, jlong);
using Symlink0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong, jlong);
using Chown0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong, jint, jint);
using Lchown0Fn = void(JNICALL*)(JNIEnv*, jclass, jlong, jint, jint);
using Fchown0Fn = void(JNICALL*)(JNIEnv*, jclass, jint, jint, jint);
using Fchmod0Fn = void(JNICALL*)(JNIEnv*, jclass, jint, jint);
using Fchmodat0Fn = void(JNICALL*)(JNIEnv*, jclass, jint, jlong, jint, jint);
using Futimens0Fn = void(JNICALL*)(JNIEnv*, jclass, jint, jlong, jlong);
using Utimensat0Fn = void(JNICALL*)(JNIEnv*, jclass, jint, jlong, jlong, jlong, jint);
using Truncate0Fn = jint(JNICALL*)(JNIEnv*, jclass, jobject, jlong);
using NetSocket0Fn = jint(JNICALL*)(JNIEnv*, jclass, jboolean, jboolean, jboolean, jboolean);
using UnixDomainSocket0Fn = jint(JNICALL*)(JNIEnv*, jclass);
// Expanded JDK 25 control-plane bindings (ABI v4) — libjava.so (instance):
using RafSetLength0Fn = void(JNICALL*)(JNIEnv*, jobject, jlong);
using UfsCreateFileExclusively0Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jstring);
using UfsDelete0Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jobject);
using UfsCreateDirectory0Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jobject);
using UfsRename0Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jobject, jobject);
using UfsSetPermission0Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jobject, jint, jboolean, jboolean);
using UfsSetLastModifiedTime0Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jobject, jlong);
using UfsSetReadOnly0Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jobject);

// Immortal file-scope original function pointers (survive AgentState teardown).
std::atomic<Open0Fn> g_orig_open0{nullptr};
std::atomic<Openat0Fn> g_orig_openat0{nullptr};
std::atomic<Unlink0Fn> g_orig_unlink0{nullptr};
std::atomic<Unlinkat0Fn> g_orig_unlinkat0{nullptr};
std::atomic<Mkdir0Fn> g_orig_mkdir0{nullptr};
std::atomic<Rmdir0Fn> g_orig_rmdir0{nullptr};
std::atomic<Rename0Fn> g_orig_rename0{nullptr};
std::atomic<Renameat0Fn> g_orig_renameat0{nullptr};
std::atomic<Chmod0Fn> g_orig_chmod0{nullptr};
std::atomic<Connect0Fn> g_orig_connect0{nullptr};
std::atomic<Bind0Fn> g_orig_bind0{nullptr};
std::atomic<ForkAndExecFn> g_orig_fork_and_exec{nullptr};
std::atomic<FisOpen0Fn> g_orig_fis_open0{nullptr};
std::atomic<FosOpen0Fn> g_orig_fos_open0{nullptr};
std::atomic<RafOpen0Fn> g_orig_raf_open0{nullptr};
std::atomic<UnixDomainConnect0Fn> g_orig_unix_domain_connect0{nullptr};
std::atomic<UnixDomainBind0Fn> g_orig_unix_domain_bind0{nullptr};
std::atomic<Link0Fn> g_orig_link0{nullptr};
std::atomic<Symlink0Fn> g_orig_symlink0{nullptr};
std::atomic<Chown0Fn> g_orig_chown0{nullptr};
std::atomic<Lchown0Fn> g_orig_lchown0{nullptr};
std::atomic<Fchown0Fn> g_orig_fchown0{nullptr};
std::atomic<Fchmod0Fn> g_orig_fchmod0{nullptr};
std::atomic<Fchmodat0Fn> g_orig_fchmodat0{nullptr};
std::atomic<Futimens0Fn> g_orig_futimens0{nullptr};
std::atomic<Utimensat0Fn> g_orig_utimensat0{nullptr};
std::atomic<Truncate0Fn> g_orig_truncate0{nullptr};
std::atomic<NetSocket0Fn> g_orig_net_socket0{nullptr};
std::atomic<UnixDomainSocket0Fn> g_orig_unix_domain_socket0{nullptr};
std::atomic<RafSetLength0Fn> g_orig_raf_set_length0{nullptr};
std::atomic<UfsCreateFileExclusively0Fn> g_orig_ufs_create_file_exclusively0{nullptr};
std::atomic<UfsDelete0Fn> g_orig_ufs_delete0{nullptr};
std::atomic<UfsCreateDirectory0Fn> g_orig_ufs_create_directory0{nullptr};
std::atomic<UfsRename0Fn> g_orig_ufs_rename0{nullptr};
std::atomic<UfsSetPermission0Fn> g_orig_ufs_set_permission0{nullptr};
std::atomic<UfsSetLastModifiedTime0Fn> g_orig_ufs_set_last_modified_time0{nullptr};
std::atomic<UfsSetReadOnly0Fn> g_orig_ufs_set_read_only0{nullptr};

enum class ThreadKind : uint8_t {
    Platform = 0u,
    Virtual = 1u,
    Indeterminate = 2u,
};

// Immortal BSS TID directory so post-Agent_OnUnload cleanup syscalls
// (e.g. HotSpot's unlink of /tmp/hsperfdata_<user>/<pid>) observe an empty
// directory (Unknown) instead of EFAULT after AgentState (~1.16 MB) is munmapped.
alignas(64) mw_stack_tid_dir_v3 g_immortal_tids_dir{};

struct AgentOptions {
    enum class Mode : uint8_t {
        BootstrapFileV3,
        ShmFdV4,
    };
    Mode mode{Mode::BootstrapFileV3};
    std::string bootstrap_path;
    int shm_fd{-1};
};

struct AgentState {
    JavaVM* vm{nullptr};
    jvmtiEnv* jvmti{nullptr};
    std::string bootstrap_path;
    void* shm_mapping{nullptr};
    std::size_t shm_bytes{0u};
    mw_stack_shm_header_v4* shm_header{nullptr};
    std::atomic<uint32_t> refcount{1u};
    std::atomic<uint32_t> jvmti_in_flight{0u};
    std::atomic<bool> vm_initialized{false};
    std::atomic<bool> shutting_down{false};
    StackSlotTable table;

    // Fast path cache: jmethodID -> dictionary entry id.
    std::mutex method_cache_mutex;
    std::unordered_map<uintptr_t, uint32_t> method_cache;
    uint64_t method_cache_generation{0u};

    // ABI v3 constructor (bootstrap file).
    AgentState() noexcept
        : table(&g_immortal_tids_dir) {}

    // ABI v4 constructor (sealed memfd sparse shared memory).
    AgentState(void* mapping, std::size_t bytes, mw_stack_shm_header_v4* hdr, const ExternalShmBacking& backing) noexcept
        : shm_mapping(mapping),
          shm_bytes(bytes),
          shm_header(hdr),
          table(backing) {}

    ~AgentState() noexcept {
        if (shm_mapping != nullptr && shm_bytes > 0u) {
            ::munmap(shm_mapping, shm_bytes);
            shm_mapping = nullptr;
            shm_header = nullptr;
            shm_bytes = 0u;
        }
    }

    void retain() noexcept {
        refcount.fetch_add(1u, std::memory_order_relaxed);
    }

    void release() noexcept {
        if (refcount.fetch_sub(1u, std::memory_order_acq_rel) == 1u) {
            delete this;
        }
    }
};

class StateRef final {
public:
    StateRef() noexcept = default;
    explicit StateRef(AgentState* ptr) noexcept : ptr_(ptr) {}
    ~StateRef() noexcept { reset(); }

    StateRef(const StateRef&) = delete;
    StateRef& operator=(const StateRef&) = delete;

    StateRef(StateRef&& other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    StateRef& operator=(StateRef&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }
    [[nodiscard]] AgentState* get() const noexcept { return ptr_; }
    [[nodiscard]] AgentState* operator->() const noexcept { return ptr_; }
    [[nodiscard]] AgentState& operator*() const noexcept { return *ptr_; }

    void reset() noexcept {
        if (ptr_ != nullptr) {
            ptr_->release();
            ptr_ = nullptr;
        }
    }

private:
    AgentState* ptr_{nullptr};
};

class JvmtiInFlightGuard final {
public:
    explicit JvmtiInFlightGuard(AgentState& state) noexcept : state_(state) {
        state_.jvmti_in_flight.fetch_add(1u, std::memory_order_acq_rel);
    }
    ~JvmtiInFlightGuard() noexcept {
        state_.jvmti_in_flight.fetch_sub(1u, std::memory_order_acq_rel);
    }

    JvmtiInFlightGuard(const JvmtiInFlightGuard&) = delete;
    JvmtiInFlightGuard& operator=(const JvmtiInFlightGuard&) = delete;

private:
    AgentState& state_;
};

// Declared with state BEFORE slot_scope so C++ destroys slot_scope BEFORE releasing AgentState.
struct BoundaryScope {
    StateRef state;
    StackSlotTable::SlotScope slot_scope;
};

// Trivially destructible POD root (safe across unloading / static destruction).
pthread_mutex_t g_state_mutex = PTHREAD_MUTEX_INITIALIZER;
AgentState* g_state = nullptr;
std::atomic<bool> g_accepting{false};

// O(1) per-thread slot index hint (always validated against tid before use).
thread_local uint32_t g_slot_hint = kMaxSlots;

// Guaranteed OS-thread-exit slot release fallback alongside JVMTI ThreadEnd.
pthread_key_t g_thread_exit_key{};
std::atomic<bool> g_thread_exit_key_ready{false};
std::atomic<uint32_t> g_in_flight_callbacks{0u};

struct CallbackInFlightGuard final {
    CallbackInFlightGuard() noexcept {
        g_in_flight_callbacks.fetch_add(1u, std::memory_order_acq_rel);
    }
    ~CallbackInFlightGuard() noexcept {
        g_in_flight_callbacks.fetch_sub(1u, std::memory_order_acq_rel);
    }

    CallbackInFlightGuard(const CallbackInFlightGuard&) = delete;
    CallbackInFlightGuard& operator=(const CallbackInFlightGuard&) = delete;
};

void delete_thread_exit_key() noexcept {
    if (g_thread_exit_key_ready.exchange(false, std::memory_order_acq_rel)) {
        (void)pthread_key_delete(g_thread_exit_key);
    }
}

constexpr jvmtiEvent kRegisteredEvents[] = {
    JVMTI_EVENT_VM_INIT,
    JVMTI_EVENT_VM_DEATH,
    JVMTI_EVENT_THREAD_END,
    JVMTI_EVENT_CLASS_FILE_LOAD_HOOK,
    JVMTI_EVENT_NATIVE_METHOD_BIND,  // Must be LAST so all other hooks are live first.
};

[[nodiscard]] StateRef acquire_state() noexcept {
    if (!g_accepting.load(std::memory_order_acquire)) {
        return {};
    }
    pthread_mutex_lock(&g_state_mutex);
    StateRef ref;
    if (g_state != nullptr) {
        g_state->retain();
        ref = StateRef(g_state);
    }
    pthread_mutex_unlock(&g_state_mutex);
    return ref;
}

void on_pthread_exit(void* value) noexcept {
    const auto tid = static_cast<int32_t>(reinterpret_cast<uintptr_t>(value));
    const uint32_t hint = g_slot_hint;
    g_slot_hint = kMaxSlots;
    if (tid <= 0) {
        return;
    }
    StateRef state = acquire_state();
    if (!state) {
        return;
    }
    state->table.release_slot(tid, hint);
}

void clear_active_slot_on_bailout() noexcept {
    if (g_slot_hint >= kMaxSlots) {
        return;
    }
    const int32_t tid = current_tid();
    if (tid <= 0) {
        return;
    }
    StateRef ref;
    pthread_mutex_lock(&g_state_mutex);
    if (g_state != nullptr) {
        g_state->retain();
        ref = StateRef(g_state);
    }
    pthread_mutex_unlock(&g_state_mutex);
    if (!ref) {
        return;
    }
    if (mw_stack_slot_v1* slot = ref->table.find_slot(tid, g_slot_hint); slot != nullptr) {
        StackSlotTable::clear_slot(*slot);
    }
}

[[nodiscard]] bool parse_nonneg_fd(std::string_view text, int& fd_out) noexcept {
    if (text.empty()) {
        return false;
    }
    uint64_t val = 0u;
    for (const char ch : text) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        val = val * 10u + static_cast<uint64_t>(ch - '0');
        if (val > static_cast<uint64_t>(INT32_MAX)) {
            return false;
        }
    }
    fd_out = static_cast<int>(val);
    return true;
}

[[nodiscard]] bool parse_agent_options(const char* options, AgentOptions& out) {
    if (options == nullptr || options[0] == '\0') {
        std::fprintf(stderr, "mazewall-stack-slot: missing required option bootstrap=<abs-path> or shm_fd=<fd>\n");
        return false;
    }

    const std::string_view all(options);
    std::size_t pos = 0;
    bool seen_bootstrap = false;
    bool seen_shm_fd = false;

    while (pos <= all.size()) {
        const std::size_t comma = all.find(',', pos);
        const std::size_t end = (comma == std::string_view::npos) ? all.size() : comma;
        const std::string_view token = all.substr(pos, end - pos);

        if (token.empty()) {
            std::fprintf(stderr, "mazewall-stack-slot: empty option rejected\n");
            return false;
        }

        constexpr std::string_view kBootstrapPrefix = "bootstrap=";
        constexpr std::string_view kShmFdPrefix = "shm_fd=";
        if (token.rfind(kBootstrapPrefix, 0) == 0) {
            if (seen_bootstrap) {
                std::fprintf(stderr, "mazewall-stack-slot: duplicate bootstrap= option\n");
                return false;
            }
            const std::string_view val = token.substr(kBootstrapPrefix.size());
            if (!validate_bootstrap_path(val)) {
                std::fprintf(stderr, "mazewall-stack-slot: invalid bootstrap path (must be absolute, no '..', no control chars)\n");
                return false;
            }
            out.bootstrap_path.assign(val);
            seen_bootstrap = true;
        } else if (token.rfind(kShmFdPrefix, 0) == 0) {
            if (seen_shm_fd) {
                std::fprintf(stderr, "mazewall-stack-slot: duplicate shm_fd= option\n");
                return false;
            }
            const std::string_view val = token.substr(kShmFdPrefix.size());
            int parsed_fd = -1;
            if (!parse_nonneg_fd(val, parsed_fd)) {
                std::fprintf(stderr, "mazewall-stack-slot: invalid shm_fd value\n");
                return false;
            }
            out.shm_fd = parsed_fd;
            seen_shm_fd = true;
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

    if (seen_bootstrap == seen_shm_fd) {
        std::fprintf(stderr, "mazewall-stack-slot: specify exactly one of bootstrap=<abs-path> or shm_fd=<fd>\n");
        return false;
    }
    out.mode = seen_shm_fd ? AgentOptions::Mode::ShmFdV4 : AgentOptions::Mode::BootstrapFileV3;
    return true;
}

[[nodiscard]] bool validate_and_map_shm_fd(
    int shm_fd,
    void** mapping_out,
    mw_stack_shm_header_v4** hdr_out,
    ExternalShmBacking* backing_out,
    std::string& err_out) noexcept {
    if (shm_fd < 0) {
        err_out = "invalid shm_fd";
        return false;
    }
    struct stat st{};
    if (::fstat(shm_fd, &st) != 0) {
        err_out = "fstat(shm_fd) failed: errno=" + std::to_string(errno);
        ::close(shm_fd);
        return false;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0 || static_cast<uint64_t>(st.st_size) != static_cast<uint64_t>(kShmTotalBytesV4)) {
        err_out = "shm_fd size mismatch: expected=" + std::to_string(kShmTotalBytesV4) +
                  " actual=" + std::to_string(st.st_size);
        ::close(shm_fd);
        return false;
    }
    const int seals = ::fcntl(shm_fd, F_GET_SEALS);
    constexpr int kRequiredSeals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    if (seals < 0 || (seals & kRequiredSeals) != kRequiredSeals) {
        err_out = "shm_fd missing required seals (F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_SEAL)";
        ::close(shm_fd);
        return false;
    }
    void* mapping = ::mmap(nullptr, kShmTotalBytesV4, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    const int mmap_err = errno;
    // Immediately close shm_fd after mmap regardless of outcome.
    ::close(shm_fd);
    if (mapping == MAP_FAILED) {
        err_out = "mmap(shm_fd) failed: errno=" + std::to_string(mmap_err);
        return false;
    }

    auto* base = static_cast<uint8_t*>(mapping);
    auto* hdr = reinterpret_cast<mw_stack_shm_header_v4*>(base);
    // Write immutable layout header (bytes 0..63); ready stays 0 until VMInit.
    hdr->magic = kBootstrapMagic;
    hdr->version = kShmVersion;
    hdr->total_bytes = static_cast<uint64_t>(kShmTotalBytesV4);
    hdr->max_slots = kMaxSlotsV4;
    hdr->max_dict_entries = kMaxDictEntriesV4;
    hdr->max_dict_string_bytes = kMaxDictStringBytesV4;
    hdr->tids_dir_off = static_cast<uint32_t>(kShmTidsDirOffV4);
    hdr->slots_off = static_cast<uint32_t>(kShmSlotsOffV4);
    hdr->dict_hdr_off = static_cast<uint32_t>(kShmDictHdrOffV4);
    hdr->dict_entries_off = static_cast<uint32_t>(kShmDictEntriesOffV4);
    hdr->dict_strings_off = static_cast<uint32_t>(kShmDictStringsOffV4);
    hdr->slot_stride = static_cast<uint32_t>(sizeof(mw_stack_slot_v1));
    hdr->dict_entry_stride = static_cast<uint32_t>(sizeof(mw_stack_dict_entry_v1));
    hdr->reserved0 = 0u;
    hdr->pid = static_cast<uint32_t>(::getpid());
    hdr->ready.store(0u, std::memory_order_release);

    ExternalShmBacking backing{};
    backing.tids_dir = reinterpret_cast<mw_stack_tid_dir_v3*>(base + kShmTidsDirOffV4);
    backing.slots = reinterpret_cast<mw_stack_slot_v1*>(base + kShmSlotsOffV4);
    backing.dict_hdr = reinterpret_cast<mw_stack_dict_header_v4*>(base + kShmDictHdrOffV4);
    backing.dict_entries = reinterpret_cast<mw_stack_dict_entry_v1*>(base + kShmDictEntriesOffV4);
    backing.dict_strings = reinterpret_cast<char*>(base + kShmDictStringsOffV4);
    backing.max_slots = kMaxSlotsV4;
    backing.max_dict_entries = kMaxDictEntriesV4;
    backing.max_dict_string_bytes = kMaxDictStringBytesV4;

    *mapping_out = mapping;
    *hdr_out = hdr;
    *backing_out = backing;
    return true;
}

[[nodiscard]] std::optional<uint32_t> resolve_or_intern_method(
    AgentState& state,
    JNIEnv* env,
    jmethodID method,
    uint64_t generation,
    bool* overflow_out = nullptr) noexcept {
    if (overflow_out != nullptr) {
        *overflow_out = false;
    }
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
    if (env != nullptr) {
        env->DeleteLocalRef(declaring_class);
    }

    std::optional<uint32_t> entry_id;
    if (sig_err == JVMTI_ERROR_NONE && name_err == JVMTI_ERROR_NONE &&
        class_sig != nullptr && method_name != nullptr && method_desc != nullptr) {
        entry_id = state.table.intern_method(class_sig, method_name, method_desc, 0u, overflow_out);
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

// Fail-closed JDK 21+ JNI IsVirtualThread classification (ADR-003, zero Java upcalls).
[[nodiscard]] ThreadKind classify_current_thread(AgentState& state, JNIEnv* env) noexcept {
    if (env == nullptr || env->ExceptionCheck() == JNI_TRUE) {
        return ThreadKind::Indeterminate;
    }
    jthread current_thread = nullptr;
    if (state.jvmti->GetCurrentThread(&current_thread) != JVMTI_ERROR_NONE ||
        current_thread == nullptr) {
        return ThreadKind::Indeterminate;
    }
    const jboolean is_virt = env->IsVirtualThread(current_thread);
    const bool had_exc = (env->ExceptionCheck() == JNI_TRUE);
    if (had_exc) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(current_thread);
    if (had_exc) {
        return ThreadKind::Indeterminate;
    }
    return (is_virt == JNI_TRUE) ? ThreadKind::Virtual : ThreadKind::Platform;
}

// Captures current thread stack into its TLS slot and arms BoundaryScope.
// Always preserves caller errno; never holds JvmtiInFlightGuard across orig_*().
void enter_boundary(
    JNIEnv* env,
    uint32_t binding_kind,
    BoundaryScope& out_scope,
    uint64_t primary_operand = 0u) noexcept {
    CallbackInFlightGuard callback_guard;
    const int saved_errno = errno;
    StateRef state = acquire_state();
    if (!state ||
        !state->vm_initialized.load(std::memory_order_acquire) ||
        state->shutting_down.load(std::memory_order_acquire)) {
        if (!state || state->shutting_down.load(std::memory_order_acquire)) {
            clear_active_slot_on_bailout();
        }
        errno = saved_errno;
        return;
    }

    const int32_t tid = current_tid();
    mw_stack_slot_v1* slot = state->table.acquire_slot(tid, g_slot_hint);
    if (slot == nullptr) {
        errno = saved_errno;
        return;
    }
    g_slot_hint = state->table.index_of(slot);
    if (g_thread_exit_key_ready.load(std::memory_order_acquire)) {
        (void)pthread_setspecific(
            g_thread_exit_key,
            reinterpret_cast<const void*>(static_cast<uintptr_t>(static_cast<uint32_t>(tid))));
    }

    // Bind StateRef before SlotScope so slot_scope is always destroyed before AgentState.
    out_scope.state = std::move(state);
    out_scope.slot_scope.bind(&out_scope.state->table, slot, &out_scope.state->shutting_down);

    const EnterAction action = out_scope.slot_scope.enter();
    if (action == EnterAction::SkipSelfReentrant) {
        errno = saved_errno;
        return;
    }

    // Hold in_enter_boundary=true across all JVMTI calls on this thread.
    StackSlotTable::InBoundaryGuard boundary_guard(out_scope.state->table.meta_for_slot(slot));
    JvmtiInFlightGuard in_flight(*out_scope.state);

    const uint64_t invocation_id = out_scope.state->table.next_invocation_id();
    const uint64_t gen_before = out_scope.state->table.current_symbol_generation();

    if (action == EnterAction::DepthExceeded) {
        StackSlotTable::publish_slot(
            *slot,
            MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_CAPTURE_FAILED,
            invocation_id,
            gen_before,
            binding_kind,
            nullptr,
            0u,
            primary_operand);
        errno = saved_errno;
        return;
    }

    // ADR-003: Never expose carrier thread frames for virtual threads; fail closed if indeterminate.
    const ThreadKind kind = classify_current_thread(*out_scope.state, env);
    if (kind == ThreadKind::Virtual) {
        StackSlotTable::publish_slot(
            *slot,
            MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_VIRTUAL_THREAD,
            invocation_id,
            gen_before,
            binding_kind,
            nullptr,
            0u,
            primary_operand);
        errno = saved_errno;
        return;
    }
    if (kind == ThreadKind::Indeterminate) {
        StackSlotTable::publish_slot(
            *slot,
            MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_CAPTURE_FAILED,
            invocation_id,
            gen_before,
            binding_kind,
            nullptr,
            0u,
            primary_operand);
        errno = saved_errno;
        return;
    }

    // Platform thread: capture stack frames via JVMTI GetStackTrace.
    jvmtiFrameInfo raw_frames[kMaxFrames + 1u]{};
    jint raw_count = 0;
    const jvmtiError err = out_scope.state->jvmti->GetStackTrace(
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
            0u,
            primary_operand);
        errno = saved_errno;
        return;
    }

    uint32_t flags = MW_SLOT_FLAG_ACTIVE;
    uint32_t depth = static_cast<uint32_t>(raw_count);
    if (depth > kMaxFrames) {
        flags |= MW_SLOT_FLAG_TRUNCATED;
        out_scope.state->table.record_truncated_frame();
        depth = kMaxFrames;
    }

    mw_stack_slot_frame_v1 out_frames[kMaxFrames]{};
    uint32_t out_depth = 0u;
    for (uint32_t i = 0; i < depth; ++i) {
        if (out_scope.state->shutting_down.load(std::memory_order_acquire)) {
            StackSlotTable::clear_slot(*slot);
            errno = saved_errno;
            return;
        }
        if (raw_frames[i].method == nullptr) {
            flags |= MW_SLOT_FLAG_CAPTURE_FAILED;
            break;
        }
        bool dict_overflow = false;
        const auto entry_id =
            resolve_or_intern_method(*out_scope.state, env, raw_frames[i].method, gen_before, &dict_overflow);
        if (!entry_id.has_value()) {
            flags |= dict_overflow ? MW_SLOT_FLAG_DICT_OVERFLOW : MW_SLOT_FLAG_CAPTURE_FAILED;
            break;
        }
        out_frames[out_depth].method_entry_id = *entry_id;
        out_frames[out_depth].bci = static_cast<int32_t>(raw_frames[i].location);
        ++out_depth;
    }

    const uint64_t gen_after = out_scope.state->table.current_symbol_generation();
    if (gen_after != gen_before || out_scope.state->table.is_symbol_generation_invalidated()) {
        flags |= MW_SLOT_FLAG_GENERATION_INVALID;
    }

    StackSlotTable::publish_slot(
        *slot,
        flags,
        invocation_id,
        gen_after,
        binding_kind,
        out_frames,
        out_depth,
        primary_operand);

    errno = saved_errno;
}

// JNI wrapper functions (exact HotSpot JDK 25 signatures).
jint JNICALL wrap_open0(JNIEnv* env, jclass cls, jlong path, jint oflag, jint mode) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_OPEN0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_open0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, cls, path, oflag, mode);
}

jint JNICALL wrap_openat0(JNIEnv* env, jclass cls, jint dfd, jlong path, jint oflag, jint mode) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_OPENAT0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_openat0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, cls, dfd, path, oflag, mode);
}

void JNICALL wrap_unlink0(JNIEnv* env, jclass cls, jlong path) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UNLINK0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_unlink0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, path);
}

void JNICALL wrap_unlinkat0(JNIEnv* env, jclass cls, jint dfd, jlong path, jint flag) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UNLINKAT0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_unlinkat0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, dfd, path, flag);
}

void JNICALL wrap_mkdir0(JNIEnv* env, jclass cls, jlong path, jint mode) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_MKDIR0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_mkdir0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, path, mode);
}

void JNICALL wrap_rmdir0(JNIEnv* env, jclass cls, jlong path) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_RMDIR0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_rmdir0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, path);
}

void JNICALL wrap_rename0(JNIEnv* env, jclass cls, jlong from, jlong to) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_RENAME0, scope, static_cast<uint64_t>(from));
    auto fn = g_orig_rename0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, from, to);
}

void JNICALL wrap_renameat0(JNIEnv* env, jclass cls, jint from_fd, jlong from, jint to_fd, jlong to) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_RENAMEAT0, scope, static_cast<uint64_t>(from));
    auto fn = g_orig_renameat0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, from_fd, from, to_fd, to);
}

void JNICALL wrap_chmod0(JNIEnv* env, jclass cls, jlong path, jint mode) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_CHMOD0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_chmod0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, path, mode);
}

jint JNICALL wrap_connect0(JNIEnv* env, jclass cls, jboolean prefer_ipv6, jobject fd, jobject ia, jint port) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_CONNECT0, scope);
    auto fn = g_orig_connect0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, cls, prefer_ipv6, fd, ia, port);
}

void JNICALL wrap_bind0(JNIEnv* env, jclass cls, jobject fd, jboolean prefer_ipv6, jboolean use_excl_bind, jobject ia, jint port) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_BIND0, scope);
    auto fn = g_orig_bind0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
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
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_FORK_AND_EXEC, scope);
    auto fn = g_orig_fork_and_exec.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, self, mode, helperpath, prog, arg_block, argc, env_block, envc, dir, fds, redirect_error_stream);
}

void JNICALL wrap_fis_open0(JNIEnv* env, jobject self, jstring name) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_FIS_OPEN0, scope);
    auto fn = g_orig_fis_open0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, self, name);
}

void JNICALL wrap_fos_open0(JNIEnv* env, jobject self, jstring name, jboolean append) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_FOS_OPEN0, scope);
    auto fn = g_orig_fos_open0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, self, name, append);
}

void JNICALL wrap_raf_open0(JNIEnv* env, jobject self, jstring name, jint mode) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_RAF_OPEN0, scope);
    auto fn = g_orig_raf_open0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, self, name, mode);
}

jint JNICALL wrap_unix_domain_connect0(JNIEnv* env, jclass cls, jobject fd, jbyteArray sa) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UNIX_DOMAIN_CONNECT0, scope);
    auto fn = g_orig_unix_domain_connect0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, cls, fd, sa);
}

void JNICALL wrap_unix_domain_bind0(JNIEnv* env, jclass cls, jobject fd, jbyteArray sa) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UNIX_DOMAIN_BIND0, scope);
    auto fn = g_orig_unix_domain_bind0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, fd, sa);
}

// Expanded JDK 25 control-plane bindings (ABI v4) — libnio.so:
void JNICALL wrap_link0(JNIEnv* env, jclass cls, jlong existing, jlong newfile) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_LINK0, scope, static_cast<uint64_t>(existing));
    auto fn = g_orig_link0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, existing, newfile);
}

void JNICALL wrap_symlink0(JNIEnv* env, jclass cls, jlong target, jlong linkpath) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_SYMLINK0, scope, static_cast<uint64_t>(target));
    auto fn = g_orig_symlink0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, target, linkpath);
}

void JNICALL wrap_chown0(JNIEnv* env, jclass cls, jlong path, jint uid, jint gid) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_CHOWN0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_chown0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, path, uid, gid);
}

void JNICALL wrap_lchown0(JNIEnv* env, jclass cls, jlong path, jint uid, jint gid) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_LCHOWN0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_lchown0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, path, uid, gid);
}

void JNICALL wrap_fchown0(JNIEnv* env, jclass cls, jint fd, jint uid, jint gid) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_FCHOWN0, scope, 0u);
    auto fn = g_orig_fchown0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, fd, uid, gid);
}

void JNICALL wrap_fchmod0(JNIEnv* env, jclass cls, jint fd, jint mode) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_FCHMOD0, scope, 0u);
    auto fn = g_orig_fchmod0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, fd, mode);
}

void JNICALL wrap_fchmodat0(JNIEnv* env, jclass cls, jint dfd, jlong path, jint mode, jint flags) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_FCHMODAT0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_fchmodat0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, dfd, path, mode, flags);
}

void JNICALL wrap_futimens0(JNIEnv* env, jclass cls, jint fd, jlong times0, jlong times1) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_FUTIMENS0, scope, 0u);
    auto fn = g_orig_futimens0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, fd, times0, times1);
}

void JNICALL wrap_utimensat0(JNIEnv* env, jclass cls, jint dfd, jlong path, jlong times0, jlong times1, jint flags) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UTIMENSAT0, scope, static_cast<uint64_t>(path));
    auto fn = g_orig_utimensat0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, cls, dfd, path, times0, times1, flags);
}

jint JNICALL wrap_truncate0(JNIEnv* env, jclass cls, jobject fd, jlong size) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_TRUNCATE0, scope, 0u);
    auto fn = g_orig_truncate0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, cls, fd, size);
}

jint JNICALL wrap_net_socket0(JNIEnv* env, jclass cls, jboolean prefer_ipv6, jboolean stream, jboolean reuse, jboolean fast_loopback) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_NET_SOCKET0, scope, 0u);
    auto fn = g_orig_net_socket0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, cls, prefer_ipv6, stream, reuse, fast_loopback);
}

jint JNICALL wrap_unix_domain_socket0(JNIEnv* env, jclass cls) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UNIX_DOMAIN_SOCKET0, scope, 0u);
    auto fn = g_orig_unix_domain_socket0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    return fn(env, cls);
}

// Expanded JDK 25 control-plane bindings (ABI v4) — libjava.so (instance):
void JNICALL wrap_raf_set_length0(JNIEnv* env, jobject self, jlong new_length) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_RAF_SET_LENGTH0, scope, 0u);
    auto fn = g_orig_raf_set_length0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return;
    }
    fn(env, self, new_length);
}

jboolean JNICALL wrap_ufs_create_file_exclusively0(JNIEnv* env, jobject self, jstring path) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UFS_CREATE_FILE_EXCLUSIVELY0, scope, 0u);
    auto fn = g_orig_ufs_create_file_exclusively0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return JNI_FALSE;
    }
    return fn(env, self, path);
}

jboolean JNICALL wrap_ufs_delete0(JNIEnv* env, jobject self, jobject file) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UFS_DELETE0, scope, 0u);
    auto fn = g_orig_ufs_delete0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return JNI_FALSE;
    }
    return fn(env, self, file);
}

jboolean JNICALL wrap_ufs_create_directory0(JNIEnv* env, jobject self, jobject file) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UFS_CREATE_DIRECTORY0, scope, 0u);
    auto fn = g_orig_ufs_create_directory0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return JNI_FALSE;
    }
    return fn(env, self, file);
}

jboolean JNICALL wrap_ufs_rename0(JNIEnv* env, jobject self, jobject f1, jobject f2) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UFS_RENAME0, scope, 0u);
    auto fn = g_orig_ufs_rename0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return JNI_FALSE;
    }
    return fn(env, self, f1, f2);
}

jboolean JNICALL wrap_ufs_set_permission0(JNIEnv* env, jobject self, jobject file, jint access, jboolean enable, jboolean owneronly) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UFS_SET_PERMISSION0, scope, 0u);
    auto fn = g_orig_ufs_set_permission0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return JNI_FALSE;
    }
    return fn(env, self, file, access, enable, owneronly);
}

jboolean JNICALL wrap_ufs_set_last_modified_time0(JNIEnv* env, jobject self, jobject file, jlong time) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UFS_SET_LAST_MODIFIED_TIME0, scope, 0u);
    auto fn = g_orig_ufs_set_last_modified_time0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return JNI_FALSE;
    }
    return fn(env, self, file, time);
}

jboolean JNICALL wrap_ufs_set_read_only0(JNIEnv* env, jobject self, jobject file) {
    BoundaryScope scope;
    enter_boundary(env, MW_BINDING_UFS_SET_READ_ONLY0, scope, 0u);
    auto fn = g_orig_ufs_set_read_only0.load(std::memory_order_acquire);
    if (fn == nullptr) {
        errno = ENOSYS;
        return JNI_FALSE;
    }
    return fn(env, self, file);
}

constexpr uint32_t binding_for_jdk_symbol(std::string_view symbol) noexcept {
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_open0") return MW_BINDING_OPEN0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_openat0") return MW_BINDING_OPENAT0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_unlink0") return MW_BINDING_UNLINK0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_unlinkat0") return MW_BINDING_UNLINKAT0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_mkdir0") return MW_BINDING_MKDIR0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_rmdir0") return MW_BINDING_RMDIR0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_rename0") return MW_BINDING_RENAME0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_renameat0") return MW_BINDING_RENAMEAT0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_chmod0") return MW_BINDING_CHMOD0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_link0") return MW_BINDING_LINK0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_symlink0") return MW_BINDING_SYMLINK0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_chown0") return MW_BINDING_CHOWN0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_lchown0") return MW_BINDING_LCHOWN0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_fchown0") return MW_BINDING_FCHOWN0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_fchmod0") return MW_BINDING_FCHMOD0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_fchmodat0") return MW_BINDING_FCHMODAT0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_futimens0") return MW_BINDING_FUTIMENS0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_utimensat0") return MW_BINDING_UTIMENSAT0;
    if (symbol == "Java_sun_nio_ch_UnixFileDispatcherImpl_truncate0") return MW_BINDING_TRUNCATE0;
    if (symbol == "Java_sun_nio_ch_Net_connect0") return MW_BINDING_CONNECT0;
    if (symbol == "Java_sun_nio_ch_Net_bind0") return MW_BINDING_BIND0;
    if (symbol == "Java_sun_nio_ch_Net_socket0") return MW_BINDING_NET_SOCKET0;
    if (symbol == "Java_sun_nio_ch_UnixDomainSockets_connect0") return MW_BINDING_UNIX_DOMAIN_CONNECT0;
    if (symbol == "Java_sun_nio_ch_UnixDomainSockets_bind0") return MW_BINDING_UNIX_DOMAIN_BIND0;
    if (symbol == "Java_sun_nio_ch_UnixDomainSockets_socket0") return MW_BINDING_UNIX_DOMAIN_SOCKET0;
    if (symbol == "Java_java_lang_ProcessImpl_forkAndExec") return MW_BINDING_FORK_AND_EXEC;
    if (symbol == "Java_java_io_FileInputStream_open0") return MW_BINDING_FIS_OPEN0;
    if (symbol == "Java_java_io_FileOutputStream_open0") return MW_BINDING_FOS_OPEN0;
    if (symbol == "Java_java_io_RandomAccessFile_open0") return MW_BINDING_RAF_OPEN0;
    if (symbol == "Java_java_io_RandomAccessFile_setLength0") return MW_BINDING_RAF_SET_LENGTH0;
    if (symbol == "Java_java_io_UnixFileSystem_createFileExclusively0") return MW_BINDING_UFS_CREATE_FILE_EXCLUSIVELY0;
    if (symbol == "Java_java_io_UnixFileSystem_delete0") return MW_BINDING_UFS_DELETE0;
    if (symbol == "Java_java_io_UnixFileSystem_createDirectory0") return MW_BINDING_UFS_CREATE_DIRECTORY0;
    if (symbol == "Java_java_io_UnixFileSystem_rename0") return MW_BINDING_UFS_RENAME0;
    if (symbol == "Java_java_io_UnixFileSystem_setPermission0") return MW_BINDING_UFS_SET_PERMISSION0;
    if (symbol == "Java_java_io_UnixFileSystem_setLastModifiedTime0") return MW_BINDING_UFS_SET_LAST_MODIFIED_TIME0;
    if (symbol == "Java_java_io_UnixFileSystem_setReadOnly0") return MW_BINDING_UFS_SET_READ_ONLY0;
    return 0u;
}

constexpr uint32_t classify_binding(
    std::string_view owner,
    std::string_view name,
    std::string_view desc) noexcept {
    if (owner == "Lsun/nio/fs/UnixNativeDispatcher;") {
        if (name == "open0" && desc == "(JII)I") return MW_BINDING_OPEN0;
        if (name == "openat0" && desc == "(IJII)I") return MW_BINDING_OPENAT0;
        if (name == "unlink0" && desc == "(J)V") return MW_BINDING_UNLINK0;
        if (name == "unlinkat0" && desc == "(IJI)V") return MW_BINDING_UNLINKAT0;
        if (name == "mkdir0" && desc == "(JI)V") return MW_BINDING_MKDIR0;
        if (name == "rmdir0" && desc == "(J)V") return MW_BINDING_RMDIR0;
        if (name == "rename0" && desc == "(JJ)V") return MW_BINDING_RENAME0;
        if (name == "renameat0" && desc == "(IJIJ)V") return MW_BINDING_RENAMEAT0;
        if (name == "chmod0" && desc == "(JI)V") return MW_BINDING_CHMOD0;
        if (name == "link0" && desc == "(JJ)V") return MW_BINDING_LINK0;
        if (name == "symlink0" && desc == "(JJ)V") return MW_BINDING_SYMLINK0;
        if (name == "chown0" && desc == "(JII)V") return MW_BINDING_CHOWN0;
        if (name == "lchown0" && desc == "(JII)V") return MW_BINDING_LCHOWN0;
        if (name == "fchown0" && desc == "(III)V") return MW_BINDING_FCHOWN0;
        if (name == "fchmod0" && desc == "(II)V") return MW_BINDING_FCHMOD0;
        if (name == "fchmodat0" && desc == "(IJII)V") return MW_BINDING_FCHMODAT0;
        if (name == "futimens0" && desc == "(IJJ)V") return MW_BINDING_FUTIMENS0;
        if (name == "utimensat0" && desc == "(IJJJI)V") return MW_BINDING_UTIMENSAT0;
    } else if (owner == "Lsun/nio/ch/UnixFileDispatcherImpl;") {
        if (name == "truncate0" && desc == "(Ljava/io/FileDescriptor;J)I") return MW_BINDING_TRUNCATE0;
    } else if (owner == "Lsun/nio/ch/Net;") {
        if (name == "connect0" && desc == "(ZLjava/io/FileDescriptor;Ljava/net/InetAddress;I)I") return MW_BINDING_CONNECT0;
        if (name == "bind0" && desc == "(Ljava/io/FileDescriptor;ZZLjava/net/InetAddress;I)V") return MW_BINDING_BIND0;
        if (name == "socket0" && desc == "(ZZZZ)I") return MW_BINDING_NET_SOCKET0;
    } else if (owner == "Lsun/nio/ch/UnixDomainSockets;") {
        if (name == "connect0" && desc == "(Ljava/io/FileDescriptor;[B)I") return MW_BINDING_UNIX_DOMAIN_CONNECT0;
        if (name == "bind0" && desc == "(Ljava/io/FileDescriptor;[B)V") return MW_BINDING_UNIX_DOMAIN_BIND0;
        if (name == "socket0" && desc == "()I") return MW_BINDING_UNIX_DOMAIN_SOCKET0;
    } else if (owner == "Ljava/lang/ProcessImpl;") {
        if (name == "forkAndExec" && desc == "(I[B[B[BI[BI[B[IZ)I") return MW_BINDING_FORK_AND_EXEC;
    } else if (owner == "Ljava/io/FileInputStream;") {
        if (name == "open0" && desc == "(Ljava/lang/String;)V") return MW_BINDING_FIS_OPEN0;
    } else if (owner == "Ljava/io/FileOutputStream;") {
        if (name == "open0" && desc == "(Ljava/lang/String;Z)V") return MW_BINDING_FOS_OPEN0;
    } else if (owner == "Ljava/io/RandomAccessFile;") {
        if (name == "open0" && desc == "(Ljava/lang/String;I)V") return MW_BINDING_RAF_OPEN0;
        if (name == "setLength0" && desc == "(J)V") return MW_BINDING_RAF_SET_LENGTH0;
    } else if (owner == "Ljava/io/UnixFileSystem;") {
        if (name == "createFileExclusively0" && desc == "(Ljava/lang/String;)Z") return MW_BINDING_UFS_CREATE_FILE_EXCLUSIVELY0;
        if (name == "delete0" && desc == "(Ljava/io/File;)Z") return MW_BINDING_UFS_DELETE0;
        if (name == "createDirectory0" && desc == "(Ljava/io/File;)Z") return MW_BINDING_UFS_CREATE_DIRECTORY0;
        if (name == "rename0" && desc == "(Ljava/io/File;Ljava/io/File;)Z") return MW_BINDING_UFS_RENAME0;
        if (name == "setPermission0" && desc == "(Ljava/io/File;IZZ)Z") return MW_BINDING_UFS_SET_PERMISSION0;
        if (name == "setLastModifiedTime0" && desc == "(Ljava/io/File;J)Z") return MW_BINDING_UFS_SET_LAST_MODIFIED_TIME0;
        if (name == "setReadOnly0" && desc == "(Ljava/io/File;)Z") return MW_BINDING_UFS_SET_READ_ONLY0;
    }
    return 0u;
}

template <typename Fn>
void store_and_replace(std::atomic<Fn>& slot, Fn wrapper, void* address, void** new_address_ptr) noexcept {
    void* wrapper_addr = reinterpret_cast<void*>(wrapper);
    if (address != wrapper_addr) {
        slot.store(reinterpret_cast<Fn>(address), std::memory_order_release);
        *new_address_ptr = wrapper_addr;
    }
}

void install_wrapper(uint32_t binding_kind, void* address, void** new_address_ptr) noexcept {
    switch (binding_kind) {
        case MW_BINDING_OPEN0: store_and_replace(g_orig_open0, &wrap_open0, address, new_address_ptr); break;
        case MW_BINDING_OPENAT0: store_and_replace(g_orig_openat0, &wrap_openat0, address, new_address_ptr); break;
        case MW_BINDING_UNLINK0: store_and_replace(g_orig_unlink0, &wrap_unlink0, address, new_address_ptr); break;
        case MW_BINDING_UNLINKAT0: store_and_replace(g_orig_unlinkat0, &wrap_unlinkat0, address, new_address_ptr); break;
        case MW_BINDING_MKDIR0: store_and_replace(g_orig_mkdir0, &wrap_mkdir0, address, new_address_ptr); break;
        case MW_BINDING_RMDIR0: store_and_replace(g_orig_rmdir0, &wrap_rmdir0, address, new_address_ptr); break;
        case MW_BINDING_RENAME0: store_and_replace(g_orig_rename0, &wrap_rename0, address, new_address_ptr); break;
        case MW_BINDING_RENAMEAT0: store_and_replace(g_orig_renameat0, &wrap_renameat0, address, new_address_ptr); break;
        case MW_BINDING_CHMOD0: store_and_replace(g_orig_chmod0, &wrap_chmod0, address, new_address_ptr); break;
        case MW_BINDING_CONNECT0: store_and_replace(g_orig_connect0, &wrap_connect0, address, new_address_ptr); break;
        case MW_BINDING_BIND0: store_and_replace(g_orig_bind0, &wrap_bind0, address, new_address_ptr); break;
        case MW_BINDING_FORK_AND_EXEC: store_and_replace(g_orig_fork_and_exec, &wrap_fork_and_exec, address, new_address_ptr); break;
        case MW_BINDING_FIS_OPEN0: store_and_replace(g_orig_fis_open0, &wrap_fis_open0, address, new_address_ptr); break;
        case MW_BINDING_FOS_OPEN0: store_and_replace(g_orig_fos_open0, &wrap_fos_open0, address, new_address_ptr); break;
        case MW_BINDING_RAF_OPEN0: store_and_replace(g_orig_raf_open0, &wrap_raf_open0, address, new_address_ptr); break;
        case MW_BINDING_UNIX_DOMAIN_CONNECT0: store_and_replace(g_orig_unix_domain_connect0, &wrap_unix_domain_connect0, address, new_address_ptr); break;
        case MW_BINDING_UNIX_DOMAIN_BIND0: store_and_replace(g_orig_unix_domain_bind0, &wrap_unix_domain_bind0, address, new_address_ptr); break;
        case MW_BINDING_LINK0: store_and_replace(g_orig_link0, &wrap_link0, address, new_address_ptr); break;
        case MW_BINDING_SYMLINK0: store_and_replace(g_orig_symlink0, &wrap_symlink0, address, new_address_ptr); break;
        case MW_BINDING_CHOWN0: store_and_replace(g_orig_chown0, &wrap_chown0, address, new_address_ptr); break;
        case MW_BINDING_LCHOWN0: store_and_replace(g_orig_lchown0, &wrap_lchown0, address, new_address_ptr); break;
        case MW_BINDING_FCHOWN0: store_and_replace(g_orig_fchown0, &wrap_fchown0, address, new_address_ptr); break;
        case MW_BINDING_FCHMOD0: store_and_replace(g_orig_fchmod0, &wrap_fchmod0, address, new_address_ptr); break;
        case MW_BINDING_FCHMODAT0: store_and_replace(g_orig_fchmodat0, &wrap_fchmodat0, address, new_address_ptr); break;
        case MW_BINDING_FUTIMENS0: store_and_replace(g_orig_futimens0, &wrap_futimens0, address, new_address_ptr); break;
        case MW_BINDING_UTIMENSAT0: store_and_replace(g_orig_utimensat0, &wrap_utimensat0, address, new_address_ptr); break;
        case MW_BINDING_TRUNCATE0: store_and_replace(g_orig_truncate0, &wrap_truncate0, address, new_address_ptr); break;
        case MW_BINDING_NET_SOCKET0: store_and_replace(g_orig_net_socket0, &wrap_net_socket0, address, new_address_ptr); break;
        case MW_BINDING_UNIX_DOMAIN_SOCKET0: store_and_replace(g_orig_unix_domain_socket0, &wrap_unix_domain_socket0, address, new_address_ptr); break;
        case MW_BINDING_RAF_SET_LENGTH0: store_and_replace(g_orig_raf_set_length0, &wrap_raf_set_length0, address, new_address_ptr); break;
        case MW_BINDING_UFS_CREATE_FILE_EXCLUSIVELY0: store_and_replace(g_orig_ufs_create_file_exclusively0, &wrap_ufs_create_file_exclusively0, address, new_address_ptr); break;
        case MW_BINDING_UFS_DELETE0: store_and_replace(g_orig_ufs_delete0, &wrap_ufs_delete0, address, new_address_ptr); break;
        case MW_BINDING_UFS_CREATE_DIRECTORY0: store_and_replace(g_orig_ufs_create_directory0, &wrap_ufs_create_directory0, address, new_address_ptr); break;
        case MW_BINDING_UFS_RENAME0: store_and_replace(g_orig_ufs_rename0, &wrap_ufs_rename0, address, new_address_ptr); break;
        case MW_BINDING_UFS_SET_PERMISSION0: store_and_replace(g_orig_ufs_set_permission0, &wrap_ufs_set_permission0, address, new_address_ptr); break;
        case MW_BINDING_UFS_SET_LAST_MODIFIED_TIME0: store_and_replace(g_orig_ufs_set_last_modified_time0, &wrap_ufs_set_last_modified_time0, address, new_address_ptr); break;
        case MW_BINDING_UFS_SET_READ_ONLY0: store_and_replace(g_orig_ufs_set_read_only0, &wrap_ufs_set_read_only0, address, new_address_ptr); break;
        default: break;
    }
}

bool dli_fname_matches_binding(const char* dli_fname, uint32_t binding_kind) noexcept {
    if (dli_fname == nullptr) return false;
    const std::string_view full(dli_fname);
    const std::size_t slash = full.rfind('/');
    const std::string_view base = (slash == std::string_view::npos) ? full : full.substr(slash + 1u);
    switch (binding_kind) {
        case MW_BINDING_FORK_AND_EXEC:
        case MW_BINDING_FIS_OPEN0:
        case MW_BINDING_FOS_OPEN0:
        case MW_BINDING_RAF_OPEN0:
        case MW_BINDING_RAF_SET_LENGTH0:
        case MW_BINDING_UFS_CREATE_FILE_EXCLUSIVELY0:
        case MW_BINDING_UFS_DELETE0:
        case MW_BINDING_UFS_CREATE_DIRECTORY0:
        case MW_BINDING_UFS_RENAME0:
        case MW_BINDING_UFS_SET_PERMISSION0:
        case MW_BINDING_UFS_SET_LAST_MODIFIED_TIME0:
        case MW_BINDING_UFS_SET_READ_ONLY0:
            return base == "libjava.so";
        case MW_BINDING_UNKNOWN:
            return false;
        default:
            return base == "libnio.so";
    }
}

void JNICALL on_native_method_bind(
    jvmtiEnv* jvmti,
    JNIEnv* env,
    jthread /*thread*/,
    jmethodID method,
    void* address,
    void** new_address_ptr) {
    StateRef state = acquire_state();
    if (!state ||
        state->shutting_down.load(std::memory_order_acquire) ||
        address == nullptr ||
        new_address_ptr == nullptr) {
        return;
    }

    JvmtiInFlightGuard in_flight(*state);

    if (env == nullptr) {
        jvmtiPhase phase{};
        if (jvmti->GetPhase(&phase) != JVMTI_ERROR_NONE ||
            (phase != JVMTI_PHASE_PRIMORDIAL && phase != JVMTI_PHASE_START)) {
            return;
        }
        Dl_info dl_info{};
        if (dladdr(address, &dl_info) == 0 ||
            dl_info.dli_sname == nullptr ||
            dl_info.dli_saddr != address) {
            return;
        }
        const uint32_t binding_kind = binding_for_jdk_symbol(dl_info.dli_sname);
        if (binding_kind != 0u && dli_fname_matches_binding(dl_info.dli_fname, binding_kind)) {
            install_wrapper(binding_kind, address, new_address_ptr);
        }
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
    env->DeleteLocalRef(declaring_class);

    if (!state->shutting_down.load(std::memory_order_acquire) &&
        sig_err == JVMTI_ERROR_NONE && name_err == JVMTI_ERROR_NONE &&
        class_sig != nullptr && method_name != nullptr && method_desc != nullptr) {
        const uint32_t binding_kind = classify_binding(class_sig, method_name, method_desc);
        if (binding_kind != 0u) {
            install_wrapper(binding_kind, address, new_address_ptr);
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
    StateRef state = acquire_state();
    if (!state || state->shutting_down.load(std::memory_order_acquire)) {
        return;
    }
    JvmtiInFlightGuard in_flight(*state);
    if (class_being_redefined != nullptr) {
        (void)state->table.bump_symbol_generation();
        state->table.invalidate_symbol_generation();
    }
}

void JNICALL on_thread_end(jvmtiEnv* /*jvmti*/, JNIEnv* /*env*/, jthread /*thread*/) {
    StateRef state = acquire_state();
    if (!state || state->shutting_down.load(std::memory_order_acquire)) {
        return;
    }
    JvmtiInFlightGuard in_flight(*state);
    const uint32_t hint = g_slot_hint;
    g_slot_hint = kMaxSlots;
    if (g_thread_exit_key_ready.load(std::memory_order_acquire)) {
        (void)pthread_setspecific(g_thread_exit_key, nullptr);
    }
    state->table.release_slot(current_tid(), hint);
}

void JNICALL on_vm_init(jvmtiEnv* /*jvmti*/, JNIEnv* env, jthread /*thread*/) {
    StateRef state = acquire_state();
    if (!state || state->shutting_down.load(std::memory_order_acquire) || env == nullptr) {
        return;
    }
    JvmtiInFlightGuard in_flight(*state);

    // Fail-closed JDK 21+ JNI check required for env->IsVirtualThread (ADR-003).
    if (env->GetVersion() < JNI_VERSION_21) {
        env->FatalError("mazewall-stack-slot: JNI_VERSION_21+ required for IsVirtualThread (fail-closed)");
        return;
    }

    if (state->shm_header != nullptr) {
        // ABI v4: publish generation and release-store ready=1 so supervisor begins reading.
        state->shm_header->generation = state->table.current_symbol_generation();
        state->shm_header->ready.store(1u, std::memory_order_release);
    } else {
        // ABI v3: atomically write bootstrap descriptor file (RENAME_NOREPLACE, mode 0600).
        const mw_stack_slot_bootstrap_v1 bootstrap =
            state->table.make_bootstrap(static_cast<uint32_t>(::getpid()));
        std::string err;
        if (!write_bootstrap_file(state->bootstrap_path, bootstrap, &err)) {
            const std::string msg = "mazewall-stack-slot: failed to write bootstrap file: " + err;
            env->FatalError(msg.c_str());
            return;
        }
    }

    state->vm_initialized.store(true, std::memory_order_release);
}

void JNICALL on_vm_death(jvmtiEnv* jvmti, JNIEnv* /*env*/) {
    g_accepting.store(false, std::memory_order_release);

    StateRef state;
    pthread_mutex_lock(&g_state_mutex);
    if (g_state != nullptr) {
        g_state->retain();
        state = StateRef(g_state);
    }
    pthread_mutex_unlock(&g_state_mutex);

    if (!state) {
        return;
    }

    state->shutting_down.store(true, std::memory_order_release);
    state->table.clear_tids_dir();

    if (jvmti != nullptr) {
        for (const jvmtiEvent ev : kRegisteredEvents) {
            (void)jvmti->SetEventNotificationMode(JVMTI_DISABLE, ev, nullptr);
        }
        jvmtiEventCallbacks empty{};
        (void)jvmti->SetEventCallbacks(&empty, static_cast<jint>(sizeof(empty)));
    }

    // Bounded wait (<= 500 ms) with 1 ms nanosleep backoff for in-flight JVMTI callbacks/captures to drain.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    const struct timespec backoff{0, 1'000'000L};
    while (state->jvmti_in_flight.load(std::memory_order_acquire) != 0u &&
           std::chrono::steady_clock::now() < deadline) {
        (void)::nanosleep(&backoff, nullptr);
    }
}

void rollback_agent_load(jvmtiEnv* jvmti, AgentState* state, std::size_t enabled_count) noexcept {
    g_accepting.store(false, std::memory_order_release);
    if (state != nullptr) {
        state->shutting_down.store(true, std::memory_order_release);
    state->table.clear_tids_dir();
    }

    if (jvmti != nullptr) {
        for (std::size_t i = enabled_count; i > 0u; --i) {
            (void)jvmti->SetEventNotificationMode(JVMTI_DISABLE, kRegisteredEvents[i - 1u], nullptr);
        }
        jvmtiEventCallbacks empty{};
        (void)jvmti->SetEventCallbacks(&empty, static_cast<jint>(sizeof(empty)));
        (void)jvmti->DisposeEnvironment();
    }

    pthread_mutex_lock(&g_state_mutex);
    if (g_state == state) {
        g_state = nullptr;
    }
    pthread_mutex_unlock(&g_state_mutex);

    if (state != nullptr) {
        state->release();
    }
    delete_thread_exit_key();
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm, char* options, void* /*reserved*/) {
    if (vm == nullptr) {
        std::fprintf(stderr, "mazewall-stack-slot: null JavaVM\n");
        return JNI_ERR;
    }

    AgentOptions parsed_options;
    if (!parse_agent_options(options, parsed_options)) {
        return JNI_ERR;
    }

    pthread_mutex_lock(&g_state_mutex);
    const bool already_loaded = (g_state != nullptr);
    pthread_mutex_unlock(&g_state_mutex);
    if (already_loaded) {
        if (parsed_options.mode == AgentOptions::Mode::ShmFdV4 && parsed_options.shm_fd >= 0) {
            ::close(parsed_options.shm_fd);
        }
        std::fprintf(stderr, "mazewall-stack-slot: duplicate Agent_OnLoad rejected\n");
        return JNI_ERR;
    }

    if (!g_thread_exit_key_ready.load(std::memory_order_acquire)) {
        if (pthread_key_create(&g_thread_exit_key, &on_pthread_exit) != 0) {
            if (parsed_options.mode == AgentOptions::Mode::ShmFdV4 && parsed_options.shm_fd >= 0) {
                ::close(parsed_options.shm_fd);
            }
            std::fprintf(stderr, "mazewall-stack-slot: failed to create pthread exit key\n");
            return JNI_ERR;
        }
        g_thread_exit_key_ready.store(true, std::memory_order_release);
    }

    jvmtiEnv* jvmti = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&jvmti), JVMTI_VERSION_1_2) != JNI_OK || jvmti == nullptr) {
        if (parsed_options.mode == AgentOptions::Mode::ShmFdV4 && parsed_options.shm_fd >= 0) {
            ::close(parsed_options.shm_fd);
        }
        std::fprintf(stderr, "mazewall-stack-slot: unable to obtain JVMTI environment\n");
        delete_thread_exit_key();
        return JNI_ERR;
    }

    jvmtiCapabilities caps{};
    caps.can_generate_native_method_bind_events = 1;
    caps.can_generate_all_class_hook_events = 1;
    // Required by JVMTI so ClassFileLoadHook receives RetransformClasses events
    // triggered by other agents (setting class_being_redefined != nullptr).
    caps.can_retransform_classes = 1;
    caps.can_support_virtual_threads = 1;
    if (jvmti->AddCapabilities(&caps) != JVMTI_ERROR_NONE) {
        if (parsed_options.mode == AgentOptions::Mode::ShmFdV4 && parsed_options.shm_fd >= 0) {
            ::close(parsed_options.shm_fd);
        }
        std::fprintf(stderr, "mazewall-stack-slot: failed to add required JVMTI capabilities\n");
        (void)jvmti->DisposeEnvironment();
        delete_thread_exit_key();
        return JNI_ERR;
    }

    AgentState* state = nullptr;
    if (parsed_options.mode == AgentOptions::Mode::ShmFdV4) {
        void* shm_mapping = nullptr;
        mw_stack_shm_header_v4* shm_header = nullptr;
        ExternalShmBacking backing{};
        std::string shm_err;
        if (!validate_and_map_shm_fd(parsed_options.shm_fd, &shm_mapping, &shm_header, &backing, shm_err)) {
            std::fprintf(stderr, "mazewall-stack-slot: shm_fd setup failed: %s\n", shm_err.c_str());
            (void)jvmti->DisposeEnvironment();
            delete_thread_exit_key();
            return JNI_ERR;
        }
        state = new (std::nothrow) AgentState(shm_mapping, kShmTotalBytesV4, shm_header, backing);
        if (state == nullptr) {
            ::munmap(shm_mapping, kShmTotalBytesV4);
        }
    } else {
        state = new (std::nothrow) AgentState();
    }
    if (state == nullptr || !state->table.is_valid()) {
        std::fprintf(stderr, "mazewall-stack-slot: out of memory allocating AgentState or slot mapping\n");
        if (state != nullptr) {
            state->release();
        }
        (void)jvmti->DisposeEnvironment();
        delete_thread_exit_key();
        return JNI_ERR;
    }
    state->vm = vm;
    state->jvmti = jvmti;
    state->bootstrap_path = std::move(parsed_options.bootstrap_path);

    pthread_mutex_lock(&g_state_mutex);
    if (g_state != nullptr) {
        pthread_mutex_unlock(&g_state_mutex);
        std::fprintf(stderr, "mazewall-stack-slot: duplicate Agent_OnLoad race rejected\n");
        (void)jvmti->DisposeEnvironment();
        state->release();
        delete_thread_exit_key();
        return JNI_ERR;
    }
    g_state = state;
    g_accepting.store(true, std::memory_order_release);
    pthread_mutex_unlock(&g_state_mutex);

    jvmtiEventCallbacks callbacks{};
    callbacks.VMInit = &on_vm_init;
    callbacks.VMDeath = &on_vm_death;
    callbacks.ThreadEnd = &on_thread_end;
    callbacks.NativeMethodBind = &on_native_method_bind;
    callbacks.ClassFileLoadHook = &on_class_file_load_hook;
    if (jvmti->SetEventCallbacks(&callbacks, static_cast<jint>(sizeof(callbacks))) != JVMTI_ERROR_NONE) {
        std::fprintf(stderr, "mazewall-stack-slot: failed to register JVMTI callbacks\n");
        rollback_agent_load(jvmti, state, 0u);
        return JNI_ERR;
    }

    constexpr std::size_t kEventCount = sizeof(kRegisteredEvents) / sizeof(kRegisteredEvents[0]);
    for (std::size_t i = 0u; i < kEventCount; ++i) {
        const jvmtiEvent ev = kRegisteredEvents[i];
        if (jvmti->SetEventNotificationMode(JVMTI_ENABLE, ev, nullptr) != JVMTI_ERROR_NONE) {
            std::fprintf(stderr, "mazewall-stack-slot: failed to enable JVMTI event %d\n", static_cast<int>(ev));
            rollback_agent_load(jvmti, state, i);
            return JNI_ERR;
        }
    }

    return JNI_OK;
}

extern "C" JNIEXPORT void JNICALL Agent_OnUnload(JavaVM* /*vm*/) {
    g_accepting.store(false, std::memory_order_release);

    pthread_mutex_lock(&g_state_mutex);
    AgentState* owned = std::exchange(g_state, nullptr);
    pthread_mutex_unlock(&g_state_mutex);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    const struct timespec backoff{0, 1'000'000L};
    bool drained = true;

    if (owned != nullptr) {
        owned->shutting_down.store(true, std::memory_order_release);
        while ((owned->jvmti_in_flight.load(std::memory_order_acquire) != 0u ||
                g_in_flight_callbacks.load(std::memory_order_acquire) != 0u) &&
               std::chrono::steady_clock::now() < deadline) {
            (void)::nanosleep(&backoff, nullptr);
        }
        drained = (owned->jvmti_in_flight.load(std::memory_order_acquire) == 0u &&
                   g_in_flight_callbacks.load(std::memory_order_acquire) == 0u);
        owned->table.clear_tids_dir();
        owned->release();
    } else {
        while (g_in_flight_callbacks.load(std::memory_order_acquire) != 0u &&
               std::chrono::steady_clock::now() < deadline) {
            (void)::nanosleep(&backoff, nullptr);
        }
        drained = (g_in_flight_callbacks.load(std::memory_order_acquire) == 0u);
    }

    if (drained) {
        delete_thread_exit_key();
    }
}
