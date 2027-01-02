#include "../src/live_stack_agent.cpp"
#include "../src/live_stack_jni.cpp"
#include "live_stack_context_abi.h"

#include <cassert>
#include <dlfcn.h>
#include <elf.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unordered_map>
#include <vector>

namespace {

int original_calls = 0;
bool pending_exception = false;
jboolean JNICALL exception_check(JNIEnv*) { errno = EDOM; return pending_exception ? JNI_TRUE : JNI_FALSE; }
jint JNICALL scalar_original(JNIEnv*, jclass, jlong, jint, jint) {
    ++original_calls;
    errno = EACCES;
    return 73;
}

void isolated(const auto& test) {
    const auto pid = fork();
    assert(pid >= 0);
    if (pid == 0) { test(); _exit(0); }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void unready() {
    mw_live_info_v1 info{};
    assert(mazewall_live_info_v1(&info, sizeof(info)) == MW_LIVE_UNSUPPORTED);
    assert(info.process_cookie == 0 && info.tgid == 0 && info.binding_mask == 0);
}

void options() {
    LiveOnlyOptions parsed;
    assert(parse_live_only_options("live-stack=only", parsed));
    assert(!parsed.explicit_live_dir && parsed.live_dir == "/etc/mazewall/live");
    assert(parse_live_only_options("live-stack=only,live-dir=/opt/mazewall/live", parsed));
    assert(parsed.explicit_live_dir && parsed.live_dir == "/opt/mazewall/live");
    assert(parse_live_only_options("live-stack=only,live-dir=/tmp/app_1.2+test/live", parsed));
    assert(parsed.explicit_live_dir && parsed.live_dir == "/tmp/app_1.2+test/live");
    for (const auto* rejected : {
            static_cast<const char*>(nullptr),
            "",
            "live-stack=shared",
            "live-stack=unknown",
            "live-stack=only,live-stack=only",
            "benchmark-phases",
            "live-stack=only,benchmark-phases",
            "definitions=/tmp/x,live-stack=only",
            "capture-profile=jdk25-unix-openat0",
            "live-stack=only,live-dir=",
            "live-stack=only,live-dir=/",
            "live-stack=only,live-dir=/opt/live/",
            "live-stack=only,live-dir=relative/live",
            "live-stack=only,live-dir=/opt//live",
            "live-stack=only,live-dir=/opt/../etc",
            "live-stack=only,live-dir=/opt/./live",
            "live-stack=only,live-dir=/opt/live,live-dir=/other",
            "live-stack=only,live-dir=/opt/live,benchmark-phases",
            "live-stack=only,live-dir=/opt/bad space",
            "live-dir=/opt/live"}) {
        assert(!parse_live_only_options(rejected, parsed));
    }
    unready();
}

std::vector<int> calls;
int failure = 0;
int missing = 0;
jvmtiEnv* provided_env = nullptr;

jint JNICALL get_env(JavaVM*, void** out, jint version) {
    assert(version == JVMTI_VERSION_1_2);
    *out = provided_env;
    return JNI_OK;
}

jvmtiError JNICALL add(jvmtiEnv*, const jvmtiCapabilities* caps) {
    calls.push_back(1);
    assert(caps->can_generate_native_method_bind_events && caps->can_tag_objects &&
           caps->can_support_virtual_threads && caps->can_generate_all_class_hook_events &&
           caps->can_retransform_classes && caps->can_generate_method_entry_events);
    return failure == 1 ? JVMTI_ERROR_INTERNAL : JVMTI_ERROR_NONE;
}

jvmtiError JNICALL get(jvmtiEnv*, jvmtiCapabilities* caps) {
    calls.push_back(2);
    *caps = {};
    caps->can_generate_native_method_bind_events = missing != 1;
    caps->can_tag_objects = missing != 2;
    caps->can_support_virtual_threads = missing != 3;
    caps->can_generate_all_class_hook_events = missing != 4;
    caps->can_retransform_classes = missing != 5;
    caps->can_generate_method_entry_events = missing != 6;
    return failure == 2 ? JVMTI_ERROR_INTERNAL : JVMTI_ERROR_NONE;
}

jvmtiError JNICALL callbacks(jvmtiEnv*, const jvmtiEventCallbacks* value, jint) {
    calls.push_back(3);
    assert(value->NativeMethodBind && value->ClassFileLoadHook && value->VMInit &&
           value->MethodEntry && value->ThreadEnd && value->VMDeath);
    assert(!value->ClassPrepare && !value->VirtualThreadEnd);
    return failure == 3 ? JVMTI_ERROR_INTERNAL : JVMTI_ERROR_NONE;
}

jvmtiError JNICALL enable(jvmtiEnv*, jvmtiEventMode mode, jvmtiEvent event, jthread thread, ...) {
    assert(mode == JVMTI_ENABLE && thread == nullptr && event != JVMTI_EVENT_METHOD_ENTRY);
    calls.push_back(static_cast<int>(event));
    return failure == static_cast<int>(event) ? JVMTI_ERROR_INTERNAL : JVMTI_ERROR_NONE;
}

void startup() {
    jvmtiInterface_1_ table{};
    table.AddCapabilities = add;
    table.GetCapabilities = get;
    table.SetEventCallbacks = callbacks;
    table.SetEventNotificationMode = enable;
    jvmtiEnv env{&table};
    JNIInvokeInterface_ vm_table{};
    vm_table.GetEnv = get_env;
    JavaVM vm{&vm_table};
    provided_env = &env;
    const std::vector<int> expected{
        1, 2, 3,
        JVMTI_EVENT_VM_INIT,
        JVMTI_EVENT_CLASS_FILE_LOAD_HOOK,
        JVMTI_EVENT_NATIVE_METHOD_BIND,
        JVMTI_EVENT_THREAD_END,
        JVMTI_EVENT_VM_DEATH,
    };
    isolated([&] {
        assert(Agent_OnLoad(&vm, const_cast<char*>("live-stack=shared"), nullptr) == JNI_ERR);
        assert(!live_hooks_ready.load() && calls.empty());
    });
    for (int absent = 0; absent <= 6; ++absent) {
        for (int fail : {0, 1, 2, 3, static_cast<int>(JVMTI_EVENT_VM_INIT),
                static_cast<int>(JVMTI_EVENT_CLASS_FILE_LOAD_HOOK), static_cast<int>(JVMTI_EVENT_NATIVE_METHOD_BIND),
                static_cast<int>(JVMTI_EVENT_THREAD_END), static_cast<int>(JVMTI_EVENT_VM_DEATH)}) {
            isolated([&] {
                failure = fail;
                missing = absent;
                // Production builds without MAZEWALL_LIVE_JNI_TEST fail closed on CaptureDisposition::Absent.
                assert(Agent_OnLoad(&vm, const_cast<char*>("live-stack=only"), nullptr) == JNI_ERR);
                assert(!live_hooks_ready.load() && calls.empty());
                unready();
            });
        }
    }
}

struct MockBindSpec {
    const char* owner;
    const char* name;
    const char* descriptor;
};

const MockBindSpec* active_mock_bind = nullptr;

jvmtiError JNICALL mock_get_method_name(jvmtiEnv*, jmethodID, char** name_ptr, char** sig_ptr, char** generic_ptr) {
    assert(active_mock_bind != nullptr);
    if (name_ptr != nullptr) *name_ptr = const_cast<char*>(active_mock_bind->name);
    if (sig_ptr != nullptr) *sig_ptr = const_cast<char*>(active_mock_bind->descriptor);
    if (generic_ptr != nullptr) *generic_ptr = nullptr;
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL mock_get_declaring_class(jvmtiEnv*, jmethodID, jclass* declaring_class_ptr) {
    *declaring_class_ptr = reinterpret_cast<jclass>(0x1234);
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL mock_get_class_signature(jvmtiEnv*, jclass, char** sig_ptr, char** generic_ptr) {
    assert(active_mock_bind != nullptr);
    if (sig_ptr != nullptr) *sig_ptr = const_cast<char*>(active_mock_bind->owner);
    if (generic_ptr != nullptr) *generic_ptr = nullptr;
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL mock_deallocate(jvmtiEnv*, unsigned char*) { return JVMTI_ERROR_NONE; }
bool mock_admit_boot_base = true;
jclass mock_owner_class = reinterpret_cast<jclass>(0x1234);
jclass mock_object_class = reinterpret_cast<jclass>(0x2345);
jobject mock_base_module = reinterpret_cast<jobject>(0x3456);
jvmtiError JNICALL mock_get_class_loader(jvmtiEnv*, jclass, jobject* classloader_ptr) {
    if (!mock_admit_boot_base) {
        *classloader_ptr = nullptr;
        return JVMTI_ERROR_INTERNAL;
    }
    *classloader_ptr = nullptr;
    return JVMTI_ERROR_NONE;
}
jclass JNICALL mock_find_class(JNIEnv*, const char* name) {
    return std::strcmp(name, "java/lang/Object") == 0 ? mock_object_class : nullptr;
}
jobject JNICALL mock_get_module(JNIEnv*, jclass clazz) {
    return (clazz == mock_owner_class || clazz == mock_object_class) ? mock_base_module : nullptr;
}
jboolean JNICALL mock_is_same_object(JNIEnv*, jobject a, jobject b) {
    return a == b ? JNI_TRUE : JNI_FALSE;
}
int mock_fatal_calls = 0;
void JNICALL mock_fatal_error(JNIEnv*, const char*) {
    ++mock_fatal_calls;
}
jobject JNICALL mock_new_global_ref(JNIEnv*, jobject obj) { return obj; }
void JNICALL mock_delete_global_ref(JNIEnv*, jobject) {}
void JNICALL delete_local(JNIEnv*, jobject) {}

void* invoke_mock_bind(
    jvmtiEnv* jvmti,
    JNIEnv* env,
    const MockBindSpec& spec,
    void* sentinel,
    void* original = reinterpret_cast<void*>(0x4321)) {
    active_mock_bind = &spec;
    void* new_address = sentinel;
    on_native_method_bind(jvmti, env, nullptr, reinterpret_cast<jmethodID>(0x5678), original, &new_address);
    active_mock_bind = nullptr;
    return new_address;
}

void bind_exclusion() {
    static const MockBindSpec unix_open0{"Lsun/nio/fs/UnixNativeDispatcher;", "open0", "(JII)I"};
    static const MockBindSpec unix_openat0{"Lsun/nio/fs/UnixNativeDispatcher;", "openat0", "(IJII)I"};
    static const MockBindSpec lookalike_openat0{"Lsun/nio/fs/UnixNativeDispatcher;", "openat0", "(III)I"};
    static const MockBindSpec excluded[] = {
        {"Lsun/nio/fs/UnixNativeDispatcher;", "close0", "(I)V"},
        {"Lsun/nio/fs/UnixNativeDispatcher;", "unlink0", "(J)V"},
        {"Lsun/nio/ch/UnixFileDispatcherImpl;", "read0", "(Ljava/io/FileDescriptor;JI)I"},
        {"Lsun/nio/ch/UnixFileDispatcherImpl;", "write0", "(Ljava/io/FileDescriptor;JI)I"},
        {"Lsun/nio/ch/UnixFileDispatcherImpl;", "closeIntFD", "(I)V"},
        {"Lsun/nio/ch/SocketDispatcher;", "read0", "(Ljava/io/FileDescriptor;JI)I"},
        {"Lsun/nio/ch/SocketDispatcher;", "write0", "(Ljava/io/FileDescriptor;JI)I"},
        {"Lsun/nio/ch/Net;", "socket0", "(ZZZZ)I"},
        {"Lsun/nio/ch/Net;", "connect0", "(ZLjava/io/FileDescriptor;Ljava/net/InetAddress;I)I"},
        {"Lsun/nio/ch/Net;", "accept", "(Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;[Ljava/net/InetSocketAddress;)I"},
        lookalike_openat0,
    };
    JNINativeInterface_ jni_table{};
    jni_table.ExceptionCheck = exception_check;
    jni_table.DeleteLocalRef = delete_local;
    jni_table.FindClass = mock_find_class;
    jni_table.GetModule = mock_get_module;
    jni_table.IsSameObject = mock_is_same_object;
    jni_table.NewGlobalRef = mock_new_global_ref;
    jni_table.DeleteGlobalRef = mock_delete_global_ref;
    jni_table.FatalError = mock_fatal_error;
    jvmtiInterface_1_ jvmti_table{};
    jvmti_table.GetMethodName = mock_get_method_name;
    jvmti_table.GetMethodDeclaringClass = mock_get_declaring_class;
    jvmti_table.GetClassSignature = mock_get_class_signature;
    jvmti_table.Deallocate = mock_deallocate;
    jvmti_table.GetClassLoader = mock_get_class_loader;
    JNIEnv env{&jni_table};
    jvmtiEnv jvmti{&jvmti_table};
    void* const sentinel = reinterpret_cast<void*>(0xdeadbeef);
    // Negative: unadmitted bind must leave *new_address untouched.
    mock_admit_boot_base = false;
    assert(invoke_mock_bind(&jvmti, &env, unix_open0, sentinel) == sentinel);
    assert(invoke_mock_bind(&jvmti, &env, unix_openat0, sentinel) == sentinel);
    // Negative: nullptr and self-recursive proxy addresses must leave *new_address untouched.
    mock_admit_boot_base = true;
    assert(invoke_mock_bind(&jvmti, &env, unix_open0, sentinel, nullptr) == sentinel);
    assert(invoke_mock_bind(&jvmti, &env, unix_openat0, sentinel, nullptr) == sentinel);
    assert(invoke_mock_bind(&jvmti, &env, unix_open0, sentinel, reinterpret_cast<void*>(proxy_unix_open0)) == sentinel);
    assert(invoke_mock_bind(&jvmti, &env, unix_openat0, sentinel, reinterpret_cast<void*>(proxy_unix_openat0)) == sentinel);
    // Positive: admitted boot-loader java.base binds redirect to proxies.
    mock_fatal_calls = 0;
    assert(invoke_mock_bind(&jvmti, &env, unix_open0, sentinel) == reinterpret_cast<void*>(proxy_unix_open0));
    assert(invoke_mock_bind(&jvmti, &env, unix_openat0, sentinel) == reinterpret_cast<void*>(proxy_unix_openat0));
    assert(mock_fatal_calls == 0);
    // Negative: duplicate NativeMethodBind overwrite on already-bound open0/openat0 must fail closed via FatalError.
    void* const replacement_addr = reinterpret_cast<void*>(0x8765);
    assert(invoke_mock_bind(&jvmti, &env, unix_open0, sentinel, replacement_addr) == sentinel);
    assert(mock_fatal_calls == 1);
    assert(original_unix_open0.load() == reinterpret_cast<UnixOpen0>(0x4321));
    assert(invoke_mock_bind(&jvmti, &env, unix_openat0, sentinel, replacement_addr) == sentinel);
    assert(mock_fatal_calls == 2);
    assert(original_unix_openat0.load() == reinterpret_cast<UnixOpenAt0>(0x4321));
    for (const auto& spec : excluded) {
        assert(invoke_mock_bind(&jvmti, &env, spec, sentinel) == sentinel);
    }
}

void guard_outcomes() {
    JNINativeInterface_ table{};
    table.ExceptionCheck = exception_check;
    JNIEnv env{&table};
    original_unix_open0.store(scalar_original);
    pending_exception = true;
    errno = EINTR;
    assert(proxy_unix_open0(&env, nullptr, 0, 0, 0) == -1);
    assert(original_calls == 0 && errno == EINTR && pending_exception);
    pending_exception = false;
    errno = EPERM;
    assert(proxy_unix_open0(&env, nullptr, 0, 0, 0) == 73);
    assert(original_calls == 1 && errno == EACCES && !pending_exception);
}

enum class Stimulus {
    Good, Missing, Wrong, Duplicate, Stale, False, DirectC, Callback,
    EntryException, ProbeEntryException, BodyException, ReturnException, PreBodyException, Nested, NestedException,
    Cancel, Replacement, Shutdown, CancelException, ReplacementException, ShutdownException
};
Stimulus stimulus = Stimulus::Good;
int probe_calls = 0, acquisition_calls = 0, body_calls = 0;
mw_live_request_v1 copy_request{};
uint32_t original_status = 99;
uint64_t component_token = 0;
int delegated_errno = 0;
jint component_frame_count = 1;
bool component_capture_failed = false, component_capture_callback = false, component_unknown_tail = false;
bool component_original_exception = false;
int component_original_error = EPERM;
bool component_openat = false;
jthrowable throwable = reinterpret_cast<jthrowable>(0x1234);
jthrowable pending_object = nullptr;

jboolean JNICALL component_exception(JNIEnv*) { errno = EDOM; return pending_object ? JNI_TRUE : JNI_FALSE; }
jboolean JNICALL same_object(JNIEnv*, jobject a, jobject b) { return a == b; }
jvmtiError JNICALL actual_thread(jvmtiEnv*, jthread* thread) { *thread = reinterpret_cast<jthread>(1); return JVMTI_ERROR_NONE; }
jvmtiError JNICALL component_capture(jvmtiEnv*, jthread, jint, jint max, jvmtiFrameInfo* frames, jint* count) {
    assert(max == 129);
    ++acquisition_calls;
    for (jint n = 0; n < component_frame_count; ++n) frames[n] = {reinterpret_cast<jmethodID>(1), -1};
    if (component_unknown_tail) frames[component_frame_count - 1].method = reinterpret_cast<jmethodID>(2);
    *count = component_frame_count;
    if (component_capture_callback) mazewall::live::jni::method_entry(reinterpret_cast<jmethodID>(2));
    return component_capture_failed ? JVMTI_ERROR_INTERNAL : JVMTI_ERROR_NONE;
}

jint JNICALL component_original(JNIEnv*, jclass, jlong path, jint flags, jint mode) {
    ++original_calls;
    delegated_errno = errno;
    mw_live_snapshot_v1 snapshot{};
    original_status = mazewall_live_copy_v1(&copy_request, sizeof(copy_request), &snapshot, sizeof(snapshot));
    if (original_status == MW_LIVE_AVAILABLE) {
        assert(snapshot.frame_count == static_cast<uint32_t>(component_frame_count) && snapshot.frames[0].method_token == component_token);
        assert(snapshot.binding == (component_openat ? 2u : 1u));
        auto exact = copy_request;
        exact.invocation_id = snapshot.invocation_id;
        const mazewall::live::Arguments args{
            component_openat ? mazewall::live::ArgumentKind::Openat0 : mazewall::live::ArgumentKind::Open0,
            static_cast<uint64_t>(path), static_cast<uint32_t>(flags), static_cast<uint32_t>(mode),
            component_openat ? static_cast<uint32_t>(-100) : 0u};
        assert(mazewall::live::match_arguments(exact, snapshot.publication_id, args) == mazewall::live::MatchResult::Match);
    }
    if (component_original_exception) pending_object = throwable;
    errno = component_original_error;
    return 73;
}

jint JNICALL component_original_at(JNIEnv* env, jclass owner, jint dirfd, jlong path, jint flags, jint mode) {
    assert(dirfd == -100);
    return component_original(env, owner, path, flags, mode);
}

jint component_invoke(JNIEnv* env) {
    return component_openat ? proxy_unix_openat0(env, nullptr, -100, -17, -1, -23) : proxy_unix_open0(env, nullptr, -17, -1, -23);
}

jboolean JNICALL component_probe(JNIEnv* env, jclass, jmethodID method, va_list) {
    namespace jni = mazewall::live::jni;
    ++probe_calls;
    assert(method == reinterpret_cast<jmethodID>(1));
    if (stimulus == Stimulus::PreBodyException) { pending_object = throwable; return JNI_FALSE; }
    if (stimulus != Stimulus::Missing && stimulus != Stimulus::DirectC) {
        jni::method_entry(stimulus == Stimulus::Wrong ? reinterpret_cast<jmethodID>(2) : method);
    }
    if (stimulus == Stimulus::Duplicate) jni::method_entry(method);
    if (stimulus == Stimulus::Callback) jni::method_entry(reinterpret_cast<jmethodID>(2));
    if (stimulus == Stimulus::Stale) --jni::guard.acknowledgment;
    if (stimulus == Stimulus::BodyException) pending_object = throwable;
    if (stimulus == Stimulus::ProbeEntryException) { pending_object = throwable; return JNI_FALSE; }
    if (stimulus == Stimulus::Nested || stimulus == Stimulus::NestedException) {
        if (stimulus == Stimulus::NestedException) pending_object = throwable;
        assert(component_invoke(env) == (pending_object ? -1 : 73));
    }
    if (stimulus == Stimulus::Cancel || stimulus == Stimulus::CancelException) {
        auto q = copy_request;
        q.operation = 6;
        q.worker_id = q.task_id = q.code_generation = q.tid = 0;
        mw_live_receipt_v1 receipt{};
        assert(mazewall_live_lifecycle_v1(&q, sizeof(q), &receipt, sizeof(receipt)) == 0);
    }
    if (stimulus == Stimulus::Replacement || stimulus == Stimulus::ReplacementException) mazewall::live::replacement();
    if (stimulus == Stimulus::Shutdown || stimulus == Stimulus::ShutdownException) mazewall::live::shutdown();
    if (stimulus == Stimulus::CancelException || stimulus == Stimulus::ReplacementException || stimulus == Stimulus::ShutdownException) {
        pending_object = throwable;
    }
    ++body_calls;
    const auto result = jni::probe_body(env, nullptr);
    if (stimulus == Stimulus::ReturnException) pending_object = throwable;
    return stimulus == Stimulus::False ? JNI_FALSE : result;
}

bool component_cleanup(void* p) noexcept {
    delete static_cast<mazewall::live::jni::EnrollmentOwner*>(p);
    return true;
}

void component_setup() {
    namespace live = mazewall::live;
    namespace jni = mazewall::live::jni;
    assert(live::initialize({91, 37, static_cast<uint32_t>(getpid()), 3, true, true, true}));
    mw_live_request_v1 q{};
    q.abi_version = 1;
    q.struct_bytes = sizeof(q);
    q.process_cookie = 91;
    q.process_start_ticks = 37;
    q.tgid = getpid();
    q.operation = 1;
    q.worker_capacity = 1;
    const auto call = [&] {
        mw_live_receipt_v1 r{};
        assert(mazewall_live_lifecycle_v1(&q, sizeof(q), &r, sizeof(r)) == 0);
        return r;
    };
    q.installation_id = call().installation_id;
    q.worker_capacity = 0;
    auto* owner = new jni::EnrollmentOwner;
    assert(live::mint_id(component_token).ok());
    owner->methods.emplace(reinterpret_cast<jmethodID>(1), jni::MethodIdentity{component_token, 0, "", "", 0});
    {
        live::Enrollment e(q.installation_id);
        assert(e.commit(owner, component_cleanup, 1, &component_token, 1, q.code_generation).ok());
    }
    q.operation = 2; call();
    live::current_platform_thread();
    q.operation = 3; q.tid = syscall(SYS_gettid); q.worker_id = call().worker_id;
    q.operation = 4; q.task_id = call().task_id; q.operation = 0; copy_request = q;
    jni::published_helper.store(reinterpret_cast<jclass>(1));
    jni::helper_class = reinterpret_cast<jclass>(1);
    jni::helper_methods[0] = reinterpret_cast<jmethodID>(1);
    jni::guard.prepared = true;
}

void open_mode_normalization_case(bool openat, jint flags, jint raw_mode, uint32_t expected_mode, uint32_t rejected_mode) {
    component_setup();
    stimulus = Stimulus::Good;
    component_openat = openat;
    original_calls = probe_calls = body_calls = acquisition_calls = 0;
    original_status = 99;
    pending_object = nullptr;
    static uint32_t s_expected_mode = 0;
    static uint32_t s_rejected_mode = 0;
    static bool s_openat = false;
    s_expected_mode = expected_mode;
    s_rejected_mode = rejected_mode;
    s_openat = openat;
    const auto check_mode_original = [](JNIEnv*, jclass, jlong path, jint f, jint) -> jint {
        ++original_calls;
        mw_live_snapshot_v1 snapshot{};
        original_status = mazewall_live_copy_v1(&copy_request, sizeof(copy_request), &snapshot, sizeof(snapshot));
        assert(original_status == MW_LIVE_AVAILABLE);
        auto exact = copy_request;
        exact.invocation_id = snapshot.invocation_id;
        const mazewall::live::Arguments expected{
            s_openat ? mazewall::live::ArgumentKind::Openat0 : mazewall::live::ArgumentKind::Open0,
            static_cast<uint64_t>(path), static_cast<uint32_t>(f), s_expected_mode,
            s_openat ? static_cast<uint32_t>(-100) : 0u};
        assert(mazewall::live::match_arguments(exact, snapshot.publication_id, expected) == mazewall::live::MatchResult::Match);
        auto wrong = expected;
        wrong.mode_bits = s_rejected_mode;
        assert(mazewall::live::match_arguments(exact, snapshot.publication_id, wrong) == mazewall::live::MatchResult::Unavailable);
        return 73;
    };
    const auto check_mode_openat = [](JNIEnv*, jclass, jint dirfd, jlong path, jint f, jint) -> jint {
        assert(dirfd == -100);
        ++original_calls;
        mw_live_snapshot_v1 snapshot{};
        original_status = mazewall_live_copy_v1(&copy_request, sizeof(copy_request), &snapshot, sizeof(snapshot));
        assert(original_status == MW_LIVE_AVAILABLE);
        auto exact = copy_request;
        exact.invocation_id = snapshot.invocation_id;
        const mazewall::live::Arguments expected{
            mazewall::live::ArgumentKind::Openat0,
            static_cast<uint64_t>(path), static_cast<uint32_t>(f), s_expected_mode, static_cast<uint32_t>(-100)};
        assert(mazewall::live::match_arguments(exact, snapshot.publication_id, expected) == mazewall::live::MatchResult::Match);
        auto wrong = expected;
        wrong.mode_bits = s_rejected_mode;
        assert(mazewall::live::match_arguments(exact, snapshot.publication_id, wrong) == mazewall::live::MatchResult::Unavailable);
        return 73;
    };
    JNINativeInterface_ table{};
    table.ExceptionCheck = component_exception;
    table.IsSameObject = same_object;
    table.CallStaticBooleanMethodV = component_probe;
    table.DeleteLocalRef = delete_local;
    JNIEnv env{&table};
    jvmtiInterface_1_ tooling_table{};
    tooling_table.GetCurrentThread = actual_thread;
    tooling_table.GetStackTrace = component_capture;
    jvmtiEnv tooling{&tooling_table};
    global_jvmti = &tooling;
    original_unix_open0.store(check_mode_original);
    original_unix_openat0.store(check_mode_openat);
    const jint result = openat ? proxy_unix_openat0(&env, nullptr, -100, -17, flags, raw_mode)
                               : proxy_unix_open0(&env, nullptr, -17, flags, raw_mode);
    assert(result == 73 && original_calls == 1 && original_status == MW_LIVE_AVAILABLE);
}

void guard_component_case(Stimulus selected) {
    component_setup();
    stimulus = selected;
    original_calls = probe_calls = body_calls = acquisition_calls = 0;
    original_status = 99;
    pending_object = selected == Stimulus::EntryException ? throwable : nullptr;
    JNINativeInterface_ table{};
    table.ExceptionCheck = component_exception;
    table.IsSameObject = same_object;
    table.CallStaticBooleanMethodV = component_probe;
    table.DeleteLocalRef = delete_local;
    JNIEnv env{&table};
    jvmtiInterface_1_ tooling_table{};
    tooling_table.GetCurrentThread = actual_thread;
    tooling_table.GetStackTrace = component_capture;
    jvmtiEnv tooling{&tooling_table};
    global_jvmti = &tooling;
    original_unix_open0.store(component_original);
    original_unix_openat0.store(component_original_at);
    errno = EINTR;
    const auto result = component_invoke(&env);
    const int result_errno = errno;
    const bool exceptional = selected == Stimulus::EntryException || selected == Stimulus::BodyException ||
        selected == Stimulus::ProbeEntryException || selected == Stimulus::ReturnException ||
        selected == Stimulus::CancelException || selected == Stimulus::ReplacementException || selected == Stimulus::ShutdownException ||
        selected == Stimulus::PreBodyException || selected == Stimulus::NestedException;
    assert(result == (exceptional ? -1 : 73));
    assert(original_calls == (exceptional ? 0 : selected == Stimulus::Nested ? 2 : 1));
    assert(result_errno == (exceptional ? EINTR : EPERM));
    assert(exceptional ? env.IsSameObject(pending_object, throwable) : pending_object == nullptr);
    if (!exceptional) assert(delegated_errno == EINTR);
    assert(probe_calls == (selected == Stimulus::EntryException ? 0 : 1));
    assert(acquisition_calls == (selected == Stimulus::Good ? 1 : 0));
    if (!exceptional) assert((original_status == MW_LIVE_AVAILABLE) == (selected == Stimulus::Good));
    assert(mazewall::live::jni::guard.state == mazewall::live::jni::GuardState::Inactive);
    assert(!mazewall::live::probe_eligible());
}

void capture_component_case(int selected) {
    component_setup();
    original_calls = probe_calls = body_calls = acquisition_calls = 0;
    pending_object = nullptr;
    stimulus = Stimulus::Good;
    component_frame_count = selected == 1 || selected == 3 ? 128 : selected == 2 ? 129 : 1;
    component_unknown_tail = selected == 3;
    component_capture_callback = selected == 4;
    component_capture_failed = selected == 5;
    component_original_exception = selected == 10;
    component_original_error = selected == 11 ? EACCES : selected == 12 ? EINTR : EPERM;
    JNINativeInterface_ table{};
    table.ExceptionCheck = component_exception;
    table.IsSameObject = same_object;
    table.CallStaticBooleanMethodV = component_probe;
    table.DeleteLocalRef = delete_local;
    JNIEnv env{&table};
    jvmtiInterface_1_ tooling_table{};
    tooling_table.GetCurrentThread = actual_thread;
    tooling_table.GetStackTrace = component_capture;
    jvmtiEnv tooling{&tooling_table};
    global_jvmti = &tooling;
    original_unix_open0.store(component_original);
    original_unix_openat0.store(component_original_at);
    if (selected == 9) assert(mazewall::live::test_gate(copy_request.worker_id, true));
    errno = EBUSY;
    assert(component_invoke(&env) == 73);
    const int result_errno = errno;
    if (selected == 9) assert(mazewall::live::test_gate(copy_request.worker_id, false));
    assert(original_calls == 1 && delegated_errno == EBUSY && result_errno == component_original_error);
    assert(acquisition_calls == 1);
    const bool available = selected == 0 || selected == 1 || selected >= 10;
    assert((original_status == MW_LIVE_AVAILABLE) == available);
    if (selected == 2 || selected == 3 || selected == 5) assert(original_status == MW_LIVE_INCOMPLETE);
    if (selected == 10) assert(env.IsSameObject(pending_object, throwable));
    else assert(!pending_object);
    assert(mazewall::live::jni::guard.state == mazewall::live::jni::GuardState::Inactive);
    if (selected == 0) {
        stimulus = Stimulus::Missing;
        errno = EBUSY;
        assert(component_invoke(&env) == 73);
        assert(original_calls == 2 && acquisition_calls == 1 && original_status != MW_LIVE_AVAILABLE);
    }
}

void verify_exports(const char* library_path) {
    void* library = dlopen(library_path, RTLD_NOW | RTLD_LOCAL);
    assert(library != nullptr);
    const std::vector<std::string> required_names{
        "Agent_OnLoad",
        "Agent_OnUnload",
        "mazewall_live_info_v1",
        "mazewall_live_lifecycle_v1",
        "mazewall_live_copy_v1",
        "mazewall_live_match_arguments_v1",
    };
    for (const auto& name : required_names) {
        assert(dlsym(library, name.c_str()) != nullptr);
    }
    assert(dlsym(library, "mazewall_stack_marker") == nullptr);
    assert(dlsym(library, "mazewall_stack_marker_v2") == nullptr);
    assert(dlsym(library, "mazewall_symbolization_replacement_begin") == nullptr);
    assert(dlsym(library, "mazewall_symbolization_replacement_end") == nullptr);
    dlclose(library);

    std::ifstream file(library_path, std::ios::binary);
    const std::vector<unsigned char> bytes{std::istreambuf_iterator<char>(file), {}};
    assert(bytes.size() >= sizeof(Elf64_Ehdr));
    Elf64_Ehdr header{};
    std::memcpy(&header, bytes.data(), sizeof(header));
    assert(std::memcmp(header.e_ident, ELFMAG, SELFMAG) == 0 && header.e_ident[EI_CLASS] == ELFCLASS64);
    assert(header.e_shentsize == sizeof(Elf64_Shdr));
    auto section = [&](unsigned index) {
        const auto offset = header.e_shoff + static_cast<std::size_t>(index) * sizeof(Elf64_Shdr);
        assert(index < header.e_shnum && offset + sizeof(Elf64_Shdr) <= bytes.size());
        Elf64_Shdr value{};
        std::memcpy(&value, bytes.data() + offset, sizeof(value));
        return value;
    };
    std::unordered_map<std::string, bool> required;
    for (const auto& name : required_names) required[name] = false;
    for (unsigned i = 0; i < header.e_shnum; ++i) {
        const auto symbols = section(i);
        if (symbols.sh_type != SHT_DYNSYM) continue;
        const auto strings = section(symbols.sh_link);
        assert(strings.sh_offset + strings.sh_size <= bytes.size());
        assert(symbols.sh_offset + symbols.sh_size <= bytes.size() && symbols.sh_entsize == sizeof(Elf64_Sym));
        for (std::size_t offset = 0; offset < symbols.sh_size; offset += sizeof(Elf64_Sym)) {
            Elf64_Sym symbol{};
            std::memcpy(&symbol, bytes.data() + symbols.sh_offset + offset, sizeof(symbol));
            if (symbol.st_shndx == SHN_UNDEF) continue;
            assert(symbol.st_name < strings.sh_size);
            const auto* name = reinterpret_cast<const char*>(bytes.data() + strings.sh_offset + symbol.st_name);
            assert(std::memchr(name, 0, strings.sh_size - symbol.st_name) != nullptr);
            assert(!std::strstr(name, "mazewall_stack_marker"));
            assert(!std::strstr(name, "mazewall_symbolization_replacement_"));
            assert(!std::strstr(name, "OpenBoundary"));
            assert(!std::strstr(name, "invoke_open_boundary"));
            assert(!std::strstr(name, "mazewall4live"));
            assert(!std::strstr(name, "test_hook"));
            if (std::strncmp(name, "mazewall_", 9) == 0) {
                assert(required.find(name) != required.end());
            }
            if (auto found = required.find(name); found != required.end()) {
                found->second = true;
            }
        }
    }
    for (const auto& [name, present] : required) {
        (void)name;
        assert(present);
    }
}

jvmtiPhase mock_early_phase = JVMTI_PHASE_PRIMORDIAL;
jvmtiError JNICALL mock_get_phase(jvmtiEnv*, jvmtiPhase* phase_ptr) {
    if (!phase_ptr) return JVMTI_ERROR_NULL_POINTER;
    *phase_ptr = mock_early_phase;
    return JVMTI_ERROR_NONE;
}

void early_bind_phase() {
    using mazewall::live::LiveBindingKind;
    assert(mazewall::live::binding_for_jdk_symbol("Java_sun_nio_fs_UnixNativeDispatcher_open0") == mazewall::live::kBindingOpen0);
    assert(mazewall::live::binding_for_jdk_symbol("Java_sun_nio_fs_UnixNativeDispatcher_openat0") == mazewall::live::kBindingOpenat0);
    assert(mazewall::live::binding_for_jdk_symbol("Java_java_io_FileInputStream_open0") == mazewall::live::kBindingFisOpen0);
    assert(mazewall::live::binding_for_jdk_symbol("Java_java_io_FileOutputStream_open0") == mazewall::live::kBindingFosOpen0);
    assert(mazewall::live::binding_for_jdk_symbol("Java_java_io_RandomAccessFile_open0") == mazewall::live::kBindingRafOpen0);
    assert(mazewall::live::binding_for_jdk_symbol("Java_java_io_RandomAccessFile_initIDs") == 0u);
    assert(mazewall::live::binding_kind_for(mazewall::live::kBindingOpen0) == LiveBindingKind::unix_open0);
    assert(mazewall::live::binding_kind_for(mazewall::live::kBindingOpenat0) == LiveBindingKind::unix_openat0);
    assert(mazewall::live::binding_kind_for(mazewall::live::kBindingFisOpen0) == LiveBindingKind::fis_open0);
    assert(mazewall::live::binding_kind_for(mazewall::live::kBindingFosOpen0) == LiveBindingKind::fos_open0);
    assert(mazewall::live::binding_kind_for(mazewall::live::kBindingRafOpen0) == LiveBindingKind::raf_open0);
    assert(mazewall::live::binding_kind_for(99u) == LiveBindingKind::unsupported);
    assert(mazewall::live::expected_library_basename_for_binding(mazewall::live::kBindingOpen0) == "libnio.so");
    assert(mazewall::live::expected_library_basename_for_binding(mazewall::live::kBindingOpenat0) == "libnio.so");
    assert(mazewall::live::expected_library_basename_for_binding(mazewall::live::kBindingFisOpen0) == "libjava.so");
    assert(mazewall::live::expected_library_basename_for_binding(mazewall::live::kBindingFosOpen0) == "libjava.so");
    assert(mazewall::live::expected_library_basename_for_binding(mazewall::live::kBindingRafOpen0) == "libjava.so");
    assert(mazewall::live::expected_library_basename_for_binding(99u).empty());
    assert(mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingOpen0, "/usr/lib/jvm/jdk-25/lib/libnio.so"));
    assert(mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingOpenat0, "libnio.so"));
    assert(mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingFisOpen0, "/usr/lib/jvm/jdk-25/lib/libjava.so"));
    assert(mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingFosOpen0, "/usr/lib/jvm/jdk-25/lib/libjava.so"));
    assert(mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingRafOpen0, "libjava.so"));
    assert(!mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingOpen0, "/usr/lib/jvm/jdk-25/lib/libjava.so"));
    assert(!mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingFisOpen0, "/usr/lib/jvm/jdk-25/lib/libnio.so"));
    assert(!mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingOpen0, "/tmp/notlibnio.so"));
    assert(!mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingOpen0, "/tmp/libnio.so.bak"));
    assert(!mazewall::live::is_primordial_bind_allowed(mazewall::live::kBindingOpen0, ""));
    assert(!mazewall::live::is_primordial_bind_allowed(99u, "/usr/lib/jvm/jdk-25/lib/libnio.so"));

    jvmtiInterface_1_ jvmti_table{};
    jvmti_table.GetPhase = mock_get_phase;
    jvmtiEnv jvmti{&jvmti_table};
    auto method = reinterpret_cast<jmethodID>(0x5555);
    isolated([&] {
        mock_early_phase = JVMTI_PHASE_LIVE;
        mazewall::live::jni::BindingUpdate live_refused(nullptr, &jvmti, method, nullptr, mazewall::live::kBindingRafOpen0);
        assert(!live_refused.admitted());
    });
    isolated([&] {
        mock_early_phase = JVMTI_PHASE_PRIMORDIAL;
        {
            mazewall::live::jni::BindingUpdate first(nullptr, &jvmti, method, nullptr, mazewall::live::kBindingRafOpen0);
            assert(first.admitted());
        }
        {
            mazewall::live::jni::BindingUpdate duplicate(nullptr, &jvmti, method, nullptr, mazewall::live::kBindingRafOpen0);
            assert(!duplicate.admitted());
        }
    });
}

struct MockJString {
    std::vector<jchar> units;
};

jsize JNICALL mock_get_string_length(JNIEnv*, jstring str) {
    errno = EDOM;
    if (!str) return 0;
    return static_cast<jsize>(reinterpret_cast<const MockJString*>(str)->units.size());
}

void JNICALL mock_get_string_region(JNIEnv*, jstring str, jsize start, jsize len, jchar* buf) {
    errno = EDOM;
    const auto& units = reinterpret_cast<const MockJString*>(str)->units;
    assert(start >= 0 && len >= 0 && static_cast<std::size_t>(start + len) <= units.size());
    std::memcpy(buf, units.data() + start, static_cast<std::size_t>(len) * sizeof(jchar));
}

std::array<uint8_t, 32> expected_sha256_bytes(const std::vector<uint8_t>& bytes) {
    mazewall::profiler::integrity::Sha256 sha;
    std::array<uint8_t, 32> digest{};
    assert(sha.update(bytes.data(), bytes.size()) && sha.finish(digest));
    return digest;
}

void path_digest_utf8_and_errno() {
    JNINativeInterface_ table{};
    table.ExceptionCheck = exception_check;
    table.GetStringLength = mock_get_string_length;
    table.GetStringRegion = mock_get_string_region;
    JNIEnv env{&table};
    pending_exception = false;

    auto check_valid = [&](const std::vector<jchar>& units, const std::vector<uint8_t>& utf8) {
        MockJString ms{units};
        uint8_t actual[32]{};
        assert(hash_jstring_path(&env, reinterpret_cast<jstring>(&ms), actual));
        const auto expected = expected_sha256_bytes(utf8);
        assert(std::memcmp(actual, expected.data(), 32) == 0);
    };
    auto check_invalid = [&](const std::vector<jchar>& units) {
        MockJString ms{units};
        uint8_t actual[32]{};
        assert(!hash_jstring_path(&env, reinterpret_cast<jstring>(&ms), actual));
    };

    // ASCII and 2/3-byte BMP
    check_valid({'/', 'a', '/', 0x00E9, '/', 0x20AC}, {'/', 'a', '/', 0xC3, 0xA9, '/', 0xE2, 0x82, 0xAC});
    // Non-BMP surrogate pairs: U+10000, U+1F512 (🔒), U+10FFFF
    check_valid({0xD800, 0xDC00}, {0xF0, 0x90, 0x80, 0x80});
    check_valid({'/', 0xD83D, 0xDD12, '.', 't'}, {'/', 0xF0, 0x9F, 0x94, 0x92, '.', 't'});
    check_valid({0xDBFF, 0xDFFF}, {0xF4, 0x8F, 0xBF, 0xBF});

    // Exact 4095-byte UTF-8 accept vs 4096-byte reject (3-byte and 4-byte boundary checks)
    std::vector<jchar> units_4095_bmp(1365, 0x20AC); // 1365 * 3 == 4095
    std::vector<uint8_t> utf8_4095_bmp;
    utf8_4095_bmp.reserve(4095);
    for (int i = 0; i < 1365; ++i) {
        utf8_4095_bmp.push_back(0xE2);
        utf8_4095_bmp.push_back(0x82);
        utf8_4095_bmp.push_back(0xAC);
    }
    check_valid(units_4095_bmp, utf8_4095_bmp);
    auto units_4098_bmp = units_4095_bmp;
    units_4098_bmp.push_back(0x20AC);
    check_invalid(units_4098_bmp);
    auto units_4096_bmp = units_4095_bmp;
    units_4096_bmp.push_back('x');
    check_invalid(units_4096_bmp);

    // 4-byte non-BMP overflow check (1023 * 4 + 3 = 4095 OK; + 4 = 4096 rejected)
    std::vector<jchar> units_4095_nonbmp;
    std::vector<uint8_t> utf8_4095_nonbmp;
    for (int i = 0; i < 1023; ++i) {
        units_4095_nonbmp.push_back(0xD83D);
        units_4095_nonbmp.push_back(0xDD12);
        utf8_4095_nonbmp.push_back(0xF0);
        utf8_4095_nonbmp.push_back(0x9F);
        utf8_4095_nonbmp.push_back(0x94);
        utf8_4095_nonbmp.push_back(0x92);
    }
    units_4095_nonbmp.push_back(0x20AC);
    utf8_4095_nonbmp.push_back(0xE2);
    utf8_4095_nonbmp.push_back(0x82);
    utf8_4095_nonbmp.push_back(0xAC);
    check_valid(units_4095_nonbmp, utf8_4095_nonbmp);
    units_4095_nonbmp.back() = 0xD83D;
    units_4095_nonbmp.push_back(0xDD12);
    check_invalid(units_4095_nonbmp);

    // Invalid inputs must fail closed
    uint8_t null_digest[32]{};
    assert(!hash_jstring_path(&env, nullptr, null_digest));
    check_invalid({});
    check_invalid({'/', 'a', 0, 'b'});           // embedded NUL
    check_invalid({0xD83D});                     // lone high surrogate
    check_invalid({0xDD12});                     // lone low surrogate
    check_invalid({0xD83D, 'a'});                // high surrogate followed by non-low
    check_invalid({0xD83D, 0xD83D});             // high surrogate followed by high surrogate

    // entry_errno must be preserved across hash_jstring_path (which sets errno = EDOM in mocks)
    static int observed_entry_errno = 0;
    original_fis_open0.store([](JNIEnv*, jobject, jstring) { observed_entry_errno = errno; errno = EIO; });
    original_fos_open0.store([](JNIEnv*, jobject, jstring, jboolean) { observed_entry_errno = errno; errno = EIO; });
    original_raf_open0.store([](JNIEnv*, jobject, jstring, jint) { observed_entry_errno = errno; errno = EIO; });
    MockJString ok_path{{'/', 'a'}};

    observed_entry_errno = 0;
    errno = ENOENT;
    proxy_fis_open0(&env, nullptr, reinterpret_cast<jstring>(&ok_path));
    assert(observed_entry_errno == ENOENT && errno == EIO);

    observed_entry_errno = 0;
    errno = EAGAIN;
    proxy_fos_open0(&env, nullptr, reinterpret_cast<jstring>(&ok_path), JNI_FALSE);
    assert(observed_entry_errno == EAGAIN && errno == EIO);

    observed_entry_errno = 0;
    errno = EPERM;
    proxy_raf_open0(&env, nullptr, reinterpret_cast<jstring>(&ok_path), 1);
    assert(observed_entry_errno == EPERM && errno == EIO);
}

} // namespace

int main(int argc, char** argv) {
    const rlimit no_core{0, 0};
    assert(setrlimit(RLIMIT_CORE, &no_core) == 0);
    if (argc == 3 && std::strcmp(argv[1], "--exports") == 0) {
        verify_exports(argv[2]);
        std::cout << "live_stack_only_exports: passed\n";
        return 0;
    }
    assert(argc == 2);
    if (std::strcmp(argv[1], "options") == 0) options();
    else if (std::strcmp(argv[1], "startup") == 0) startup();
    else if (std::strcmp(argv[1], "bind-exclusion") == 0) { bind_exclusion(); early_bind_phase(); path_digest_utf8_and_errno(); }
    else if (std::strcmp(argv[1], "guard") == 0) guard_outcomes();
    else if (std::strncmp(argv[1], "guard-component", 15) == 0) {
        component_openat = std::strcmp(argv[1], "guard-component-openat0") == 0;
        for (auto stimulus_case : {
                Stimulus::Good, Stimulus::Missing, Stimulus::Wrong, Stimulus::Duplicate,
                Stimulus::Stale, Stimulus::False, Stimulus::DirectC, Stimulus::Callback,
                Stimulus::EntryException, Stimulus::ProbeEntryException, Stimulus::BodyException,
                Stimulus::ReturnException, Stimulus::PreBodyException, Stimulus::Nested,
                Stimulus::NestedException, Stimulus::Cancel, Stimulus::Replacement,
                Stimulus::Shutdown, Stimulus::CancelException, Stimulus::ReplacementException,
                Stimulus::ShutdownException}) {
            isolated([=] { guard_component_case(stimulus_case); });
        }
        if (!component_openat) {
            isolated([] { open_mode_normalization_case(false, 0, 0666, 0u, 0666u); });
            isolated([] { open_mode_normalization_case(false, O_CLOEXEC, 0666, 0u, 0666u); });
            isolated([] { open_mode_normalization_case(false, O_CLOEXEC, 0666, 0u, 1u); });
            isolated([] { open_mode_normalization_case(false, O_CREAT, 0640, 0640u, 0u); });
            isolated([] { open_mode_normalization_case(false, O_TMPFILE, 0640, 0640u, 0u); });
        } else {
            isolated([] { open_mode_normalization_case(true, O_CLOEXEC, 0666, 0u, 0666u); });
            isolated([] { open_mode_normalization_case(true, O_CREAT, 0640, 0640u, 0u); });
        }
    } else if (std::strncmp(argv[1], "capture-component", 17) == 0) {
        component_openat = std::strcmp(argv[1], "capture-component-openat0") == 0;
        for (int selected : {0, 1, 2, 3, 4, 5, 9, 10, 11, 12}) {
            isolated([=] { capture_component_case(selected); });
        }
    } else {
        return 1;
    }
    std::cout << "live_stack_only_" << argv[1] << ": passed\n";
    return 0;
}
