cmake_minimum_required(VERSION 3.20)
project(mazewall_jvmti_ebpf_profiler LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(JNI REQUIRED)
find_package(Java REQUIRED COMPONENTS Development)

option(MAZEWALL_ENABLE_TIER_E_USDT "Emit the experimental Tier E USDT marker note" OFF)
if(MAZEWALL_ENABLE_TIER_E_USDT)
    include(CheckIncludeFileCXX)
    # The optional header may appear after a benchmark image is rebuilt. Do not
    # retain a failed probe from an earlier CMake configure in this build tree.
    unset(MAZEWALL_HAVE_SYS_SDT_H CACHE)
    check_include_file_cxx(sys/sdt.h MAZEWALL_HAVE_SYS_SDT_H)
    if(NOT MAZEWALL_HAVE_SYS_SDT_H)
        message(FATAL_ERROR "MAZEWALL_ENABLE_TIER_E_USDT requires sys/sdt.h (install systemtap-sdt-dev)")
    endif()
endif()

option(MAZEWALL_ENABLE_SANITIZERS "Build native C++ targets with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(MAZEWALL_ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
endif()

# Observational JVMTI-eBPF profiler (diagnostic mode only; refuses all live-stack= options).
add_library(mazewall_jvmti_ebpf_profiler SHARED src/agent.cpp)
target_include_directories(mazewall_jvmti_ebpf_profiler PRIVATE include src ${JNI_INCLUDE_DIRS})
target_compile_definitions(mazewall_jvmti_ebpf_profiler PRIVATE _GNU_SOURCE)
target_compile_options(mazewall_jvmti_ebpf_profiler PRIVATE -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden)
target_link_libraries(mazewall_jvmti_ebpf_profiler PRIVATE ${CMAKE_DL_LIBS})
target_link_options(mazewall_jvmti_ebpf_profiler PRIVATE -Wl,--build-id=sha1 "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/jvmti_ebpf_profiler.map")
if(MAZEWALL_ENABLE_TIER_E_USDT)
    target_compile_definitions(mazewall_jvmti_ebpf_profiler PRIVATE MAZEWALL_ENABLE_TIER_E_USDT)
endif()
set_target_properties(mazewall_jvmti_ebpf_profiler PROPERTIES OUTPUT_NAME mazewall_jvmti_ebpf_profiler LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/jvmti_ebpf_profiler.map")

# Test-only fault-injection variant; NEVER shipped or used as production purity target.
add_library(mazewall_jvmti_ebpf_profiler_test_faults SHARED src/agent.cpp)
target_include_directories(mazewall_jvmti_ebpf_profiler_test_faults PRIVATE include src tests ${JNI_INCLUDE_DIRS})
target_compile_definitions(mazewall_jvmti_ebpf_profiler_test_faults PRIVATE MAZEWALL_ENABLE_TEST_FAULTS _GNU_SOURCE)
target_compile_options(mazewall_jvmti_ebpf_profiler_test_faults PRIVATE -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden)
target_link_libraries(mazewall_jvmti_ebpf_profiler_test_faults PRIVATE ${CMAKE_DL_LIBS})
target_link_options(mazewall_jvmti_ebpf_profiler_test_faults PRIVATE -Wl,--build-id=sha1)
if(MAZEWALL_ENABLE_TIER_E_USDT)
    target_compile_definitions(mazewall_jvmti_ebpf_profiler_test_faults PRIVATE MAZEWALL_ENABLE_TIER_E_USDT)
endif()
set_target_properties(mazewall_jvmti_ebpf_profiler_test_faults PROPERTIES OUTPUT_NAME mazewall_jvmti_ebpf_profiler_test_faults)

file(REAL_PATH "${Java_JAVA_EXECUTABLE}" JDK_JAVA_REAL)
get_filename_component(JDK_BIN_DIR "${JDK_JAVA_REAL}" DIRECTORY)
get_filename_component(JDK_HOME_DIR "${JDK_BIN_DIR}" DIRECTORY)
set(JDK_LIB_DIR "${JDK_HOME_DIR}/lib")

enable_testing()

add_executable(open_boundary_recorder_test tests/open_boundary_recorder_test.cpp)
target_include_directories(open_boundary_recorder_test PRIVATE include ${JNI_INCLUDE_DIRS})
target_compile_definitions(open_boundary_recorder_test PRIVATE _GNU_SOURCE)
target_compile_options(open_boundary_recorder_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(open_boundary_recorder_test PRIVATE ${CMAKE_DL_LIBS})
target_link_options(open_boundary_recorder_test PRIVATE -Wl,--wrap=__cxa_thread_atexit
    -Wl,--wrap=_Znwm -Wl,--wrap=_ZnwmRKSt9nothrow_t)
add_test(NAME open_boundary_recorder_test COMMAND open_boundary_recorder_test)
add_test(NAME open_boundary_export_test COMMAND open_boundary_recorder_test --exports $<TARGET_FILE:mazewall_jvmti_ebpf_profiler>)

add_executable(boundary_event_recorder_test tests/boundary_event_recorder_test.cpp)
target_include_directories(boundary_event_recorder_test PRIVATE include)
target_compile_options(boundary_event_recorder_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME boundary_event_recorder_test COMMAND boundary_event_recorder_test)

add_executable(invocation_registry_test tests/invocation_registry_test.cpp)
target_include_directories(invocation_registry_test PRIVATE include)
target_compile_options(invocation_registry_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME invocation_registry_test COMMAND invocation_registry_test)

add_executable(binding_manifest_test tests/binding_manifest_test.cpp)
target_include_directories(binding_manifest_test PRIVATE include)
target_compile_options(binding_manifest_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME binding_manifest_test COMMAND binding_manifest_test --jdk-lib-dir "${JDK_LIB_DIR}")

add_executable(capture_profile_test tests/capture_profile_test.cpp)
target_include_directories(capture_profile_test PRIVATE include)
target_compile_options(capture_profile_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME capture_profile_test COMMAND capture_profile_test)

add_executable(capture_yield_recorder_test tests/capture_yield_recorder_test.cpp)
target_include_directories(capture_yield_recorder_test PRIVATE include)
target_compile_options(capture_yield_recorder_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME capture_yield_recorder_test COMMAND capture_yield_recorder_test)

add_executable(capture_yield_agent_test tests/capture_yield_agent_test.cpp)
target_include_directories(capture_yield_agent_test PRIVATE include ${JNI_INCLUDE_DIRS})
target_compile_definitions(capture_yield_agent_test PRIVATE MAZEWALL_CAPTURE_YIELD_TEST _GNU_SOURCE)
target_compile_options(capture_yield_agent_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(capture_yield_agent_test PRIVATE ${CMAKE_DL_LIBS})
target_link_options(capture_yield_agent_test PRIVATE -Wl,--wrap=_Znwm)
foreach(yield_case overlap close-error clean unload hole stale-close stale-full overflow errno last-slot
        disabled zero open-error flush-error rename-error allocation-error)
    add_test(NAME capture_yield_agent_${yield_case} COMMAND capture_yield_agent_test ${yield_case})
    set_tests_properties(capture_yield_agent_${yield_case} PROPERTIES TIMEOUT 30)
endforeach()
set_tests_properties(capture_yield_agent_unload PROPERTIES
    PASS_REGULAR_EXPRESSION "capture-yield=failed" FAIL_REGULAR_EXPRESSION "capture-yield=written")

add_executable(definition_watermark_test tests/definition_watermark_test.cpp)
target_include_directories(definition_watermark_test PRIVATE include ${JNI_INCLUDE_DIRS})
target_compile_definitions(definition_watermark_test PRIVATE _GNU_SOURCE)
target_compile_options(definition_watermark_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(definition_watermark_test PRIVATE ${CMAKE_DL_LIBS})
add_test(NAME definition_watermark_test
    COMMAND definition_watermark_test "${CMAKE_CURRENT_BINARY_DIR}/definition-watermark.mzse")
set_tests_properties(definition_watermark_test PROPERTIES TIMEOUT 30)

add_executable(invocation_fd_recorder_test tests/invocation_fd_recorder_test.cpp)
target_include_directories(invocation_fd_recorder_test PRIVATE include)
target_compile_options(invocation_fd_recorder_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME invocation_fd_recorder_test COMMAND invocation_fd_recorder_test)

add_executable(capture_yield_file_test tests/capture_yield_file_test.cpp)
target_include_directories(capture_yield_file_test PRIVATE include)
target_compile_options(capture_yield_file_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME capture_yield_agent_full COMMAND capture_yield_agent_test full $<TARGET_FILE:capture_yield_file_test>)
set_tests_properties(capture_yield_agent_full PROPERTIES TIMEOUT 30)

add_executable(session_bound_definition_file_test tests/session_bound_definition_file_test.cpp)
target_compile_options(session_bound_definition_file_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)

add_executable(marker_export_test tests/marker_export_test.cpp)
target_compile_options(marker_export_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(marker_export_test PRIVATE ${CMAKE_DL_LIBS})
add_test(NAME marker_export_test COMMAND marker_export_test $<TARGET_FILE:mazewall_jvmti_ebpf_profiler>)

add_executable(marker_version_proof_test tests/marker_version_proof_test.cpp)
target_include_directories(marker_version_proof_test PRIVATE include)
target_compile_options(marker_version_proof_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME marker_version_proof_test COMMAND marker_version_proof_test)

add_executable(usdt_marker_note_test tests/usdt_marker_note_test.cpp)
target_compile_options(usdt_marker_note_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
if(MAZEWALL_ENABLE_TIER_E_USDT)
    set(USDT_MARKER_EXPECTED enabled)
else()
    set(USDT_MARKER_EXPECTED disabled)
endif()
add_test(NAME usdt_marker_note_test COMMAND usdt_marker_note_test $<TARGET_FILE:mazewall_jvmti_ebpf_profiler> ${USDT_MARKER_EXPECTED})

add_executable(agent_production_purity_test tests/agent_production_purity_test.cpp)
target_compile_options(agent_production_purity_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME agent_production_purity_test COMMAND agent_production_purity_test $<TARGET_FILE:mazewall_jvmti_ebpf_profiler>)

add_test(NAME agent_production_refuses_test_faults
    COMMAND /bin/sh -c "set -u; java=\"$1\"; agent=\"$2\"; shift 2; for opt in \"$@\"; do out=$(\"$java\" \"-agentpath:$agent=$opt\" -version 2>&1); rc=$?; if [ $rc -eq 0 ] || ! printf '%s' \"$out\" | grep -q 'load rejected'; then echo \"FAIL: option $opt exited $rc: $out\" >&2; exit 1; fi; done"
        agent_production_refuses_test_faults
        "${Java_JAVA_EXECUTABLE}"
        $<TARGET_FILE:mazewall_jvmti_ebpf_profiler>
        force-exec-once
        fail-alloc=stack-publish
        force-capture-failure-once
        capture-failure-gate=/tmp/x
        callback-suppression-probe
        callback-suppression-gate=/tmp/x
        lifecycle-barrier=/tmp/x
        lifecycle-gate=/tmp/x)

add_test(NAME tier_e_profiler_refuses_live_only_option
    COMMAND /bin/sh -c "set +e; out=$('${Java_JAVA_EXECUTABLE}' '-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=live-stack=only' -version 2>&1); rc=$?; test $rc -ne 0 && printf '%s' \"$out\" | grep -q 'load rejected'")
add_test(NAME tier_e_profiler_refuses_live_shared_option
    COMMAND /bin/sh -c "set +e; out=$('${Java_JAVA_EXECUTABLE}' '-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=live-stack=shared' -version 2>&1); rc=$?; test $rc -ne 0 && printf '%s' \"$out\" | grep -q 'load rejected'")

add_executable(seccomp_boundary_fixture tests/seccomp_boundary_fixture.cpp)
target_compile_options(seccomp_boundary_fixture PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME seccomp_boundary_fixture COMMAND seccomp_boundary_fixture)

add_executable(symbolization_generation_test tests/symbolization_generation_test.cpp)
target_include_directories(symbolization_generation_test PRIVATE include)
target_compile_options(symbolization_generation_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME symbolization_generation_test COMMAND symbolization_generation_test)

add_executable(canonical_admission_test tests/canonical_admission_test.cpp)
target_include_directories(canonical_admission_test PRIVATE include)
target_compile_options(canonical_admission_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME canonical_admission_test COMMAND canonical_admission_test)

add_executable(allocation_boundary_test tests/allocation_boundary_test.cpp)
target_include_directories(allocation_boundary_test PRIVATE include)
target_compile_options(allocation_boundary_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME allocation_boundary_test COMMAND allocation_boundary_test)

add_executable(capture_timing_diagnostic_test tests/capture_timing_diagnostic_test.cpp)
target_include_directories(capture_timing_diagnostic_test PRIVATE include)
target_compile_options(capture_timing_diagnostic_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME capture_timing_diagnostic_test COMMAND capture_timing_diagnostic_test)

add_executable(lifecycle_identity_fixture tests/lifecycle_identity_fixture.cpp)
target_compile_options(lifecycle_identity_fixture PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME lifecycle_identity_fixture COMMAND lifecycle_identity_fixture)

add_executable(lifecycle_identity_stress_fixture tests/lifecycle_identity_stress_fixture.cpp)
target_compile_options(lifecycle_identity_stress_fixture PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME lifecycle_identity_stress_fixture COMMAND lifecycle_identity_stress_fixture)

add_executable(lifecycle_barrier_test tests/lifecycle_barrier_test.cpp)
target_include_directories(lifecycle_barrier_test PRIVATE include)
target_compile_options(lifecycle_barrier_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME lifecycle_barrier_test COMMAND lifecycle_barrier_test)

set(AGENT_TEST_CLASSES "${CMAKE_CURRENT_BINARY_DIR}/agent-test-classes")
add_custom_command(
    OUTPUT "${AGENT_TEST_CLASSES}/AgentWorkload.class" "${AGENT_TEST_CLASSES}/OpenatProfileWorkload.class" "${AGENT_TEST_CLASSES}/AgentCoverageWorkload.class" "${AGENT_TEST_CLASSES}/NativeOutcomeWorkload.class" "${AGENT_TEST_CLASSES}/InvocationFdWorkload.class" "${AGENT_TEST_CLASSES}/TierEAllTargetWorkload.class" "${AGENT_TEST_CLASSES}/OpenBoundaryWorkload.class"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${AGENT_TEST_CLASSES}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 25 -d "${AGENT_TEST_CLASSES}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/AgentWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/OpenatProfileWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/AgentCoverageWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/NativeOutcomeWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/InvocationFdWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/TierEAllTargetWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/OpenBoundaryWorkload.java"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/AgentWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/OpenatProfileWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/AgentCoverageWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/NativeOutcomeWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/InvocationFdWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/TierEAllTargetWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/OpenBoundaryWorkload.java"
    VERBATIM
)
add_custom_command(
    OUTPUT "${AGENT_TEST_CLASSES}/RedefinitionWorkload.class" "${AGENT_TEST_CLASSES}/RedefinitionAgent.class"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${AGENT_TEST_CLASSES}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 25 -d "${AGENT_TEST_CLASSES}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/RedefinitionWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/RedefinitionAgent.java"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/RedefinitionWorkload.java" "${CMAKE_CURRENT_SOURCE_DIR}/tests/RedefinitionAgent.java"
    VERBATIM
)
add_custom_command(
    OUTPUT "${AGENT_TEST_CLASSES}/redefinition-agent.jar"
    COMMAND "${Java_JAR_EXECUTABLE}" cfm "${AGENT_TEST_CLASSES}/redefinition-agent.jar" "${CMAKE_CURRENT_SOURCE_DIR}/tests/redefinition-agent.mf" -C "${AGENT_TEST_CLASSES}" RedefinitionAgent.class
    DEPENDS "${AGENT_TEST_CLASSES}/RedefinitionAgent.class" "${CMAKE_CURRENT_SOURCE_DIR}/tests/redefinition-agent.mf"
    VERBATIM
)
add_custom_target(agent_workload_test_classes ALL DEPENDS "${AGENT_TEST_CLASSES}/AgentWorkload.class" "${AGENT_TEST_CLASSES}/OpenatProfileWorkload.class" "${AGENT_TEST_CLASSES}/AgentCoverageWorkload.class" "${AGENT_TEST_CLASSES}/NativeOutcomeWorkload.class" "${AGENT_TEST_CLASSES}/InvocationFdWorkload.class" "${AGENT_TEST_CLASSES}/TierEAllTargetWorkload.class" "${AGENT_TEST_CLASSES}/redefinition-agent.jar" "${AGENT_TEST_CLASSES}/OpenBoundaryWorkload.class")

foreach(boundary_mode enabled operator disabled)
    add_test(NAME agent_open_boundary_${boundary_mode}
        COMMAND "${Java_JAVA_EXECUTABLE}" -cp "${AGENT_TEST_CLASSES}" OpenBoundaryWorkload
            ${boundary_mode} $<TARGET_FILE:mazewall_jvmti_ebpf_profiler>)
endforeach()

add_test(
    NAME agent_native_outcome_preservation
    COMMAND "${Java_JAVA_EXECUTABLE}" "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED"
        "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler_test_faults>=benchmark-phases,capture-profile=jdk25-unix-openat0,force-capture-failure-once"
        -cp "${AGENT_TEST_CLASSES}" NativeOutcomeWorkload
)
set_tests_properties(agent_native_outcome_preservation PROPERTIES
    PASS_REGULAR_EXPRESSION "native-outcome-workload: return=preserved exception=preserved errno=2")

add_test(
    NAME agent_checked_jni_native_outcome
    COMMAND "${Java_JAVA_EXECUTABLE}" -Xcheck:jni "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED"
        "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED" --enable-native-access=ALL-UNNAMED
        "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases"
        -cp "${AGENT_TEST_CLASSES}" NativeOutcomeWorkload checked
)
set_tests_properties(agent_checked_jni_native_outcome PROPERTIES
    PASS_REGULAR_EXPRESSION "checked-native-outcomes: preserved"
    FAIL_REGULAR_EXPRESSION "JNI call made with exception pending"
    TIMEOUT 30)

add_test(
    NAME agent_smoke_test
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>" -cp "${AGENT_TEST_CLASSES}" AgentWorkload
)
set_tests_properties(
    agent_smoke_test
    PROPERTIES PASS_REGULAR_EXPRESSION "proxied-binds=[1-9][0-9]* stack-captures=[1-9][0-9]*"
)

set(AGENT_SECURE_OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/secure-agent-out")
file(MAKE_DIRECTORY "${AGENT_SECURE_OUT_DIR}")
file(CHMOD "${AGENT_SECURE_OUT_DIR}" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)

add_test(
    NAME agent_phase_benchmark_full
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-benchmark-dictionary-full.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_full PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=dictionary get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]* .*serialization_ns=[1-9][0-9]* publication_bytes=[1-9][0-9]*")

add_test(
    NAME agent_phase_comparable_full
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-comparable-full.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_comparable_full PROPERTIES PASS_REGULAR_EXPRESSION "canonical_cache_lookup_ns=[1-9][0-9]*")
set_tests_properties(agent_phase_comparable_full PROPERTIES FAIL_REGULAR_EXPRESSION "capture-timing-diagnostic:")

add_test(
    NAME agent_capture_timing_diagnostic_full
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,capture-timing-diagnostic,mode=full-stream" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_capture_timing_diagnostic_full PROPERTIES PASS_REGULAR_EXPRESSION "capture-timing-diagnostic: attempted=520 completed=520 invalid=0 .*clock_pair_ns=[1-9][0-9]*")

add_test(
    NAME agent_capture_profile_jdk25_openat
    COMMAND "${Java_JAVA_EXECUTABLE}" "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,capture-profile=jdk25-unix-openat0" -cp "${AGENT_TEST_CLASSES}" OpenatProfileWorkload
)
set_tests_properties(agent_capture_profile_jdk25_openat PROPERTIES PASS_REGULAR_EXPRESSION "mazewall-jvmti-ebpf-profiler:.*stack-captures=[1-9][0-9]*")

add_test(
    NAME agent_capture_profile_openat_bind_exclusion
    COMMAND "${Java_JAVA_EXECUTABLE}" "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,capture-profile=jdk25-unix-openat0" -cp "${AGENT_TEST_CLASSES}" OpenatProfileWorkload
)
set_tests_properties(agent_capture_profile_openat_bind_exclusion PROPERTIES
    PASS_REGULAR_EXPRESSION "proxied-binds=1 stack-captures=10 stack-failures=0.*marker_admission_clear_count=10 marker_exact_set_count=10 marker_exit_clear_count=10"
    FAIL_REGULAR_EXPRESSION "capture-profile-binding=(unix-open0|unix-close0|file-read0|file-write0) admitted=0 excluded=[1-9]|capture-profile-binding=(unix-open0|unix-close0|file-read0|file-write0) admitted=[1-9]"
    TIMEOUT 30)

add_test(
    NAME agent_capture_bindings_file_io_exclusion
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,capture-bindings=unix-open0" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 5
)
set_tests_properties(agent_capture_bindings_file_io_exclusion PROPERTIES
    PASS_REGULAR_EXPRESSION "proxied-binds=1 stack-captures=[1-9][0-9]* stack-failures=0"
    FAIL_REGULAR_EXPRESSION "capture-profile-binding=(unix-unlink0|file-read0|file-write0) admitted=0 excluded=[1-9]|capture-profile-binding=(unix-unlink0|file-read0|file-write0) admitted=[1-9]"
    TIMEOUT 30)

add_test(
    NAME agent_capture_yield_sidecar
    COMMAND /bin/sh -c "rm -f \"$1\" && exec \"$2\" \"$3\" -cp \"$4\" AgentWorkload 0 platform 10" _
        "${AGENT_SECURE_OUT_DIR}/tier-e-capture-yield.mzcy"
        "${Java_JAVA_EXECUTABLE}"
        "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,capture-yield=${AGENT_SECURE_OUT_DIR}/tier-e-capture-yield.mzcy"
        "${AGENT_TEST_CLASSES}"
)
set_tests_properties(agent_capture_yield_sidecar PROPERTIES PASS_REGULAR_EXPRESSION "capture-yield=written")
add_test(
    NAME capture_yield_file_test
    COMMAND capture_yield_file_test "${AGENT_SECURE_OUT_DIR}/tier-e-capture-yield.mzcy"
)
set_tests_properties(capture_yield_file_test PROPERTIES DEPENDS agent_capture_yield_sidecar)

add_test(
    NAME agent_invocation_fd_sidecar
    COMMAND /bin/sh -c "rm -f \"$1\" && exec \"$2\" --add-opens=java.base/sun.nio.fs=ALL-UNNAMED \"$3\" -cp \"$4\" InvocationFdWorkload" _
        "${AGENT_SECURE_OUT_DIR}/tier-e-invocation-fd.mzif"
        "${Java_JAVA_EXECUTABLE}"
        "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,session=4d5a,capture-profile=jdk25-unix-openat0,invocation-fd=${AGENT_SECURE_OUT_DIR}/tier-e-invocation-fd.mzif"
        "${AGENT_TEST_CLASSES}"
)
set_tests_properties(agent_invocation_fd_sidecar PROPERTIES PASS_REGULAR_EXPRESSION "invocation-fd=written")

add_executable(invocation_fd_file_test tests/invocation_fd_file_test.cpp)
target_include_directories(invocation_fd_file_test PRIVATE include)
target_compile_options(invocation_fd_file_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME invocation_fd_file_test COMMAND invocation_fd_file_test "${AGENT_SECURE_OUT_DIR}/tier-e-invocation-fd.mzif")
set_tests_properties(invocation_fd_file_test PROPERTIES DEPENDS agent_invocation_fd_sidecar)

add_test(
    NAME agent_phase_benchmark_unique
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=unique-stack-syscall,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-benchmark-dictionary-unique.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_unique PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=dictionary get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]* .*serialization_ns=[1-9][0-9]* publication_bytes=[1-9][0-9]*")

add_test(
    NAME agent_phase_comparable_unique
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=unique-stack-syscall,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-comparable-unique.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_comparable_unique PROPERTIES PASS_REGULAR_EXPRESSION "canonical_cache_lookup_ns=[1-9][0-9]*")
set_tests_properties(agent_phase_comparable_unique PROPERTIES FAIL_REGULAR_EXPRESSION "capture-timing-diagnostic:")

add_test(
    NAME agent_capture_timing_diagnostic_unique
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,capture-timing-diagnostic,mode=unique-stack-syscall" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_capture_timing_diagnostic_unique PROPERTIES PASS_REGULAR_EXPRESSION "capture-timing-diagnostic: attempted=520 completed=520 invalid=0 .*clock_pair_ns=[1-9][0-9]*")

add_test(
    NAME agent_phase_benchmark_full_disabled
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_full_disabled PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=dictionary get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]*")

add_test(
    NAME agent_phase_benchmark_unique_disabled
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=unique-stack-syscall" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_unique_disabled PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=dictionary get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]*")

add_test(
    NAME agent_phase_benchmark_full_live
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream,live-definitions,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-benchmark-dictionary-full-live.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_full_live PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=dictionary get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]* .*serialization_ns=[1-9][0-9]* publication_bytes=[1-9][0-9]*")

add_test(
    NAME agent_session_bound_definitions
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,session=2a,session-bound-definitions,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-session-bound.mzse" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 10
)
set_tests_properties(agent_session_bound_definitions PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=dictionary")
add_test(
    NAME session_bound_definition_file_test
    COMMAND session_bound_definition_file_test "${AGENT_SECURE_OUT_DIR}/tier-e-session-bound.mzse" 2a
)
set_tests_properties(session_bound_definition_file_test PROPERTIES DEPENDS agent_session_bound_definitions)

add_test(
    NAME agent_phase_benchmark_unique_live
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=unique-stack-syscall,live-definitions,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-benchmark-dictionary-unique-live.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_unique_live PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=dictionary get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]* .*serialization_ns=[1-9][0-9]* publication_bytes=[1-9][0-9]*")

add_test(
    NAME agent_live_publication_coalescing
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream,live-definitions,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-live-coalescing.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 3000
)
set_tests_properties(agent_live_publication_coalescing PROPERTIES PASS_REGULAR_EXPRESSION "publication_count=[1-9][0-9]* coalesced_publications=[1-9][0-9]* failed_publications=0")

add_test(
    NAME agent_matched_benchmark_none
    COMMAND "${Java_JAVA_EXECUTABLE}" -cp "${AGENT_TEST_CLASSES}" AgentWorkload benchmark 3 10 100
)
set_tests_properties(agent_matched_benchmark_none PROPERTIES PASS_REGULAR_EXPRESSION "agent-workload-batch: index=10 durationNs=[1-9][0-9]*")

add_test(
    NAME agent_matched_benchmark_dictionary_full
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-matched-dictionary-full.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload benchmark 3 10 100
)
set_tests_properties(agent_matched_benchmark_dictionary_full PROPERTIES PASS_REGULAR_EXPRESSION "agent-workload-batch: index=10 durationNs=[1-9][0-9]*")

add_test(
    NAME agent_matched_benchmark_dictionary_unique
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=unique-stack-syscall,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-matched-dictionary-unique.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload benchmark 3 10 100
)
set_tests_properties(agent_matched_benchmark_dictionary_unique PROPERTIES PASS_REGULAR_EXPRESSION "agent-workload-batch: index=10 durationNs=[1-9][0-9]*")

add_test(
    NAME agent_matched_benchmark_inline_full
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream,stack-transport=inline-per-invocation,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-matched-inline-full.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload benchmark 3 10 100
)
set_tests_properties(agent_matched_benchmark_inline_full PROPERTIES PASS_REGULAR_EXPRESSION "agent-workload-batch: index=10 durationNs=[1-9][0-9]*")

add_test(
    NAME agent_matched_benchmark_inline_unique
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=unique-stack-syscall,stack-transport=inline-per-invocation,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-matched-inline-unique.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload benchmark 3 10 100
)
set_tests_properties(agent_matched_benchmark_inline_unique PROPERTIES PASS_REGULAR_EXPRESSION "agent-workload-batch: index=10 durationNs=[1-9][0-9]*")

add_test(
    NAME agent_native_retention_exhaustion
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,retained-budget-bytes=1,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-retention-exhaustion.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 1
)
set_tests_properties(agent_native_retention_exhaustion PROPERTIES PASS_REGULAR_EXPRESSION "native_retention_exhaustions=[1-9][0-9]*")

add_test(
    NAME agent_phase_benchmark_inline_full
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=full-stream,stack-transport=inline-per-invocation,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-benchmark-inline-full.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_inline_full PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=inline-per-invocation get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]* .*serialization_ns=[1-9][0-9]* publication_bytes=[1-9][0-9]*")

add_test(
    NAME agent_phase_benchmark_inline_unique
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>=benchmark-phases,mode=unique-stack-syscall,stack-transport=inline-per-invocation,definitions=${AGENT_SECURE_OUT_DIR}/tier-e-benchmark-inline-unique.mzsd" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 platform 100
)
set_tests_properties(agent_phase_benchmark_inline_unique PROPERTIES PASS_REGULAR_EXPRESSION "tier-e-benchmark: stack_transport=inline-per-invocation get_stack_trace_ns=[1-9][0-9]* raw_key_ns=[1-9][0-9]* raw_hash_ns=[1-9][0-9]* raw_equality_ns=[1-9][0-9]* generation_validation_ns=[1-9][0-9]* guard_validation_ns=[1-9][0-9]* canonical_cache_lock_wait_ns=[1-9][0-9]* logical_metadata_ns=[1-9][0-9]* .*serialization_ns=[1-9][0-9]* publication_bytes=[1-9][0-9]*")

add_test(
    NAME agent_redefinition_smoke_test
    COMMAND "${Java_JAVA_EXECUTABLE}" "-javaagent:${AGENT_TEST_CLASSES}/redefinition-agent.jar" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>" -cp "${AGENT_TEST_CLASSES}" RedefinitionWorkload
)
set_tests_properties(agent_redefinition_smoke_test PROPERTIES PASS_REGULAR_EXPRESSION "redefinition-fixture: status=PASS")

# -version never reaches intern_stack. AgentWorkload writes a file, so the one-shot throw runs.
add_test(
    NAME agent_alloc_failure_contained
    COMMAND "${Java_JAVA_EXECUTABLE}"
        "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler_test_faults>=fail-alloc=stack-publish,session=4d5a,session-bound-definitions,definitions=${AGENT_SECURE_OUT_DIR}/alloc-fail.mzse,mode=full-stream"
        -cp "${AGENT_TEST_CLASSES}"
        AgentWorkload 0 platform 1)
set_tests_properties(agent_alloc_failure_contained PROPERTIES
    PASS_REGULAR_EXPRESSION "stack-captures=[0-9]+ stack-failures=[1-9]"
    FAIL_REGULAR_EXPRESSION "std::bad_alloc|terminate called")

foreach(site frame-reserve execution-insert invocation-publish canonical-insert metadata-insert)
    add_test(
        NAME agent_alloc_failure_${site}
        COMMAND "${Java_JAVA_EXECUTABLE}"
            "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler_test_faults>=fail-alloc=${site},session=4d5a,session-bound-definitions,definitions=${AGENT_SECURE_OUT_DIR}/alloc-fail-${site}.mzse,mode=full-stream"
            -cp "${AGENT_TEST_CLASSES}"
            AgentWorkload 0 platform 1)
    set_tests_properties(agent_alloc_failure_${site} PROPERTIES
        PASS_REGULAR_EXPRESSION "fail-alloc=contained site=${site}"
        FAIL_REGULAR_EXPRESSION "std::bad_alloc|terminate called")
endforeach()

add_test(
    NAME agent_virtual_smoke_test
    COMMAND "${Java_JAVA_EXECUTABLE}" "-agentpath:$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>" -cp "${AGENT_TEST_CLASSES}" AgentWorkload 0 virtual 20
)
set_tests_properties(
    agent_virtual_smoke_test
    PROPERTIES PASS_REGULAR_EXPRESSION "proxied-binds=[1-9][0-9]* stack-captures=[1-9][0-9]*"
)

# The standalone workload is also the no-profiler timing control used by the
# privileged Tier E performance measurement.
add_test(
    NAME agent_workload_benchmark_output
    COMMAND "${Java_JAVA_EXECUTABLE}" -cp "${AGENT_TEST_CLASSES}" AgentWorkload
)
set_tests_properties(
    agent_workload_benchmark_output
    PROPERTIES PASS_REGULAR_EXPRESSION "agent-workload: workloadNs=[1-9][0-9]*"
)

set(EBPF_MOD_TEST_DIR "${CMAKE_CURRENT_BINARY_DIR}/ebpf-mod-test")
set(EBPF_MOD_TEST_CLASSES_DIR "${EBPF_MOD_TEST_DIR}/classes")
set(EBPF_MOD_TEST_MODS_DIR "${EBPF_MOD_TEST_DIR}/mods")
add_custom_command(
    OUTPUT "${EBPF_MOD_TEST_MODS_DIR}/mw-ebpf-mod-test.jar"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${EBPF_MOD_TEST_CLASSES_DIR}" "${EBPF_MOD_TEST_MODS_DIR}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 25 -d "${EBPF_MOD_TEST_CLASSES_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/module-workload/module-info.java"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/module-workload/mw/ebpf/mod/test/ModWorkload.java"
    COMMAND "${Java_JAR_EXECUTABLE}" --create --file "${EBPF_MOD_TEST_MODS_DIR}/mw-ebpf-mod-test.jar" -C "${EBPF_MOD_TEST_CLASSES_DIR}" .
    DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/module-workload/module-info.java"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/module-workload/mw/ebpf/mod/test/ModWorkload.java"
    VERBATIM
)
add_custom_target(ebpf_mod_test_jar ALL DEPENDS "${EBPF_MOD_TEST_MODS_DIR}/mw-ebpf-mod-test.jar")
add_test(
    NAME agent_module_path_primordial_bind
    COMMAND /bin/sh -c "set -eu; tmp=$(mktemp -d); chmod 0700 \"$tmp\"; trap 'rm -rf \"$tmp\"' EXIT; out=\"$(\"$1\" \"-agentpath:$2=benchmark-phases,session=4d5a,definitions=$tmp/out.mzsd\" --module-path \"$3\" -m mw.ebpf.mod.test/mw.ebpf.mod.test.ModWorkload 2>&1)\"; echo \"$out\"; echo \"$out\" | grep -Fq 'EBPF_MOD_OK'; echo \"$out\" | grep -Fq 'scope-failures=0'; echo \"$out\" | grep -Fq 'stack-failures=0'; echo \"$out\" | grep -Eq 'capture-profile-binding=raf-open0 admitted=[1-9][0-9]* excluded=0'; LC_ALL=C grep -aFq 'java/io/RandomAccessFile' \"$tmp/out.mzsd\" || { echo 'FAIL: RandomAccessFile missing from MZSD dictionary'; exit 1; }" _
        "${Java_JAVA_EXECUTABLE}"
        "$<TARGET_FILE:mazewall_jvmti_ebpf_profiler>"
        "${EBPF_MOD_TEST_MODS_DIR}"
)
set_tests_properties(agent_module_path_primordial_bind PROPERTIES TIMEOUT 30)

add_custom_target(mazewall_sanitizer_tests
    DEPENDS
        open_boundary_recorder_test
        boundary_event_recorder_test
        invocation_registry_test
        binding_manifest_test
        capture_profile_test
        capture_yield_recorder_test
        capture_yield_agent_test
        capture_yield_file_test
        definition_watermark_test
        invocation_fd_recorder_test
        session_bound_definition_file_test
        marker_export_test
        marker_version_proof_test
        usdt_marker_note_test
        seccomp_boundary_fixture
        symbolization_generation_test
        canonical_admission_test
        allocation_boundary_test
        capture_timing_diagnostic_test
        lifecycle_identity_fixture
        lifecycle_identity_stress_fixture
        lifecycle_barrier_test
        agent_production_purity_test
        mazewall_jvmti_ebpf_profiler
        mazewall_jvmti_ebpf_profiler_test_faults)

set(MAZEWALL_SANITIZER_CTESTS
    open_boundary_recorder_test
    open_boundary_export_test
    boundary_event_recorder_test
    invocation_registry_test
    binding_manifest_test
    capture_profile_test
    capture_yield_recorder_test
    definition_watermark_test
    capture_yield_agent_overlap
    capture_yield_agent_close-error
    capture_yield_agent_clean
    capture_yield_agent_unload
    capture_yield_agent_hole
    capture_yield_agent_stale-close
    capture_yield_agent_stale-full
    capture_yield_agent_overflow
    capture_yield_agent_errno
    capture_yield_agent_last-slot
    capture_yield_agent_disabled
    capture_yield_agent_zero
    capture_yield_agent_open-error
    capture_yield_agent_flush-error
    capture_yield_agent_rename-error
    capture_yield_agent_allocation-error
    capture_yield_agent_full
    invocation_fd_recorder_test
    marker_export_test
    marker_version_proof_test
    usdt_marker_note_test
    seccomp_boundary_fixture
    symbolization_generation_test
    canonical_admission_test
    allocation_boundary_test
    capture_timing_diagnostic_test
    lifecycle_identity_fixture
    lifecycle_identity_stress_fixture
    lifecycle_barrier_test
    agent_production_purity_test)

foreach(sanitizer_test IN LISTS MAZEWALL_SANITIZER_CTESTS)
    set_property(TEST "${sanitizer_test}" APPEND PROPERTY LABELS "sanitizer")
endforeach()

if(MAZEWALL_ENABLE_SANITIZERS)
    set_tests_properties(seccomp_boundary_fixture PROPERTIES
        ENVIRONMENT "ASAN_OPTIONS=halt_on_error=1:abort_on_error=1:detect_leaks=0")
endif()