cmake_minimum_required(VERSION 3.20)
project(mazewall_live_stack LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(JNI REQUIRED)
find_package(Java REQUIRED COMPONENTS Development)

option(MAZEWALL_ENABLE_SANITIZERS "Build native C++ targets with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(MAZEWALL_ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
endif()

# Keep private inline/template instantiations hidden in the Live Corridor enforcement TCB.
set(MAZEWALL_LIVE_CORE_SOURCES
    src/live_stack_context.cpp
    src/live_stack_jni.cpp
    src/live_stack_checked_projection.cpp
    src/private_sha256.cpp
    src/live_startup_binding.cpp
    src/live_distribution_manifest.cpp
    src/live_startup_capture.cpp
    src/live_java_observation.cpp)
set_source_files_properties(${MAZEWALL_LIVE_CORE_SOURCES} PROPERTIES
    COMPILE_OPTIONS "-fvisibility=hidden;-fvisibility-inlines-hidden")
add_library(mazewall_live_core STATIC ${MAZEWALL_LIVE_CORE_SOURCES})
set_target_properties(mazewall_live_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(mazewall_live_core PUBLIC include src ${JNI_INCLUDE_DIRS})
target_compile_options(mazewall_live_core PRIVATE -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden)

# Minimal Live Corridor enforcement agent (live-stack=only only; zero MZSD/MZSE/USDT/marker code).
add_library(mazewall_live_stack SHARED src/live_stack_agent.cpp)
target_include_directories(mazewall_live_stack PRIVATE include src ${JNI_INCLUDE_DIRS})
target_compile_options(mazewall_live_stack PRIVATE -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden)
target_link_libraries(mazewall_live_stack PRIVATE mazewall_live_core)
set_target_properties(mazewall_live_stack PROPERTIES OUTPUT_NAME mazewall_live_stack)

add_library(mazewall_live_stack_jni_test SHARED src/live_stack_agent.cpp ${MAZEWALL_LIVE_CORE_SOURCES})
target_include_directories(mazewall_live_stack_jni_test PRIVATE include src ${JNI_INCLUDE_DIRS})
target_compile_definitions(mazewall_live_stack_jni_test PRIVATE MAZEWALL_LIVE_JNI_TEST)
target_compile_options(mazewall_live_stack_jni_test PRIVATE -Wall -Wextra -Werror)

foreach(probe_fault RANGE 1 2)
    add_library(live_stack_preparation_fault_${probe_fault} SHARED
        src/live_stack_agent.cpp ${MAZEWALL_LIVE_CORE_SOURCES})
    target_include_directories(live_stack_preparation_fault_${probe_fault} PRIVATE include src ${JNI_INCLUDE_DIRS})
    target_compile_definitions(live_stack_preparation_fault_${probe_fault} PRIVATE
        MAZEWALL_LIVE_JNI_TEST MAZEWALL_LIVE_PREPARATION_FAULT=${probe_fault})
    target_compile_options(live_stack_preparation_fault_${probe_fault} PRIVATE -Wall -Wextra -Werror)
endforeach()

enable_testing()

add_executable(live_protected_image_close_test tests/live_protected_image_close_test.cpp)
target_include_directories(live_protected_image_close_test PRIVATE src include ${JNI_INCLUDE_DIRS})
target_compile_options(live_protected_image_close_test PRIVATE -Wall -Wextra -Werror)
target_link_options(live_protected_image_close_test PRIVATE -Wl,--wrap=close -Wl,--wrap=fstat)
add_test(NAME live_protected_image_close_test COMMAND live_protected_image_close_test)
set_tests_properties(live_protected_image_close_test PROPERTIES TIMEOUT 60 LABELS "host-excluded")

add_executable(live_java_observation_test tests/live_java_observation_test.cpp src/live_java_observation.cpp src/live_distribution_manifest.cpp)
target_include_directories(live_java_observation_test PRIVATE src ${JNI_INCLUDE_DIRS})
target_compile_options(live_java_observation_test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(live_java_observation_test PRIVATE ${JNI_LIBRARIES})
add_test(NAME live_java_observation_v2_test COMMAND live_java_observation_test "${CMAKE_CURRENT_SOURCE_DIR}/tests/live_startup_manifest_v2_valid.txt" --v2)
set_tests_properties(live_java_observation_v2_test PROPERTIES TIMEOUT 60)

add_executable(live_startup_capture_fault_test tests/live_startup_capture_fault_test.cpp src/live_startup_binding.cpp src/live_distribution_manifest.cpp src/live_startup_capture.cpp src/private_sha256.cpp)
target_include_directories(live_startup_capture_fault_test PRIVATE src)
target_compile_options(live_startup_capture_fault_test PRIVATE -Wall -Wextra -Werror)
target_link_options(live_startup_capture_fault_test PRIVATE -Wl,--wrap=open -Wl,--wrap=openat -Wl,--wrap=close -Wl,--wrap=fstat -Wl,--wrap=read)
add_test(NAME live_startup_capture_fault_v2_test COMMAND live_startup_capture_fault_test "${CMAKE_CURRENT_SOURCE_DIR}/tests/live_startup_manifest_v2_valid.txt" /tmp)
set_tests_properties(live_startup_capture_fault_v2_test PROPERTIES TIMEOUT 60)

add_executable(live_startup_binding_test tests/live_startup_binding_test.cpp src/live_startup_binding.cpp src/live_distribution_manifest.cpp src/live_startup_capture.cpp src/private_sha256.cpp)
target_include_directories(live_startup_binding_test PRIVATE src)
target_compile_options(live_startup_binding_test PRIVATE -Wall -Wextra -Werror)
add_test(NAME live_startup_binding_v2_test COMMAND live_startup_binding_test "${CMAKE_CURRENT_SOURCE_DIR}/tests/live_startup_manifest_v2_valid.txt" --v2)
set_tests_properties(live_startup_binding_v2_test PROPERTIES TIMEOUT 60)

add_executable(private_sha256_test tests/private_sha256_test.cpp src/private_sha256.cpp)
target_include_directories(private_sha256_test PRIVATE src)
target_compile_options(private_sha256_test PRIVATE -Wall -Wextra -Werror)
add_test(NAME private_sha256_test COMMAND private_sha256_test "${CMAKE_CURRENT_SOURCE_DIR}/tests/private_sha256_vectors.txt")
set_tests_properties(private_sha256_test PROPERTIES TIMEOUT 60)

add_library(live_stack_participant MODULE tests/live_stack_agent_test.cpp)
target_include_directories(live_stack_participant PRIVATE ${JNI_INCLUDE_DIRS})
target_compile_definitions(live_stack_participant PRIVATE MAZEWALL_LIVE_PARTICIPANT_TEST)
target_compile_options(live_stack_participant PRIVATE -Wall -Wextra -Werror)
add_custom_command(TARGET live_stack_participant POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E copy $<TARGET_FILE:live_stack_participant> "${CMAKE_CURRENT_BINARY_DIR}/renamed-participant.so")

add_executable(live_stack_preparation_test tests/live_stack_agent_test.cpp src/live_stack_context.cpp src/live_stack_checked_projection.cpp
    src/private_sha256.cpp src/live_startup_binding.cpp src/live_distribution_manifest.cpp
    src/live_startup_capture.cpp src/live_java_observation.cpp)
target_include_directories(live_stack_preparation_test PRIVATE include src ${JNI_INCLUDE_DIRS})
target_compile_definitions(live_stack_preparation_test PRIVATE MAZEWALL_LIVE_JNI_TEST MAZEWALL_LIVE_PREPARATION_TEST)
target_compile_options(live_stack_preparation_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(live_stack_preparation_test PRIVATE ${JNI_LIBRARIES})
foreach(probe_case false true throw pending prepared active dispatch-owner)
    add_test(NAME live_stack_agent_probe_preparation_${probe_case}
        COMMAND live_stack_preparation_test ${probe_case} "${CMAKE_CURRENT_BINARY_DIR}/live-stack-fixture.jar")
    set_tests_properties(live_stack_agent_probe_preparation_${probe_case} PROPERTIES TIMEOUT 90)
endforeach()

add_executable(live_stack_only_agent_test tests/live_stack_only_agent_test.cpp
    src/live_stack_context.cpp src/live_stack_checked_projection.cpp
    src/private_sha256.cpp src/live_startup_binding.cpp src/live_distribution_manifest.cpp
    src/live_startup_capture.cpp src/live_java_observation.cpp)
target_include_directories(live_stack_only_agent_test PRIVATE include src ${JNI_INCLUDE_DIRS})
target_compile_definitions(live_stack_only_agent_test PRIVATE MAZEWALL_LIVE_TEST)
target_compile_options(live_stack_only_agent_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(live_stack_only_agent_test PRIVATE ${CMAKE_DL_LIBS})
foreach(only_case options startup bind-exclusion guard guard-component guard-component-openat0
        capture-component capture-component-openat0)
    string(REPLACE "-" "_" only_name "${only_case}")
    add_test(NAME live_stack_only_${only_name} COMMAND live_stack_only_agent_test ${only_case})
    set_tests_properties(live_stack_only_${only_name} PROPERTIES TIMEOUT 60)
endforeach()
add_test(NAME live_stack_only_exports COMMAND live_stack_only_agent_test --exports $<TARGET_FILE:mazewall_live_stack>)
set_tests_properties(live_stack_only_exports PROPERTIES TIMEOUT 60)

add_executable(live_stack_context_test tests/live_stack_context_test.cpp src/live_stack_context.cpp)
target_include_directories(live_stack_context_test PRIVATE include)
target_compile_definitions(live_stack_context_test PRIVATE MAZEWALL_LIVE_TEST)
target_compile_options(live_stack_context_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(live_stack_context_test PRIVATE ${CMAKE_DL_LIBS})
add_test(NAME live_stack_context_test COMMAND live_stack_context_test)
foreach(live_case shutdown ids serial runtime binding helper hooks path-digest
        publish-shutdown publish-generation read-shutdown read-generation
        probe-shutdown probe-ids probe-serial probe-replacement)
    add_test(NAME live_stack_context_${live_case}_test COMMAND live_stack_context_test ${live_case})
    set_tests_properties(live_stack_context_${live_case}_test PROPERTIES TIMEOUT 60)
endforeach()
add_test(NAME live_stack_context_export_test COMMAND live_stack_context_test --exports $<TARGET_FILE:mazewall_live_stack>)
set_tests_properties(live_stack_context_test live_stack_context_export_test PROPERTIES TIMEOUT 60)

add_executable(live_stack_no_usdt_test tests/live_stack_no_usdt_test.cpp)
target_compile_options(live_stack_no_usdt_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME live_stack_no_usdt_test COMMAND live_stack_no_usdt_test $<TARGET_FILE:mazewall_live_stack>)

add_test(NAME live_stack_refuses_shared_option
    COMMAND /bin/sh -c "set +e; out=$('${Java_JAVA_EXECUTABLE}' '-agentpath:$<TARGET_FILE:mazewall_live_stack>=live-stack=shared' -version 2>&1); rc=$?; test $rc -ne 0 && printf '%s' \"$out\" | grep -q 'load rejected'")

get_filename_component(MAZEWALL_SOURCE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(AGENT_TEST_CLASSES "${CMAKE_CURRENT_BINARY_DIR}/agent-test-classes")
set(LIVE_TEST_CLASS "${AGENT_TEST_CLASSES}/dev/mazewall/ffi/internal/LiveStackContextWorkload.class")
set(LIVE_HELPER_SOURCE "${MAZEWALL_SOURCE_ROOT}/platform/src/main/java/dev/mazewall/ffi/internal/LiveStackBootstrap.java")
set(LIVE_HELPER_CLASS "${AGENT_TEST_CLASSES}/dev/mazewall/ffi/internal/LiveStackBootstrap.class")
set(LIVE_OBSERVER_SOURCE "${MAZEWALL_SOURCE_ROOT}/platform/src/main/java/dev/mazewall/ffi/internal/ProductionDeploymentVerifier.java")
set(LIVE_OBSERVER_CLASS "${AGENT_TEST_CLASSES}/dev/mazewall/ffi/internal/ProductionDeploymentVerifier.class")
set(LIVE_RETRANSFORM_CLASSES "${CMAKE_CURRENT_BINARY_DIR}/live-retransform-classes")
set(LIVE_RETRANSFORM_CLASS "${LIVE_RETRANSFORM_CLASSES}/dev/mazewall/ffi/internal/LiveRetransformAgent.class")
set(LIVE_RETRANSFORM_AGENT_JAR "${CMAKE_CURRENT_BINARY_DIR}/live-retransform-agent.jar")

add_custom_command(OUTPUT "${LIVE_RETRANSFORM_CLASS}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${LIVE_RETRANSFORM_CLASSES}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 25 -d "${LIVE_RETRANSFORM_CLASSES}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/LiveRetransformAgent.java"
    DEPENDS tests/LiveRetransformAgent.java VERBATIM)
add_custom_command(OUTPUT "${LIVE_RETRANSFORM_AGENT_JAR}"
    COMMAND "${Java_JAR_EXECUTABLE}" cfm "${LIVE_RETRANSFORM_AGENT_JAR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/live-retransform-agent.mf"
        -C "${LIVE_RETRANSFORM_CLASSES}" dev/mazewall/ffi/internal
    DEPENDS "${LIVE_RETRANSFORM_CLASS}" tests/live-retransform-agent.mf VERBATIM)
add_custom_target(live_retransform_agent_jar ALL DEPENDS "${LIVE_RETRANSFORM_AGENT_JAR}")

add_custom_command(OUTPUT "${LIVE_TEST_CLASS}" "${LIVE_HELPER_CLASS}" "${LIVE_OBSERVER_CLASS}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${AGENT_TEST_CLASSES}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 25 -cp "${LIVE_RETRANSFORM_AGENT_JAR}" -d "${AGENT_TEST_CLASSES}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/LiveStackContextWorkload.java"
        "${LIVE_HELPER_SOURCE}" "${LIVE_OBSERVER_SOURCE}"
    DEPENDS tests/LiveStackContextWorkload.java "${LIVE_HELPER_SOURCE}" "${LIVE_OBSERVER_SOURCE}" "${LIVE_RETRANSFORM_AGENT_JAR}" VERBATIM)
add_custom_target(live_stack_test_classes ALL
    DEPENDS "${LIVE_TEST_CLASS}" "${LIVE_HELPER_CLASS}" "${LIVE_OBSERVER_CLASS}")
add_dependencies(live_stack_test_classes live_retransform_agent_jar)

foreach(startup_case only missing loader mismatch annotated)
    add_test(NAME live_stack_agent_${startup_case}
        COMMAND "${Java_JAVA_EXECUTABLE}" -cp "${AGENT_TEST_CLASSES}"
            dev.mazewall.ffi.internal.LiveStackContextWorkload ${startup_case}
            $<TARGET_FILE:mazewall_live_stack_jni_test> "${AGENT_TEST_CLASSES}"
            "${CMAKE_CURRENT_BINARY_DIR}/live-startup-${startup_case}")
    set_tests_properties(live_stack_agent_${startup_case} PROPERTIES TIMEOUT 45)
endforeach()

set(LIVE_FIXTURE_JAR "${CMAKE_CURRENT_BINARY_DIR}/live-stack-fixture.jar")
foreach(probe_startup probe_true probe_throw)
    set(probe_fault 1)
    if(probe_startup MATCHES "^probe_throw")
        set(probe_fault 2)
    endif()
    add_test(NAME live_stack_agent_${probe_startup}
        COMMAND "${Java_JAVA_EXECUTABLE}" -cp "${AGENT_TEST_CLASSES}"
            dev.mazewall.ffi.internal.LiveStackContextWorkload ${probe_startup}
            $<TARGET_FILE:live_stack_preparation_fault_${probe_fault}> "${AGENT_TEST_CLASSES}"
            "${CMAKE_CURRENT_BINARY_DIR}/live-startup-${probe_startup}")
    set_tests_properties(live_stack_agent_${probe_startup} PROPERTIES TIMEOUT 45)
endforeach()

add_custom_command(OUTPUT "${LIVE_FIXTURE_JAR}"
    COMMAND "${Java_JAR_EXECUTABLE}" --create --file "${LIVE_FIXTURE_JAR}"
        -C "${AGENT_TEST_CLASSES}" dev/mazewall/ffi/internal
    DEPENDS "${LIVE_TEST_CLASS}" "${LIVE_HELPER_CLASS}" "${LIVE_OBSERVER_CLASS}" VERBATIM)
add_custom_target(live_stack_fixture_jar ALL DEPENDS "${LIVE_FIXTURE_JAR}")
add_dependencies(live_stack_fixture_jar live_stack_test_classes live_stack_participant)

set(LIVE_PREPARATION_CASES deployment enrollment enrollment_minimum deployment_negative deployment_absent_binding)
foreach(preparation_case IN LISTS LIVE_PREPARATION_CASES)
    add_test(NAME live_stack_agent_${preparation_case}
        COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism
            -XX:-EnableDynamicAgentLoading -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
            --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
            "-agentpath:$<TARGET_FILE:mazewall_live_stack>=live-stack=only"
            -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
            ${preparation_case} $<TARGET_FILE:mazewall_live_stack>
            "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
    set_tests_properties(live_stack_agent_${preparation_case} PROPERTIES TIMEOUT 90 LABELS "host-excluded")
endforeach()

add_test(NAME live_stack_agent_deployment_init_failure
    COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading
        -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
        --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
        "-agentpath:$<TARGET_FILE:mazewall_live_stack_jni_test>=live-stack=only"
        -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        deployment_init_failure $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
set_tests_properties(live_stack_agent_deployment_init_failure PROPERTIES TIMEOUT 90 LABELS "host-excluded")

foreach(jni_case deployment_projection_dispatch deployment_rebind_check deployment_rebind_commit enrollment_validation
        enrollment_rollback enrollment_retention enrollment_replacement enrollment_seal_race
        deployment_resolved_original deployment_resolved_dependency enrollment_helper_mutation
        enrollment_revocation enrollment_postseal_replacement deployment_rollback enrollment_null_reference
        guard_runtime guard_enable_failure)
    add_test(NAME live_stack_agent_${jni_case}
        COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading
            -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
            --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
            "-agentpath:$<TARGET_FILE:mazewall_live_stack_jni_test>=live-stack=only"
            -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
            ${jni_case} $<TARGET_FILE:mazewall_live_stack_jni_test>
            "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
    set_tests_properties(live_stack_agent_${jni_case} PROPERTIES TIMEOUT 90)
    if(NOT jni_case STREQUAL "deployment_projection_dispatch")
        set_tests_properties(live_stack_agent_${jni_case} PROPERTIES LABELS "host-excluded")
    endif()
endforeach()

add_test(NAME live_stack_agent_guard_fifo_only
    COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading
        -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
        --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
        "-agentpath:$<TARGET_FILE:mazewall_live_stack_jni_test>=live-stack=only"
        -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        guard_fifo_only $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
set_tests_properties(live_stack_agent_guard_fifo_only PROPERTIES TIMEOUT 90 LABELS "host-excluded")

add_test(NAME live_stack_agent_guard_fifo_openat_only
    COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading
        -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
        --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
        "-agentpath:$<TARGET_FILE:mazewall_live_stack_jni_test>=live-stack=only"
        -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        guard_fifo_openat_only $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
set_tests_properties(live_stack_agent_guard_fifo_openat_only PROPERTIES TIMEOUT 90 LABELS "host-excluded")

add_test(NAME live_stack_agent_retransform_only
    COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading
        -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
        --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
        "-agentpath:$<TARGET_FILE:mazewall_live_stack_jni_test>=live-stack=only"
        "-javaagent:${LIVE_RETRANSFORM_AGENT_JAR}"
        -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        retransform_only $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation"
        "${LIVE_RETRANSFORM_AGENT_JAR}")
set_tests_properties(live_stack_agent_retransform_only PROPERTIES TIMEOUT 90)

add_test(NAME live_stack_agent_retransform_refusal
    COMMAND "${Java_JAVA_EXECUTABLE}" -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        retransform_refusal $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation"
        "${LIVE_RETRANSFORM_AGENT_JAR}")
set_tests_properties(live_stack_agent_retransform_refusal PROPERTIES TIMEOUT 90)

add_test(NAME live_stack_agent_guard_error_path_only
    COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading
        -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
        --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
        "-agentpath:$<TARGET_FILE:mazewall_live_stack_jni_test>=live-stack=only"
        -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        guard_error_path_only $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
set_tests_properties(live_stack_agent_guard_error_path_only PROPERTIES TIMEOUT 90 LABELS "host-excluded")

add_test(NAME live_stack_agent_guard_hiding_only
    COMMAND "${Java_JAVA_EXECUTABLE}" -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading
        -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI
        --enable-native-access=ALL-UNNAMED --add-opens=java.base/sun.nio.fs=ALL-UNNAMED
        "-agentpath:$<TARGET_FILE:mazewall_live_stack_jni_test>=live-stack=only"
        -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        guard_hiding_only $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
set_tests_properties(live_stack_agent_guard_hiding_only PROPERTIES TIMEOUT 90 LABELS "host-excluded")

add_test(NAME live_stack_agent_deployment_launch_matrix
    COMMAND "${Java_JAVA_EXECUTABLE}" -cp "${LIVE_FIXTURE_JAR}" dev.mazewall.ffi.internal.LiveStackContextWorkload
        deployment_launch_matrix $<TARGET_FILE:mazewall_live_stack_jni_test>
        "${MAZEWALL_SOURCE_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/live-preparation")
set_tests_properties(live_stack_agent_deployment_launch_matrix PROPERTIES TIMEOUT 90)

add_executable(live_stack_projection_test tests/live_stack_projection_test.cpp src/live_stack_checked_projection.cpp)
target_compile_options(live_stack_projection_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME live_stack_projection_test COMMAND live_stack_projection_test)

add_library(mazewall_manifest_probe SHARED tools/live_manifest_probe.cpp src/private_sha256.cpp)
target_include_directories(mazewall_manifest_probe PRIVATE src ${JNI_INCLUDE_DIRS})
target_compile_options(mazewall_manifest_probe PRIVATE -Wall -Wextra -Werror)
target_link_libraries(mazewall_manifest_probe PRIVATE ${CMAKE_DL_LIBS})
set_target_properties(mazewall_manifest_probe PROPERTIES OUTPUT_NAME mazewall_manifest_probe)

add_executable(live_manifest_probe_v2_test tests/live_manifest_probe_v2_test.cpp src/live_startup_binding.cpp src/live_distribution_manifest.cpp src/live_startup_capture.cpp src/private_sha256.cpp)
target_include_directories(live_manifest_probe_v2_test PRIVATE src)
target_compile_options(live_manifest_probe_v2_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)

set(MANIFEST_PROBE_WORK "${CMAKE_CURRENT_BINARY_DIR}/manifest-probe-v2-test")
add_custom_command(
    OUTPUT "${MANIFEST_PROBE_WORK}/LiveManifestProbeDriver.class"
           "${MANIFEST_PROBE_WORK}/helper.jar"
           "${MANIFEST_PROBE_WORK}/enforcer.jar"
           "${MANIFEST_PROBE_WORK}/app.jar"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${MANIFEST_PROBE_WORK}/src/helper/dev/mazewall/ffi/internal"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${MANIFEST_PROBE_WORK}/src/enforcer/dev/mazewall/ffi/enforcer/internal"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${MANIFEST_PROBE_WORK}/classes/helper"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${MANIFEST_PROBE_WORK}/classes/enforcer"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${MANIFEST_PROBE_WORK}/out"
    COMMAND "${Java_JAVAC_EXECUTABLE}" -d "${MANIFEST_PROBE_WORK}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/LiveManifestProbeDriver.java"
    COMMAND /bin/sh -c "printf 'module dev.mazewall.platform { exports dev.mazewall.ffi.internal to dev.mazewall.enforcer; }' > '${MANIFEST_PROBE_WORK}/src/helper/module-info.java' && printf 'module dev.mazewall.enforcer { requires transitive dev.mazewall.platform; }' > '${MANIFEST_PROBE_WORK}/src/enforcer/module-info.java' && printf 'package dev.mazewall.ffi.internal; public class LiveStackBootstrap {}' > '${MANIFEST_PROBE_WORK}/src/helper/dev/mazewall/ffi/internal/LiveStackBootstrap.java' && printf 'package dev.mazewall.ffi.internal; public class ProductionDeploymentVerifier {}' > '${MANIFEST_PROBE_WORK}/src/helper/dev/mazewall/ffi/internal/ProductionDeploymentVerifier.java' && printf 'package dev.mazewall.ffi.internal; public class RealNativeStackContexts {}' > '${MANIFEST_PROBE_WORK}/src/helper/dev/mazewall/ffi/internal/RealNativeStackContexts.java' && printf 'package dev.mazewall.ffi.enforcer.internal; public class OwnedStackScopingBootstrap {}' > '${MANIFEST_PROBE_WORK}/src/enforcer/dev/mazewall/ffi/enforcer/internal/OwnedStackScopingBootstrap.java' && printf 'package dev.mazewall.ffi.enforcer.internal; public class OwnedStackScopingBootstrapKt {}' > '${MANIFEST_PROBE_WORK}/src/enforcer/dev/mazewall/ffi/enforcer/internal/OwnedStackScopingBootstrapKt.java'"
    COMMAND "${Java_JAVAC_EXECUTABLE}" -d "${MANIFEST_PROBE_WORK}/classes/helper"
        "${MANIFEST_PROBE_WORK}/src/helper/module-info.java"
        "${MANIFEST_PROBE_WORK}/src/helper/dev/mazewall/ffi/internal/LiveStackBootstrap.java"
        "${MANIFEST_PROBE_WORK}/src/helper/dev/mazewall/ffi/internal/ProductionDeploymentVerifier.java"
        "${MANIFEST_PROBE_WORK}/src/helper/dev/mazewall/ffi/internal/RealNativeStackContexts.java"
    COMMAND "${Java_JAR_EXECUTABLE}" cf "${MANIFEST_PROBE_WORK}/helper.jar" -C "${MANIFEST_PROBE_WORK}/classes/helper" .
    COMMAND "${Java_JAVAC_EXECUTABLE}" --module-path "${MANIFEST_PROBE_WORK}/helper.jar" -d "${MANIFEST_PROBE_WORK}/classes/enforcer"
        "${MANIFEST_PROBE_WORK}/src/enforcer/module-info.java"
        "${MANIFEST_PROBE_WORK}/src/enforcer/dev/mazewall/ffi/enforcer/internal/OwnedStackScopingBootstrap.java"
        "${MANIFEST_PROBE_WORK}/src/enforcer/dev/mazewall/ffi/enforcer/internal/OwnedStackScopingBootstrapKt.java"
    COMMAND "${Java_JAR_EXECUTABLE}" cf "${MANIFEST_PROBE_WORK}/enforcer.jar" -C "${MANIFEST_PROBE_WORK}/classes/enforcer" .
    COMMAND "${Java_JAR_EXECUTABLE}" cf "${MANIFEST_PROBE_WORK}/app.jar" -C "${MANIFEST_PROBE_WORK}" LiveManifestProbeDriver.class
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/LiveManifestProbeDriver.java"
    VERBATIM
)
add_custom_target(manifest_probe_v2_fixtures ALL DEPENDS "${MANIFEST_PROBE_WORK}/helper.jar" "${MANIFEST_PROBE_WORK}/enforcer.jar" "${MANIFEST_PROBE_WORK}/app.jar")
add_test(
    NAME live_manifest_probe_v2_test
    COMMAND /bin/sh -c "set -e; printf 'out_dir=${MANIFEST_PROBE_WORK}/out\\ntarget_agent=$<TARGET_FILE:mazewall_live_stack>\\nsource=probe:ctest\\nmp_role=0:helper\\nmp_role=1:enforcer\\ncp_role=0:app_jar\\nwitness=dev.mazewall.ffi.internal.LiveStackBootstrap:helper\\nwitness=dev.mazewall.ffi.internal.ProductionDeploymentVerifier:helper\\nwitness=dev.mazewall.ffi.internal.RealNativeStackContexts:helper\\nwitness=dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap:enforcer\\nwitness=dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt:enforcer\\n' > '${MANIFEST_PROBE_WORK}/spec.conf'; '${Java_JAVA_EXECUTABLE}' -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI --enable-native-access=dev.mazewall.platform --illegal-native-access=deny --sun-misc-unsafe-memory-access=deny --add-modules=dev.mazewall.enforcer '--module-path=${MANIFEST_PROBE_WORK}/helper.jar:${MANIFEST_PROBE_WORK}/enforcer.jar' --add-opens=java.base/sun.nio.fs=dev.mazewall.enforcer '-agentpath:$<TARGET_FILE:mazewall_manifest_probe>=${MANIFEST_PROBE_WORK}/spec.conf' -cp '${MANIFEST_PROBE_WORK}/app.jar' LiveManifestProbeDriver dev.mazewall.ffi.internal.LiveStackBootstrap dev.mazewall.ffi.internal.ProductionDeploymentVerifier dev.mazewall.ffi.internal.RealNativeStackContexts dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt; '$<TARGET_FILE:live_manifest_probe_v2_test>' '${MANIFEST_PROBE_WORK}/out'"
)
set_tests_properties(live_manifest_probe_v2_test PROPERTIES TIMEOUT 60)
add_test(
    NAME live_manifest_probe_v2_custom_live_dir_test
    COMMAND /bin/sh -c "set -e; mkdir -p '${MANIFEST_PROBE_WORK}/out-custom'; printf 'out_dir=${MANIFEST_PROBE_WORK}/out-custom\\nlive_dir=/opt/mazewall-probe-test/live\\ntarget_agent=$<TARGET_FILE:mazewall_live_stack>\\nsource=probe:ctest-custom\\nmp_role=0:helper\\nmp_role=1:enforcer\\ncp_role=0:app_jar\\nwitness=dev.mazewall.ffi.internal.LiveStackBootstrap:helper\\nwitness=dev.mazewall.ffi.internal.ProductionDeploymentVerifier:helper\\nwitness=dev.mazewall.ffi.internal.RealNativeStackContexts:helper\\nwitness=dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap:enforcer\\nwitness=dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt:enforcer\\n' > '${MANIFEST_PROBE_WORK}/spec-custom.conf'; '${Java_JAVA_EXECUTABLE}' -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI --enable-native-access=dev.mazewall.platform --illegal-native-access=deny --sun-misc-unsafe-memory-access=deny --add-modules=dev.mazewall.enforcer '--module-path=${MANIFEST_PROBE_WORK}/helper.jar:${MANIFEST_PROBE_WORK}/enforcer.jar' --add-opens=java.base/sun.nio.fs=dev.mazewall.enforcer '-agentpath:$<TARGET_FILE:mazewall_manifest_probe>=${MANIFEST_PROBE_WORK}/spec-custom.conf' -cp '${MANIFEST_PROBE_WORK}/app.jar' LiveManifestProbeDriver dev.mazewall.ffi.internal.LiveStackBootstrap dev.mazewall.ffi.internal.ProductionDeploymentVerifier dev.mazewall.ffi.internal.RealNativeStackContexts dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt; '$<TARGET_FILE:live_manifest_probe_v2_test>' '${MANIFEST_PROBE_WORK}/out-custom' --live-dir /opt/mazewall-probe-test/live"
)
set_tests_properties(live_manifest_probe_v2_custom_live_dir_test PROPERTIES TIMEOUT 60)
add_test(
    NAME live_manifest_probe_v2_autodetect_test
    COMMAND /bin/sh -c "set -e; mkdir -p '${MANIFEST_PROBE_WORK}/out-auto'; printf 'out_dir=${MANIFEST_PROBE_WORK}/out-auto\\nlive_dir=/opt/mazewall-autodetect/live\\ntarget_agent=$<TARGET_FILE:mazewall_live_stack>\\nsource=probe:ctest-auto\\n' > '${MANIFEST_PROBE_WORK}/spec-auto.conf'; '${Java_JAVA_EXECUTABLE}' -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI -XX:+UseG1GC -XX:MaxRAMPercentage=75.0 -Xlog:gc=info:stdout:time,level,tags -Dapp.env=ctest --enable-native-access=dev.mazewall.platform --illegal-native-access=deny --sun-misc-unsafe-memory-access=deny --add-modules=dev.mazewall.enforcer '--module-path=${MANIFEST_PROBE_WORK}/helper.jar:${MANIFEST_PROBE_WORK}/enforcer.jar' --add-opens=java.base/sun.nio.fs=dev.mazewall.enforcer '-agentpath:$<TARGET_FILE:mazewall_manifest_probe>=${MANIFEST_PROBE_WORK}/spec-auto.conf' -cp '${MANIFEST_PROBE_WORK}/app.jar' LiveManifestProbeDriver; '$<TARGET_FILE:live_manifest_probe_v2_test>' '${MANIFEST_PROBE_WORK}/out-auto' --live-dir /opt/mazewall-autodetect/live"
)
set_tests_properties(live_manifest_probe_v2_autodetect_test PROPERTIES TIMEOUT 60)
add_test(
    NAME live_manifest_probe_v2_forbidden_env_test
    COMMAND /bin/sh -c "set -e; for pair in 'JAVA_TOOL_OPTIONS=-Dfoo=1' 'JDK_JAVA_OPTIONS=-Dfoo=1' '_JAVA_OPTIONS=-Dfoo=1' 'LD_PRELOAD=/nonexistent/mw-probe-test.so' 'LD_AUDIT=/nonexistent/mw-probe-test.so'; do var=\${pair%%=*}; val=\${pair#*=}; out='${MANIFEST_PROBE_WORK}/out-env-'\"\$var\"; rm -rf \"\$out\"; mkdir -p \"\$out\"; printf 'out_dir=%s\\ntarget_agent=$<TARGET_FILE:mazewall_live_stack>\\nsource=probe:ctest-env\\n' \"\$out\" > \"\$out/spec.conf\"; if env \"\$var=\$val\" '${Java_JAVA_EXECUTABLE}' -XX:+DisableAttachMechanism -XX:-EnableDynamicAgentLoading -Xshare:off -XX:+UnlockExperimentalVMOptions -XX:-EnableJVMCI --enable-native-access=dev.mazewall.platform --illegal-native-access=deny --sun-misc-unsafe-memory-access=deny --add-modules=dev.mazewall.enforcer '--module-path=${MANIFEST_PROBE_WORK}/helper.jar:${MANIFEST_PROBE_WORK}/enforcer.jar' --add-opens=java.base/sun.nio.fs=dev.mazewall.enforcer '-agentpath:$<TARGET_FILE:mazewall_manifest_probe>='\"\$out/spec.conf\" -cp '${MANIFEST_PROBE_WORK}/app.jar' LiveManifestProbeDriver >\"\$out/stdout\" 2>\"\$out/stderr\"; then echo \"FAIL: probe succeeded with \$var\"; exit 1; fi; grep -Fq \"forbidden startup environment variable set: \$var\" \"\$out/stderr\" || { echo \"FAIL: missing error for \$var:\"; cat \"\$out/stderr\"; exit 1; }; test ! -e \"\$out/distribution.v1\" || { echo \"FAIL: distribution.v1 emitted with \$var\"; exit 1; }; done; echo 'live_manifest_probe_v2_forbidden_env_test: passed'"
)
set_tests_properties(live_manifest_probe_v2_forbidden_env_test PROPERTIES TIMEOUT 60)

add_custom_target(mazewall_sanitizer_tests
    DEPENDS
        private_sha256_test
        live_startup_binding_test
        live_startup_capture_fault_test
        live_stack_context_test
        live_stack_only_agent_test
        live_stack_no_usdt_test
        live_stack_projection_test
        mazewall_live_stack)

set(MAZEWALL_SANITIZER_CTESTS
    private_sha256_test
    live_startup_binding_v2_test
    live_startup_capture_fault_v2_test
    live_stack_only_options
    live_stack_only_startup
    live_stack_only_bind_exclusion
    live_stack_only_guard
    live_stack_only_guard_component
    live_stack_only_guard_component_openat0
    live_stack_only_capture_component
    live_stack_only_capture_component_openat0
    live_stack_only_exports
    live_stack_context_test
    live_stack_context_shutdown_test
    live_stack_context_ids_test
    live_stack_context_serial_test
    live_stack_context_runtime_test
    live_stack_context_binding_test
    live_stack_context_helper_test
    live_stack_context_hooks_test
    live_stack_context_publish-shutdown_test
    live_stack_context_publish-generation_test
    live_stack_context_read-shutdown_test
    live_stack_context_read-generation_test
    live_stack_context_probe-shutdown_test
    live_stack_context_probe-ids_test
    live_stack_context_probe-serial_test
    live_stack_context_probe-replacement_test
    live_stack_context_export_test
    live_stack_no_usdt_test
    live_stack_projection_test)

foreach(sanitizer_test IN LISTS MAZEWALL_SANITIZER_CTESTS)
    set_property(TEST "${sanitizer_test}" APPEND PROPERTY LABELS "sanitizer")
endforeach()
