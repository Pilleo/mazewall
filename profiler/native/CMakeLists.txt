cmake_minimum_required(VERSION 3.20)
project(mazewall_stack_slot_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(JNI REQUIRED)
find_package(Java REQUIRED COMPONENTS Development)
find_package(Threads REQUIRED)

option(MAZEWALL_ENABLE_SANITIZERS "Build native C++ targets with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(MAZEWALL_ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
endif()

# Architecture B: unprivileged JVMTI seqlock TLS slot agent (zero eBPF/USDT/MZSD/MZSE).
set(STACK_SLOT_VERSION_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/stack_slot.map")
add_library(mazewall_stack_slot SHARED src/stack_slot_agent.cpp)
target_include_directories(mazewall_stack_slot PRIVATE include ${JNI_INCLUDE_DIRS})
target_compile_options(mazewall_stack_slot PRIVATE -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden)
target_link_options(mazewall_stack_slot PRIVATE -Wl,--build-id=sha1 "-Wl,--version-script=${STACK_SLOT_VERSION_SCRIPT}")
set_target_properties(mazewall_stack_slot PROPERTIES OUTPUT_NAME mazewall_stack_slot LINK_DEPENDS "${STACK_SLOT_VERSION_SCRIPT}")

enable_testing()

add_executable(stack_slot_table_test tests/stack_slot_table_test.cpp)
target_include_directories(stack_slot_table_test PRIVATE include)
target_compile_options(stack_slot_table_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(stack_slot_table_test PRIVATE Threads::Threads)
add_test(NAME stack_slot_table_test COMMAND stack_slot_table_test)

add_executable(stack_slot_export_test tests/stack_slot_export_test.cpp)
target_compile_options(stack_slot_export_test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME stack_slot_export_test COMMAND stack_slot_export_test $<TARGET_FILE:mazewall_stack_slot>)

set(AGENT_TEST_CLASSES "${CMAKE_CURRENT_BINARY_DIR}/agent-test-classes")
add_custom_command(
    OUTPUT "${AGENT_TEST_CLASSES}/StackSlotAgentWorkload.class"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${AGENT_TEST_CLASSES}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 25 -d "${AGENT_TEST_CLASSES}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/StackSlotAgentWorkload.java"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/StackSlotAgentWorkload.java"
    VERBATIM
)
add_custom_command(
    OUTPUT "${AGENT_TEST_CLASSES}/StackSlotRedefinitionWorkload.class"
           "${AGENT_TEST_CLASSES}/StackSlotRedefinitionAgent.class"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${AGENT_TEST_CLASSES}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" --release 25 -d "${AGENT_TEST_CLASSES}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/StackSlotRedefinitionWorkload.java"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/StackSlotRedefinitionAgent.java"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/StackSlotRedefinitionWorkload.java"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/StackSlotRedefinitionAgent.java"
    VERBATIM
)
add_custom_command(
    OUTPUT "${AGENT_TEST_CLASSES}/redefinition-agent.jar"
    COMMAND "${Java_JAR_EXECUTABLE}" cfm "${AGENT_TEST_CLASSES}/redefinition-agent.jar"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/redefinition-agent.mf"
        -C "${AGENT_TEST_CLASSES}" StackSlotRedefinitionAgent.class
    DEPENDS "${AGENT_TEST_CLASSES}/StackSlotRedefinitionAgent.class"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/redefinition-agent.mf"
    VERBATIM
)
add_custom_target(stack_slot_test_classes ALL DEPENDS
    "${AGENT_TEST_CLASSES}/StackSlotAgentWorkload.class"
    "${AGENT_TEST_CLASSES}/redefinition-agent.jar")

add_test(
    NAME stack_slot_checked_jni_test
    COMMAND /bin/sh -c "set -eu; tmp=$(mktemp -d); chmod 0700 \"$tmp\"; trap 'rm -rf \"$tmp\"' EXIT; \"$1\" -Xcheck:jni \"-agentpath:$2=bootstrap=$tmp/bootstrap.mwss\" -cp \"$3\" StackSlotAgentWorkload"
        stack_slot_checked_jni_test
        "${Java_JAVA_EXECUTABLE}"
        $<TARGET_FILE:mazewall_stack_slot>
        "${AGENT_TEST_CLASSES}"
)
set_tests_properties(stack_slot_checked_jni_test PROPERTIES
    PASS_REGULAR_EXPRESSION "stack-slot-workload: status=PASS"
    FAIL_REGULAR_EXPRESSION "JNI call made with exception pending|FATAL ERROR in native method"
    TIMEOUT 30)

add_test(
    NAME stack_slot_redefinition_test
    COMMAND /bin/sh -c "set -eu; tmp=$(mktemp -d); chmod 0700 \"$tmp\"; trap 'rm -rf \"$tmp\"' EXIT; \"$1\" \"-javaagent:$3/redefinition-agent.jar\" \"-agentpath:$2=bootstrap=$tmp/bootstrap.mwss\" -cp \"$3\" StackSlotRedefinitionWorkload"
        stack_slot_redefinition_test
        "${Java_JAVA_EXECUTABLE}"
        $<TARGET_FILE:mazewall_stack_slot>
        "${AGENT_TEST_CLASSES}"
)
set_tests_properties(stack_slot_redefinition_test PROPERTIES
    PASS_REGULAR_EXPRESSION "redefinition-fixture: status=PASS"
    TIMEOUT 30)

add_custom_target(mazewall_sanitizer_tests
    DEPENDS
        stack_slot_table_test
        stack_slot_export_test
        mazewall_stack_slot)

foreach(sanitizer_test stack_slot_table_test stack_slot_export_test)
    set_property(TEST "${sanitizer_test}" APPEND PROPERTY LABELS "sanitizer")
endforeach()
