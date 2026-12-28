---
title: "Fix :profiler-jvmti-ebpf native C++ deadlocks/UAF, test-fault guards, runLive leak, and detekt enrollment"
severity: "HIGH"
status: "open"
dependencies: []
component: "profiler-jvmti-ebpf"
target_files:
  - "profiler-jvmti-ebpf/native/src/agent.cpp"
  - "profiler-jvmti-ebpf/native/src/stack_slot_agent.cpp"
  - "profiler-jvmti-ebpf/native/include/stack_slot_table.hpp"
  - "profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/agent/JvmtiOnlyProfiler.kt"
  - "profiler-jvmti-ebpf/src/test/kotlin/io/mazewall/profiler/jvmtiebpf/engine/TierEBoundaryDiagnosticsTest.kt"
  - "build-logic/src/main/kotlin/mazewall.quality-conventions.gradle.kts"
target_symbols:
  - "Agent_OnUnload"
  - "Agent_OnLoad"
  - "enter_boundary"
  - "runLive"
open_questions: false
---

# [HIGH] Fix :profiler-jvmti-ebpf native C++ deadlocks/UAF, test-fault guards, runLive leak, and detekt enrollment

**Context:** Wave 5 audits (#417 item 11, #421 item 4, #422 items 1-4) found five issues in :profiler-jvmti-ebpf: (1) agent.cpp:2572-2575,2579-2601,2609-2613 request_live_publication() and stop_live_publisher() mutate atomic predicates and call live_publisher_wakeup.notify_one() without holding live_publisher_wait_mutex, causing lost wakeup / Agent_OnUnload() hang in join(). (2) stack_slot_agent.cpp:65,201-297,586-607,612-618 g_state is a raw non-atomic pointer deleted immediately in Agent_OnUnload() while wrap_* threads may dereference it; Agent_OnLoad() rollback deletes g_state without clearing registered JVMTI callbacks first. (3) stack_slot_agent.cpp:201-297 & stack_slot_table.hpp:214-235,364-385 reentrant enter_boundary() acquires the same TLS slot and the inner SlotScope destructor clears MW_SLOT_FLAG_ACTIVE and depth for the outer frame. (4) agent.cpp:1270-1279,2690-2709 compiles force-exec-once (execv("/bin/sh", ...)), fail-alloc, capture-failure-gate, and callback-suppression-probe into production with no #ifdef guard. (5) JvmtiOnlyProfiler.kt:100-101 runLive calls unbounded process.waitFor() with no destroyForcibly() cleanup on interrupt. (6) :profiler-jvmti-ebpf is omitted from coreDetektTestModules (mazewall.quality-conventions.gradle.kts:35,47,57-75), allowing TierEBoundaryDiagnosticsTest.kt (1073 LOC) to exceed detekt-test MaxFileLength (1000).

**Needed:** Verify with ./gradlew -PincludeJvmtiEbpfProfiler=true :profiler-jvmti-ebpf:test :profiler-jvmti-ebpf:detektMain :profiler-jvmti-ebpf:detektTest.

---
<!-- id: issue-20261228-165127-561-fix-profiler-jvmti-ebpf-native-c-deadlocks-uaf-test-faul  file: issue-20261228-165127-561-fix-profiler-jvmti-ebpf-native-c-deadlocks-uaf-test-faul.md -->
