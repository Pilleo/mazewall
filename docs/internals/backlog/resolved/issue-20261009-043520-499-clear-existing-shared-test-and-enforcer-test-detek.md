---
title: "Clear existing shared-test and enforcer test Detekt errors without weakening native verification"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "core"
target_modules: []
target_files:
  - "src/sharedTest/kotlin/io/mazewall/IsolatedProcessTester.kt"
target_symbols:
  - "IsolatedProcessTester"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Clear existing shared-test and enforcer test Detekt errors without weakening native verification

**Context:**
Focused descriptor-guard verification reveals17 shared-test and22 enforcer test Detekt error findings (17 overlap): exception type checks/broad catches and swallowed exceptions in isolation/JVM-floor/container fixtures, default locale/test health exception, generic test exceptions and unreachable fixture code. Exact unchanged-file evidence retained in maze-scanner-7/detekt-error-evidence.txt and XML. Aggregate warning ratchet passes; full focused command fails. Do not waive errors, alter inventories/configuration, remove checks or inflate native budgets.

**Needed:**
1. Declare exact evidence-listed file scope, preserve fatal-first acquisition/cleanup ownership, interruption/cancellation semantics and existing native assertions, clear actual error causes with focused checks and independent review before final combined acceptance.

**Verification update (2026-12-04):**
`:detektSharedTest` reports zero errors. The Enforcer analysis found three remaining errors in the historical fixture set, all in the no-new-privileges test doubles in `PureJavaBpfEngineReproductionTest`. The doubles now handle the sealed command cases explicitly, and all seven focused tests and Enforcer test formatting passed. The updated Enforcer report has zero errors in the historical fixture set.

`:enforcer:detektTest` still reports 12 errors in the newer confined-helper, prepared-close and Landlock, packaged scoping, and process-filter installer fixtures. Keep this item open until the combined test analysis passes.

## Verification (2026-12-04)

The twelve remaining Enforcer test Detekt errors were removed across eight fixtures. The changes preserve exhaustive command handling, failure causes, interruption, existing assertions, and the original cleanup owners. Both `:detektSharedTest` and `:enforcer:detektTest` report zero errors, Enforcer test formatting passed, and the seven affected test classes report 251 cases with zero failures, errors, or skips.

---
<!-- id: issue-20261009-043520-499-clear-existing-shared-test-and-enforcer-test-detek  file: issue-20261009-043520-499-clear-existing-shared-test-and-enforcer-test-detek.md -->
