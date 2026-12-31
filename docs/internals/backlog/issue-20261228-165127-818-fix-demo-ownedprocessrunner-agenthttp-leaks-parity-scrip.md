---
title: "Fix demo OwnedProcessRunner/AgentHttp leaks, parity script TMP_DIR leak, and wire 5 orphaned CI script tests"
severity: "LOW"
status: "open"
dependencies: []
component: "demos-scripts-ci"
target_files:
  - "demos/cli-demo/src/main/kotlin/demo/OwnedProcessRunner.kt"
  - "demos/agent-sandbox-demo/src/main/kotlin/dev/mazewall/demo/agent/OwnedProcessRunner.kt"
  - "demos/agent-sandbox-demo/src/main/kotlin/dev/mazewall/demo/agent/AgentHttp.kt"
  - "scripts/verify-cross-profiler-parity.sh"
  - ".github/workflows/ci.yml"
target_symbols:
  - "finishOutput"
open_questions: false
---

# [LOW] Fix demo OwnedProcessRunner/AgentHttp leaks, parity script TMP_DIR leak, and wire 5 orphaned CI script tests

**Context:** Wave 5 audits (#417 item 4, #420 items 9-11, 13) found low-severity hygiene issues across demos, scripts, and CI: (1) demos/cli-demo/src/main/kotlin/demo/OwnedProcessRunner.kt:48-53 omits closing process stdin/stdout/stderr on rollback when executor creation/submit throws (leaking 3 pipe FDs). (2) OwnedProcessRunner.finishOutput() in both cli-demo (lines 183-185) and agent-sandbox-demo (lines 273-275) uses runCatching around stream close, swallowing java.lang.Error into InfrastructureFailure. (3) demos/agent-sandbox-demo/.../AgentHttp.kt:21,36 uses readTimeout = 0 and unbounded readBytes(). (4) scripts/verify-cross-profiler-parity.sh:55-90 registers trap cleanup EXIT INT TERM at line 90 after early exits at lines 72 and 76, leaking TMP_DIR. (5) Five script regression tests are never executed in any workflow (.github/workflows/ci.yml:832-840): scripts/test_adkw_parallel.py, scripts/tests/git_hook_docs_only_test.sh, scripts/tests/gradlew_polite_test.sh, scripts/tests/measure_gradle_test.sh, scripts/tests/refactor_first_runner_test.sh.

**Needed:** Verify with ./gradlew :demos:cli-demo:test :demos:agent-sandbox-demo:test and bash -n scripts/verify-cross-profiler-parity.sh.

---
<!-- id: issue-20261228-165127-818-fix-demo-ownedprocessrunner-agenthttp-leaks-parity-scrip  file: issue-20261228-165127-818-fix-demo-ownedprocessrunner-agenthttp-leaks-parity-scrip.md -->
