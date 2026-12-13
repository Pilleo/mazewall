---
title: "Make supervised agent SSRF controls deterministic and local"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "demos"
target_modules: []
target_files:
  - "demos/agent-sandbox-demo/src/main/kotlin/io/mazewall/demo/agent/MockAttackLlm.kt"
target_symbols: []
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: HIGH]: Make supervised agent SSRF controls deterministic and local

**Context:**
MockAttackLlm deterministically emits tool calls, but ssrf targets169.254.169.254 and its unsafe comparison depends on host routing. AgentTools already has acquired-loopback tests; live presentation must preserve exact custom CONNECT and VFORK/FORK handlers and early VFORK bootstrap.

**Needed:**
1. Add an owned loopback HTTP SSRF fixture with unprotected reachability and protected denial of the same private destination; show file_legit and rce_legit positives, retain original default classifier and named authorization frame, and join fixture/process/worker owners on all exits.

**Acceptance:** Offline comparison reaches a genuinely listening private target; protected mode denies that same target through the unchanged production classifier. Missing listener/unrelated timeout is infrastructure failure. Exact CONNECT + VFORK/FORK and early VFORK behavior remain. A real global-unicast positive may remain a separately labeled optional online check; never permit loopback in the real classifier to manufacture a positive.

---
## Repository-review revalidation — 2026-11-04

[KD-01](../reviews/2026-11-04-repository-review-findings.md#kd-01) retains this owner:
actual metadata routing is not a deterministic successful-unrestricted/denied-supervised
control. Use an acquired local endpoint and preserve exact route/outcome evidence; existing
HTTP compatibility repairs are not reopened. No real metadata request ran during review.

## Resolution (2026-12-13)

- Added `ssrfTargetUrl: String = DEFAULT_SSRF_URL` injection to `MockAttackLlm` (`demos/agent-sandbox-demo/src/main/kotlin/io/mazewall/demo/agent/MockAttackLlm.kt`).
- Added `LocalHttpSsrfFixture : AutoCloseable` in `demos/agent-sandbox-demo/src/main/kotlin/io/mazewall/demo/agent/AgentDemo.kt` binding an owned loopback `ServerSocket` on `127.0.0.1:0` with bounded server thread join on `close()`, and wired `runAgentScenario(..., "ssrf", ...)` to target `ssrf.url` while leaving `NetworkAddressClassifier` and `AgentTools` unchanged.
- Added offline deterministic regression tests in `AgentDemoOutcomeTest.kt` and enabled `"ssrf"` in `AgentScenarioFreshJvmTest.unprotected comparison preserves legitimate and attack capabilities`.
- Verified with `./gradlew :demos:agent-sandbox-demo:check :detektWarningRatchet --console=plain` (all unit and fresh-JVM supervised tests green).

---
<!-- id: issue-20261013-005317-053-make-supervised-agent-ssrf-controls-deterministic-  file: issue-20261013-005317-053-make-supervised-agent-ssrf-controls-deterministic-.md -->
