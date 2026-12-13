---
title: "Bound mutation worker memory before isolating CI mutation validation"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "ci"
target_modules: []
target_files:
  - ".github/workflows/ci.yml"
  - "enforcer/build.gradle.kts"
  - "platform/build.gradle.kts"
  - "profiler/build.gradle.kts"
  - "gradle/pitest-limits.gradle"
  - "gradle.properties"
  - "scripts/ci_resource_probe.py"
  - "scripts/tests/test_ci_resource_probe.py"
  - "buildSrc/build.gradle.kts"
  - "buildSrc/src/test/java/io/mazewall/build/PitestLimitsFunctionalTest.java"
  - "buildSrc/src/test/java/io/mazewall/build/VerificationActionsTest.java"
  - "buildSrc/src/main/kotlin/io/mazewall/build/CheckCiCachePolicy.kt"
  - "buildSrc/src/verification/kotlin/io/mazewall/build/CiCachePolicyTest.kt"
  - "CONTRIBUTING.md"
  - "docs/internals/designs/core/testing-strategy.md"
target_symbols: []
open_questions: false
needs_kernel: false
core_lock: true
effort: "medium"
autonomy: "supervised"
has_side_effects: true
---

# 🟡 [Severity: MEDIUM]: Bound mutation worker memory before isolating CI mutation validation

**Context:**
Planning-only operator request to improve CI without repeating memory exhaustion. Current CI passes -Pmazewall.pitest.threads=2, but enforcer and platform read System.getProperty(pitest.threads) and default4; profiler alone honors the project property. Two Gradle task workers may overlap module PIT processes. Normalize settings and bound per-runner concurrency before moving mutation work to a separate required runner. Preserve all mutation targets, thresholds, native freshness and exact-head publication gating. No implementation or merge authorized by this plan.

**Needed:**
1. Write and review memory-bounded CI specification and execution plan with precise tests, budgets and rollout gates.
2. Implement bounded settings, collect real memory evidence and only then isolate the serial three-module mutation lane on a separate runner.

## Planning checkpoint

Proposed spec: [memory-bounded mutation CI](../../superpowers/specs/2026-10-20-memory-bounded-ci-design.md).
Implementation plan: [memory-bounded CI](../../superpowers/plans/2026-10-20-memory-bounded-ci.md).
The operator approved both and explicitly selected subagent implementation on
20October2026, superseding the earlier inline method. Use task-scoped reviews
and a final whole-change review; approval does not authorize a merge.

The initial scope is mutation configuration, memory qualification and a separate
runner with a fail-closed required-check join. Build-tool lifecycle decoupling,
kernel sharding and additional cache archives remain separate follow-ups. The
new runner requires at least2GiB measured headroom, unchanged mutation floors and
zero OOM-kill increase. Heap limits are proposed caps, not an unmeasured guarantee.

## Implementation evidence (in progress)

- Task1 `d7cdaf63`: one shared Groovy Gradle limits script, real project/system
  override tests, configuration-cache changes and unchanged target/floor checks.
  Focused tests passed; task-scoped spec and quality review passed. The redundant
  root property was removed to preserve legacy `-Dpitest.threads` behavior.
- Task2 initial `1821ecf4`:32 unit tests passed; a real serial three-module mutation
  run passed all unchanged thresholds, with15,308,599,296bytes minimum sampled
  local headroom and zero new OOM kills. Later parser/cancellation corrections
  had unit/live-smoke/replay coverage rather than a repeat mutation workload.
- Task2 review found a late-cancellation finalization race. Fix `0cae7925` adds
  both dedicated RED/GREEN regressions; all34 unit tests and a final-code live
  smoke pass. Scoped re-review confirms the finding addressed, spec PASS and
  quality APPROVE. This checkpoint is not hosted final-code acceptance.
- Task3 `dbc4d084` plus minor-name alignment `27016eb1`: isolated host mutation
  runner, stable fail-closed required-check join and cache-output forwarding.
  Focused policy/root-policy/TestKit tests, actual YAML/base comparison and25
  real-shell prerequisite combinations pass. Task review found only the corrected
  display-name mismatch; whole-branch review will verify the final range.
- Complete local build on `27016eb1` passes:286 tasks in22m21s,212 executed,
  12 from cache and62 up-to-date. The final Python34-test rerun, backlog validation
  and whitespace checks pass. This is local verification, not a CI speed result.
- Final whole-branch review and cold/warm hosted memory qualification remain
  pending. PR545 is still the unmerged prerequisite; no implicit merge or
  branch-protection change is authorized.

## Reviewed local completion checkpoint

Whole-branch review found detached Gradle daemon/workers outside launcher-group
cleanup and malformed YAML indentation. `392ad367` fixes both with invocation-owned
Linux subreaper/pidfd retirement; the real independent Gradle cancellation fixture
proves launcher/daemon/worker exit while unrelated work survives. Strict YAML parses.

Scoped re-review identified a new sampling gap during retirement. The operator
authorized the additional focused correction; `e159fca8` observes primary completion,
continues one-second sampling through the same bounded cleanup, and retains the
post-retirement sample. Two false-pass scenarios were observed RED then GREEN.
Re-review marks all findings addressed, spec PASS and quality APPROVE.

Final local optional build on `e159fca8` passes in4m33s (271tasks,31 executed,
240 up-to-date; configuration cache reused). All41 Python tests pass, as do
backlog, strict YAML/link and whitespace checks. These are local, not CI timings.
Historical mutation evidence above is not relabelled as final-code load evidence.

Hosted cold/warm final-code memory/load qualification remains outstanding. Keep
this issue open and the follow-up draft while PR545 remains the unmerged base.
No merge, publication, CI speed claim or memory-exhaustion guarantee is implied.

---
## Repository-review prerequisite/provenance — 2026-11-04

[TEST-01/BUILD-03](../reviews/2026-11-04-repository-review-findings.md#test-01) separately
owns retired enforcer/profiler package selectors. Correct and inspect the actual mutation
inventory before interpreting memory/score evidence; preserve floors and existing platform fix.
[DOCS-05](../reviews/2026-11-04-repository-review-findings.md#docs-05) also found both linked
approved memory-bounded CI spec/plan files absent, including direct ignored-file inventory.
Recover actual approval provenance/location; do not recreate an approval or relabel this review
as execution of that plan. Existing historical measurements retain their stated input scope.

---

## Resolution (2026-12-13)

Already landed on `master`: `gradle/pitest-limits.gradle` and `.github/workflows/ci.yml` bound and isolate `mutation-tests`.

---
<!-- id: issue-20261019-220939-759-bound-mutation-worker-memory-before-isolating-ci-m  file: issue-20261019-220939-759-bound-mutation-worker-memory-before-isolating-ci-m.md -->
