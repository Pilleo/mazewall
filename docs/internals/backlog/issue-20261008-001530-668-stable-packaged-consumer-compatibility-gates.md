---
title: "Stable packaged consumer compatibility gates"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "core"
target_modules: []
target_files:
  - "tests/consumers/kotlin-api/build.gradle"
target_symbols:
  - "packagedConsumers"
open_questions: true
updated: "2026-12-14"
---

# 🟡 [Severity: MEDIUM]: Stable packaged consumer compatibility gates

**Context:**
Fleet C0/R0 requires independent stable Kotlin and JDK22/25 proof; existing fixture uses producer prerelease compiler and daemon javac.

**Needed:**
1. Integrate the scoped consumer fixture commit through the fleet coordinator.
2. Re-stage final merged artifacts and retain the strict-lock matrix as release evidence.
3. Coordinator may then resolve/index this task-owned issue; backlog README is coordinator-owned.

## Implemented and verified

- Candidate producer revision `39cd5ce060a5310ec64b42de56873bb85ac6b6e6`,
  `io.mazewall:{platform,enforcer}:0.1.0-candidate.39cd5ce0`.
- Actual stable Kotlin compiler **2.4.20** accepted **2.4.20-Beta1** producer
  metadata on JDK **22.0.2+9** and **25.0.4.1.1+1-LTS-jvmci-25.4-b23**.
- Java construction/run, independent uncast Callable compilation, and exact
  process-filesystem/worker-process negative scope diagnostics passed on both JDKs.
- Koog **1.3.0** and Boot **4.1.1** baseline/candidate graphs resolved under new
  strict locks; original baseline locks were preserved.
- Final producer staging ran with no build cache and rerun tasks in the private
  worktree; all staging/checks held the fleet verification lock.
- No stable metadata blocker was reproduced; no root/compiler/core patch is needed.

See [the compatibility manifest](../reviews/integration-compatibility-manifest.md)
and `scripts/check_integration_consumers.sh`. Detailed private logs:
`build/fleet-consumer-evidence/stage-no-cache.log` and
`build/fleet-consumer-evidence/matrix-corrected/jdk{22,25}.log`.
Native packaged and optional framework runtime proof are subsequent coordinated
release gates, not claimed by the policy-only host consumer fixtures.

---
## Repository-review reconciliation — 2026-11-04

[DOCS-03/ARCH-01](../reviews/2026-11-04-repository-review-findings.md#docs-03) require actual
supported package/value vocabulary and platform/serialization dependency guidance. The approved
platform api edge is necessary for supported consumers; do not restore the obsolete implementation
claim. Final current-source consumer qualification additionally consumes BUILD-01's optional
Kotlin lock/approval closure, TEST-04's scoped matrix/child budgets and ARCH-02's Portal binary
bridges where applicable. Existing historical source/JDK receipts remain valid for their pins,
not current Kotlin2.4.21 native qualification. No blanket dependency/support expansion is authorized.

## Setup guidance — 2026-12-05

Java and Kotlin setup text now uses the fixture scope: `implementation` of the
published enforcer or lockdown artifact. Platform stays the transitive `api`
edge. Profiler stays test-only when a fixture opts in.

## Still open

Coordinator release gates remain operator work: fleet commit of the consumer fixture, re-staged final artifacts, and the strict-lock matrix as release evidence. This session did not run that coordinator or a native packaged consumer.

## Progress Evidence — `0.1.0` `:lockdown` packaged consumer
- Added standalone packaged consumer fixture `tests/consumers/lockdown/` (`java-classpath`, `java-jpms`, `kotlin-api`) and `./gradlew :lockdownConsumerCheck` (`LockdownPackagedConsumerTest`, tagged `lockdown-consumer`), staging only `io.mazewall:mazewall-lockdown` and running across JDK 22 and JDK 25 with Kotlin 2.4.21.
- **2026-12-14 repo state update:** Standalone `:lockdown` and `:lockdownConsumerCheck` were retired in `f8924cb49` (`build: retire koog and standalone lockdown, drop spotbugs, and slim module scripts`), while legacy `tests/consumers/lockdown/` and `tests/consumers/koog-portal/` directories remain on disk.

## Open Questions (2026-12-14)

1. What is the exact beta / `0.2.0` packaged consumer release-gate matrix across JDK 22 and JDK 25 (Java + Kotlin consumers against published `:platform`, `:enforcer`, and `:profiler` artifacts)?
2. Should the leftover `tests/consumers/lockdown/` and `tests/consumers/koog-portal/` directories (and historical `0.1.0-candidate.*` Koog lockfiles) be deleted now or retained as archived reference fixtures until `0.2.0`?

---

## Current Status

Still `open` (`open_questions: true`). Core packaged-consumer compatibility and JPMS/`@RequiresOptIn`/`@ApiStatus.Experimental` rules stay open pending consumer-harness wiring and release-tier checks.

<!-- id: issue-20261008-001530-668-stable-packaged-consumer-compatibility-gates  file: issue-20261008-001530-668-stable-packaged-consumer-compatibility-gates.md -->
