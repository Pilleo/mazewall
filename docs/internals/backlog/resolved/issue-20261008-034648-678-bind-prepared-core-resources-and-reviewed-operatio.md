---
title: "Bind prepared core resources and reviewed operation to actual filesystem objects"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "core"
target_modules: [enforcer]
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/ManagedRuntime.kt"
target_symbols:
  - "ManagedRuntime"
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: HIGH]: Bind prepared core resources and reviewed operation to actual filesystem objects

**Context:**
C4/C6 preparation currently validates configured hashes without retaining actual resource and implementation object identity through worker installation and retirement

**Needed:**
1. Pin genuine descriptors before worker setup, reject stale resources and explicit recipe contradictions, verify actual selected implementation bytes

## Implemented task-5 slice

ManagedRuntime filesystem preparation resolves all explicit/runtime objects before
worker setup, holds genuine captured-engine descriptors and one shared ruleset, rejects
missing leaves without parent widening, revalidates on the manager and retires only
after physical workers end. Additive PreparedOperationResources resolves an actual
ordinary finished JAR and selected Class/classloader; exact external review, canonical
policy, resource generation, JVM member declaring artifact and required ABI are checked
before admission. Reviewed adapter entry points remain intact. Explicit strict read-only
recipes reject writable overlaps/hardlink aliases; future output uses existing directories.
Existing ResourceRetirement/CleanupFailures preserve fatal-first rollback/cleanup.

## Round 1/5 review corrections

S1 excludes custom system loaders by requiring the exact bootstrap-defined ordinary
OpenJDK AppClassLoader category/system identity or exact ordinary URLClassLoader.
S2 freezes strict paths once and derives both captured recipes and ABI guarding from
that snapshot. Q1 retains one manager-started physical cleanup owner per filesystem
generation; caller drain only joins within its deadline, never waits synchronously on
validation monitors or native release. Prepared cleanup retains the full hierarchy
through validation and actual worker end, and reports exact fatal/error outcomes.
Named real-loader/real-descriptor host and disposable native deadline/fault regressions
are recorded in the appended task report. Additive Spring seam signatures remain stable.

Round2/5 R1 corrects asynchronous failure/retirement observation ordering. An immutable
atomic terminal release outcome retains exact failure; manager and worker/cleanup
physical completion precede failure snapshots. Pure drain lifecycle never combines an
earlier null with later completion to publish CLOSED. Actual-owner ordinary/fatal late
completion barriers reproduce the original false first/later Complete and successful
close, then verify failure persistence after correction. No additional packaging scope.

Focused host/ABI/architecture/Detekt and disposable native fixtures are recorded in
the fleet task-5 report. See designs/enforcer/prepared-resources-design.md for exact
rights and ownership. This issue stays open for coordinator review and remaining gates.

## Unclosed acceptance

- Nested/exploded/versioned implementation packaging and custom loader attestation.
- Actual already-defined bytecode attestation under transformation/redefinition and
  physical content immutability against concurrent sibling writes; O_PATH does not
  provide this. Trusted immutable deployment remains necessary.
- Strict read-only directory plus writable grants rejects pending alias-exclusion support;
  directory identity is not immutable descendant content. Preexisting mount aliases and
  topology remain deployment trust assumptions.
- The unchanged configured-review overload cannot be relabeled actual implementation
  proof. Framework adapters must adopt the additive owner under coordinator contract.
- Combined packaged/native/full-build/container gates remain coordinator-owned.

Coordinator-owned backlog registration: add one open HIGH enforcer issue row for
issue-20261008-034648-678-bind-prepared-core-resources-and-reviewed-operatio; open count +1.

---
## Repository-review qualification — 2026-11-04

[LIF-Q1](../reviews/2026-11-04-repository-review-findings.md#lif-q1) concerns rollback
**before domain registration**, not the fixed registered-domain late-snapshot race. A mock
cleanup failure remains in the preparation exception but disappears from later runtime drain.
Clarify the manager's retained rollback contract, then qualify it with a genuinely acquired
owner held across drain and ordinary/fatal cleanup failures. No real descriptor leak is proved
by the mock. Preserve every implemented resource/retirement correction and the unclosed
acceptance above; this is a contract/evidence follow-up, not permission to invent FD ownership.

---

## Resolution (2026-12-13)

- Pre-registration rollback cleanup retention across `ManagedRuntime.drain` (`LIF-Q1`) is implemented via `RuntimeLegacyControl` / `LegacyAcquisition` in `enforcer/src/main/kotlin/io/mazewall/enforcer/api/execution/ManagedRuntime.kt`.
- Freshly verified on `2026-12-13` (Oracle GraalVM `25.0.4.1.1+1-LTS-jvmci-25.4-b23`):
  - `./gradlew :enforcer:test --tests io.mazewall.enforcer.api.execution.PreparedCloseOwnershipTest` — `33 tests, 0 skipped, 0 failures, 0 errors` (exercises genuinely acquired cleanup owners across `drain` and ordinary/fatal failures).
  - `./gradlew -PmazewallKernelLane=BASELINE :enforcer:integrationTest --tests io.mazewall.enforcer.api.PreparedOperationNativeTest` — `9 tests, 0 skipped, 0 failures, 0 errors`.
- Explicit architectural limits (`O_PATH` immutability / already-defined bytecode redefinition under transformation) remain documented in `docs/internals/designs/enforcer/prepared-resources-design.md`.

---
<!-- id: issue-20261008-034648-678-bind-prepared-core-resources-and-reviewed-operatio  file: issue-20261008-034648-678-bind-prepared-core-resources-and-reviewed-operatio.md -->
