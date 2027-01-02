---
title: "enforcer: unify Landlock appliers, extract InstallationMachine, tighten exports/docs, and expand PITest"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/api/SealedProcessSpawner.kt"
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/subprocess/ImmutablePathVerifier.kt"
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/internal/supervisor/ProcessIdentity.kt"
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/internal/supervisor/ProcFsInspector.kt"
  - "enforcer/src/main/kotlin/dev/mazewall/enforcer/api/InstallationReceipt.kt"
  - "docs/architecture/enforcer-bpf.md"
target_symbols:
  - "LandlockRulesetPlan"
  - "LandlockApplier"
  - "InstallationMachine"
  - "ContainmentStateRegistry"
  - "InstallationReceipt"
  - "ProcStatParser"
open_questions: false
---

# [MEDIUM] enforcer: unify Landlock appliers, extract InstallationMachine, tighten exports/docs, and expand PITest

**Context:** Follow-up hardening and cleanup items for `:enforcer` identified during the KernelHound-chain audit. They are independent of the active `:kernelhound` PRs and can be claimed in parallel by an `enforcer` owner (coordinate on `InstallationReceipt` and `SealedProcessSpawner.kt:12` with already-open `issue-20261228-165126-285` to avoid duplicate edits).

**Scope & Exact Anchors:**
1. **Unify Landlock appliers:** Consolidate the 8 Landlock appliers behind a single `LandlockRulesetPlan` + `LandlockApplier.apply` entry point while preserving strict Landlock-before-Seccomp install ordering.
2. **State machine extraction:** Extract `InstallationMachine` and a monotonic `ContainmentStateRegistry` so containment state transitions are exhaustive and cannot regress.
3. **JPMS & API hygiene:**
   - Narrow the `dev.mazewall.seccomp` qualified export to the minimum required consumer modules.
   - Tighten the `InstallationReceipt` flag-bag constructor and audit `@MazewallInternal` export hygiene (coordinate with `issue-20261228-165126-285`).
4. **Stale docs & strings:**
   - Fix stale `NO_EXEC_HOTSPOT` references in `enforcer/src/main/kotlin/dev/mazewall/enforcer/api/SealedProcessSpawner.kt:12` and `enforcer/src/main/kotlin/dev/mazewall/enforcer/subprocess/ImmutablePathVerifier.kt:214`.
   - Fix the BST mismatch note in `docs/architecture/enforcer-bpf.md:12`.
5. **Deduplicate `/proc/<pid>/stat` parsing:** Adopt `:platform`'s `ProcStatParser` in `enforcer/src/main/kotlin/dev/mazewall/enforcer/internal/supervisor/ProcessIdentity.kt` and `enforcer/src/main/kotlin/dev/mazewall/enforcer/internal/supervisor/ProcFsInspector.kt`.
6. **PITest coverage expansion:** Add `:enforcer` PITest targets for:
   - `PolicyDefinition*`
   - `InstallationReceipt*`
   - `ContainerState*`
   - `SeccompInstallMode*`
   - `LandlockCapabilityProbe*`
   - `PreExecLandlockLauncher*`

**Dependencies:** None (coordinate edits to `InstallationReceipt.kt` and `SealedProcessSpawner.kt:12` with open `issue-20261228-165126-285`).

**Acceptance Criteria:**
- Single `LandlockRulesetPlan` + `LandlockApplier.apply` path used by all 8 Landlock call sites; Landlock-before-Seccomp ordering tests stay green.
- `InstallationMachine` and monotonic `ContainmentStateRegistry` covered by unit tests verifying invalid/backward transitions fail closed.
- `dev.mazewall.seccomp` export narrowed and `@MazewallInternal` hygiene verified via `./gradlew :enforcer:apiCheck` and `enforcer/api/enforcer.api` updated if public surface changes.
- No stale `NO_EXEC_HOTSPOT` text at `SealedProcessSpawner.kt:12` or `ImmutablePathVerifier.kt:214`; `docs/architecture/enforcer-bpf.md:12` aligned with `BpfRuleCompiler`.
- `ProcessIdentity.kt` and `ProcFsInspector.kt` delegate `/proc/<pid>/stat` parsing to `:platform`'s `ProcStatParser`.
- Expanded `:enforcer` PITest targets pass configured mutation thresholds alongside `./gradlew :enforcer:test`.

---
<!-- id: issue-20270102-010453-622-enforcer-unify-landlock-appliers-extract-installationmac  file: issue-20270102-010453-622-enforcer-unify-landlock-appliers-extract-installationmac.md -->
