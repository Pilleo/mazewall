---
title: "Cross-applier Landlock fail-open/over-broadening and 7-applier unification onto LandlockAbiProfile and LandlockApplier"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/seccomp/DaemonSecurityAttestation.kt,enforcer/src/main/kotlin/io/mazewall/landlock/SubprocessLandlockComposer.kt,enforcer/src/main/kotlin/io/mazewall/landlock/LandlockWriteAllowlist.kt,enforcer/src/main/kotlin/io/mazewall/landlock/Landlock.kt,enforcer/src/main/kotlin/io/mazewall/landlock/LandlockState.kt"
target_symbols:
  - "DaemonSecurityAttestation,SubprocessLandlockComposer,LandlockWriteAllowlist,Landlock,LandlockSession"
open_questions: false
---

# [HIGH] Cross-applier Landlock fail-open/over-broadening and 7-applier unification onto LandlockAbiProfile and LandlockApplier

**Context:** DaemonSecurityAttestation silently skips Landlock on ABI 0 and restricts only 1 thread on ABI 1-7; SubprocessLandlockComposer escalates missing/dangling-symlink file grants to full parent-dir RW/delete/symlink; LandlockWriteAllowlist grants MAKE_CHAR/MAKE_SOCK/MAKE_SYM/IOCTL_DEV; Landlock.addJvmClasspathRules grants CWD on blank entries; classifyOpenedPathOrThrow falls back to string Path.of on fstat ENOSYS; 3 write masks and 4 createRuleset marshallers diverge alongside ceremonial LandlockInstall FSM.

**Needed:** Unify ABI masks and ruleset creation into LandlockAbiProfile + LandlockPlan + LandlockApplier, delete ceremonial LandlockInstall FSM, fail closed on ABI 0 / fstat errors / missing leaf RW file grants, strip special-file/ioctl write bits by default, and filter blank classpath entries.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` Landlock)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/landlock/` & `enforcer/seccomp/DaemonSecurityAttestation.kt`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `DaemonSecurityAttestation.kt:66-133`: silently skips Landlock when `abi == 0` (fail-open) and sets `processWide = abi >= ABI_TSYNC`, confining only 1 thread on ABI 1-7 in multi-threaded sidecar JVMs; `PoolProvisioning.Legacy` `SupervisorDaemon` (`SupervisorDaemon.kt:90-96`) installs zero confinement.
- `SubprocessLandlockComposer.kt:437-460` & `Landlock.kt:469-472`: non-existent or dangling-symlink (`Files.exists` without `NOFOLLOW_LINKS`) single-file RW grants escalate to parent-directory RW/delete/symlink (`allowReadWrite("/tmp/out.json")` -> full `/tmp` RW/unlink/symlink!).
- `LandlockWriteAllowlist.kt:69-112`: grants `MAKE_CHAR | MAKE_BLOCK | MAKE_SOCK | MAKE_FIFO | MAKE_SYM | IOCTL_DEV` on writable dirs/files and never updates `ContainmentStateRegistry`.
- `Landlock.kt:418-429`: `classPath.split(File.pathSeparator)` fails to filter blank entries (`File("")` -> grants CWD read access!).
- `Landlock.kt:475-538`: `fstatFileType` returns `null` on `ENOSYS` and falls back to string `Path.of(pathLabel)` on host disk (reopening symlink-swap TOCTOU).
- Structural sprawl: 3 divergent write masks, 6 copies of `ABI_*` constants, 4 `landlock_create_ruleset` FFM marshallers, and ceremonial `LandlockInstall` FSM (`LandlockState.kt:58-195`) forcing 12 preloaded synthetic classes in `ContainedExecutors.kt:86-97`.

### Implementation Blueprint
1. Centralize ABI constants and masks in `LandlockAbiProfile(abi)`, unify `landlock_create_ruleset` marshalling, and route all appliers through `LandlockPlan` + `LandlockApplier`.
2. Delete ceremonial `LandlockInstall` FSM from `LandlockState.kt` (keeping `LandlockApplyResult` + `ResourceRetirement`) and drop its 12 preload entries from `ContainedExecutors.kt`.
3. Fail closed on `abi < 1` in `DaemonSecurityAttestation` (and require `TSYNC` or pre-exec Landlock + write-denial attestation probe), fail closed on `fstat` errors (delete `Path.of` fallback; stub `fstat` in mock tests), fail closed on missing/dangling-symlink single-file RW grants (`NOFOLLOW_LINKS`), strip special-file/`IOCTL_DEV` bits from default `LandlockWriteAllowlist` grants while keeping them in `handledWriteFsMask`, and filter `.filter(String::isNotBlank)` in `addJvmClasspathRules`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `enforcer/src/main/kotlin/io/mazewall/landlock/` and `DaemonSecurityAttestation.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:pitest :enforcer:integrationTest updateArchitectureAtlas` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-913-cross-applier-landlock-fail-open-over-broadening-and-7-a  file: issue-20261225-021604-913-cross-applier-landlock-fail-open-over-broadening-and-7-a.md -->
