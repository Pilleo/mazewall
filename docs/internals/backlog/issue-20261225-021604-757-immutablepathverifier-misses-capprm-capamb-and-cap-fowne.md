---
title: "ImmutablePathVerifier misses CapPrm/CapAmb and CAP_FOWNER/CAP_CHOWN/CAP_SYS_ADMIN and ScopedPath has resolution-to-exec symlink TOCTOU"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/ImmutablePathVerifier.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/SealedSpawnerArgValidator.kt"
target_symbols:
  - "ImmutablePathVerifier,SealedSpawnerArgValidator"
open_questions: false
---

# [HIGH] ImmutablePathVerifier misses CapPrm/CapAmb and CAP_FOWNER/CAP_CHOWN/CAP_SYS_ADMIN and ScopedPath has resolution-to-exec symlink TOCTOU

**Context:** ImmutablePathVerifier inspects only CapEff for CAP_DAC_OVERRIDE and CAP_SYS_PTRACE (ignoring CapPrm/CapAmb and CAP_CHOWN/CAP_FOWNER/CAP_SYS_ADMIN/CAP_DAC_READ_SEARCH/CAP_MKNOD), and SealedSpawnerArgValidator closes the openat2-validated ScopedPath FD and passes a string path to argv that a compromised host can swap with a symlink before child open.

**Needed:** Check CapEff, CapPrm, and CapAmb against the full filesystem/privilege capability mask in ImmutablePathVerifier, validate slot.root ancestors without symlinks, and narrow per-spawn Landlock / read-only FD passing for ScopedPath.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` subprocess)
- **Execution Phase:** Phase A (Immediate Parallel — `enforcer/subprocess/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `ImmutablePathVerifier.kt:42-84`: parses only `CapEff` and checks only `CAP_DAC_OVERRIDE` and `CAP_SYS_PTRACE`. A compromised host holding `CapPrm` (raisable via `capset(2)`) or `CAP_CHOWN`/`CAP_FOWNER`/`CAP_SYS_ADMIN`/`CAP_DAC_READ_SEARCH`/`CAP_MKNOD` can overwrite allowlisted binaries.
- `SealedSpawnerArgValidator.kt:155-218`: opens `slot.root` with `O_NOFOLLOW` (leaf-only) and closes the `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` FD immediately, passing a raw string path to child `argv` that a compromised host with write access can swap with a symlink before child `open()`.

### Implementation Blueprint
1. Parse `CapEff`, `CapPrm`, and `CapAmb` in `ImmutablePathVerifier.parseProcStatus` and reject nonzero bits in `{CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, CAP_KILL, CAP_SETUID, CAP_SYS_PTRACE, CAP_SYS_ADMIN, CAP_MKNOD}` across all three sets.
2. Verify `slot.root` ancestors without symlinks (`openat2(RESOLVE_NO_SYMLINKS)` / `ImmutablePathVerifier`), and bind per-spawn Landlock / read-only FD passing so post-validation symlink swaps cannot escape `slot.root`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:test :enforcer:freshJvmTestFocused --tests io.mazewall.enforcer.api.SealedProcessSpawnerFreshJvmTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-757-immutablepathverifier-misses-capprm-capamb-and-cap-fowne  file: issue-20261225-021604-757-immutablepathverifier-misses-capprm-capamb-and-cap-fowne.md -->
