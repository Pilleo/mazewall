---
title: "ProcessLockdown.WriteAllowlistSpec.tsync defaults to false and split Seccomp/Landlock calls break ordering; add customizable ProcessLockdown.builder"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/ProcessLockdown.kt,enforcer/src/main/kotlin/io/mazewall/seccomp/ProcessFilterInstaller.kt"
target_symbols:
  - "ProcessLockdown,ProcessFilterInstaller"
open_questions: false
---

# [HIGH] ProcessLockdown.WriteAllowlistSpec.tsync defaults to false and split Seccomp/Landlock calls break ordering; add customizable ProcessLockdown.builder

**Context:** WriteAllowlistSpec.tsync defaults to false (silently confining only the calling thread on ProcessLockdown), separate install and installWriteAllowlist calls let users block landlock_* syscalls via Seccomp first, and Preset.ELASTICSEARCH/OPENSEARCH cannot be customized fluently.

**Needed:** Keep strict upstream syscall parity on ELASTICSEARCH/OPENSEARCH with prominent security warnings, fold WriteAllowlistSpec into an atomic Landlock-then-Seccomp ProcessLockdown.builder(Preset, RuntimeProfile) defaulting to PROCESS_WIDE_TSYNC fail-closed, and unify ProcessLockdown.Receipt.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Runtime-API (`:enforcer` `ProcessLockdown`)
- **Execution Phase:** Phase B (Public API Cutover — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Workflow 1)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `ProcessLockdown.kt:35-41`: `WriteAllowlistSpec.tsync` defaults to `false`, so `ProcessLockdown.installWriteAllowlist(...)` silently restricts only the calling thread!
- Splitting `ProcessLockdown.install(...)` (Seccomp) and `installWriteAllowlist(...)` (Landlock) into two disconnected static methods invites Seccomp-before-Landlock ordering failures.
- `Preset.ELASTICSEARCH` (`{EXECVE, EXECVEAT, FORK, VFORK}`) and `Preset.OPENSEARCH` (`+ PTRACE, PROCESS_VM_*, PIDFD_GETFD`) must keep strict upstream parity (Decision D5) while allowing fluent hardening.

### Implementation Blueprint
1. Keep strict upstream syscall parity on `Preset.ELASTICSEARCH` and `Preset.OPENSEARCH` with `isUpstreamCompatibilityOnly: Boolean` and prominent `@apiNote` / **SECURITY WARNING** KDoc.
2. Add `ProcessLockdown.builder(preset: Preset, runtime: RuntimeProfile)` (plus Kotlin `ProcessLockdown.install(preset, runtime) { ... }`) executing an atomic **Landlock-then-Seccomp** transaction under `ContainmentStateRegistry.withProcessWriteLock`:
   - Toggles: `blockIoUring()`, `blockMemfd()`, `blockNamespaces()`, `blockBpfAndUserfaultfd()`, `blockPtraceAndProcessVm()`, `blockNetwork()`, `blockSyscalls(...)`, `withPolicy(...)`.
   - Landlock: `readOnlyFilesystem()`, `allowWritesOnlyUnder(...)`, `denyExecute()`, `allowExecuteOnly(...)`, `denyTcpBind()`, `allowTcpBindPorts(...)`, `allowTcpConnectPorts(...)`, `landlockScope(LandlockProcessScope)` defaulting to `PROCESS_WIDE_TSYNC` (fail-closed requiring ABI 8+; `CALLING_THREAD_ONLY` explicit opt-in).
   - Unified `ProcessLockdown.Receipt` (`arch`, `runtime`, `preset`, `filterDepth`, `spawnerChannelOpen`, `landlock: LandlockReceipt?`), deleting standalone `WriteAllowlistSpec` / `installWriteAllowlist`.

### Module Boundary & Parallel-Agent Guardrails
- Touch `ProcessLockdown.kt`, `ProcessFilterInstaller.kt`, `enforcer.api`, and `ProcessLockdown*Test`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:apiDump :enforcer:test :enforcer:freshJvmTestFocused --tests io.mazewall.enforcer.api.ProcessLockdownKernelTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-426-processlockdown-writeallowlistspec-tsync-defaults-to-fal  file: issue-20261225-021605-426-processlockdown-writeallowlistspec-tsync-defaults-to-fal.md -->
