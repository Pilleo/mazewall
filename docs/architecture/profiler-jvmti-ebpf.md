---
status: frozen
owner_packages: ["dev.mazewall.profiler.jvmtiebpf", "dev.mazewall.platform.lifecycle"]
last_verified: 2026-12-26
---

# JVMTI-eBPF Stack Profiler (Reference)

> **Scope (`REJECT_DEFAULT_PROMOTION`, `policy_eligibility = false`):** The JVMTI-eBPF Stack Profiler (historically called Tier E Mode A) is a non-blocking eBPF + JVMTI syscall attribution engine. It is **not** a containment or policy-authorization mechanism, and default promotion to production enforcement remains rejected. For historical design specifications and 2026-08/09 benchmark matrices, check out tag `archive/pre-doc-prune`.

For the consolidated overview covering both the JVMTI-eBPF Stack Profiler and enforced Live Corridor, see [JVMTI-eBPF Stack Profiler & Live Corridor](jvmti-ebpf-and-live-corridor.md). For the proposed unprivileged hybrid (`JVMTI` TLS + `USER_NOTIF`), see [proposal-jvmti-usernotif-hybrid.md](proposal-jvmti-usernotif-hybrid.md).

## Architectural Overview

The profiler attributes Linux kernel `raw_tp/sys_enter` syscall events back to Java call stacks without blocking threads like `SECCOMP_RET_USER_NOTIF`:

- **Target JVM (`UNTRUSTED`)**: Loads `libmazewall_jvmti_ebpf_profiler.so` (JVMTI), intercepts 29 allowlisted HotSpot NIO/legacy-I/O bindings (`binding_manifest.hpp`) via `NativeMethodBind` (including `dladdr`-verified `JVMTI_PHASE_PRIMORDIAL`/`JVMTI_PHASE_START` early binding under `--module-path` with transparent pre-`VMInit` pass-through, and leaving excluded bindings unbound when a narrow `capture-profile` is active), emits `mazewall_stack_marker` / `mazewall_stack_marker_v2` USDT/uprobe transitions, and writes symbol/stack dictionaries (`MZSE v2` wrapping raw `MZSD`). `libmazewall_jvmti_ebpf_profiler.so` unconditionally rejects all `live-stack=` options.
- **Note on `MazewallContext`**: `MazewallContext.withContext(ContextId)` in `:platform` (`dev.mazewall.platform.lifecycle`) is a pure-JVM JDK 25 `ScopedValue<ContextId>` scope with zero production callers; no `mazewall:context_switch` native probe exists. Real Loom thread boundaries are enforced in `agent.cpp` (`InvocationScope`/`task_storage`) and Live Corridor worker threads.
- **Privileged Collector**: Attaches eBPF probes to the target PID, stores `invocation_id` in BPF `task_storage`, captures syscalls into an eBPF ring buffer, drains/joins dictionaries, and writes terminal attribution artifacts.
- **Default `x86_64` Marker**: Validated ELF `.note.stapsdt` USDT probes (`AUTO` selects USDT on `x86_64`, retaining plain symbol uprobe explicitly/fallback). Non-`x86_64` ABIs remain unqualified.

## Critical Correctness & Security Invariants

1. **Untrusted attribution metadata (`policy_eligibility = false`)**: A compromised tracee can emit arbitrary markers and dictionary entries at will. Output feeds profiling and diagnostics **only**; never consume it in Seccomp, Landlock, or authorization logic.
2. **Fail-unknown sentinel (`ContextId.UNKNOWN = 0`)**: Every uncertain window (pre-attach syscalls, ring-buffer drops, storage-create failure, missing dictionary closure) degrades cleanly to `UNKNOWN (0)`, never to a neighbor context.
3. **Platform threads only (`ADR-003`)**: eBPF `task_storage` attaches to the kernel OS task (`carrier LWP`); parking a virtual thread mid-scope leaks carrier state onto unrelated virtual threads.
4. **PID namespace matching (initial and container)**: In the initial PID namespace, `TierEBpfProgramBuilder` uses `bpf_get_current_pid_tgid()` (helper `14`). In container PID namespaces, `HostPidGate.resolveNamespaceFromProc()` follows `/proc/self/ns/pid` (`stat`, not `lstat`) and `TierEBpfProgramBuilder` emits `bpf_get_ns_current_pid_tgid()` (helper `120`) matching `(st_dev, st_ino)` for `JvmtiEbpfProfiler` / `AgentProfiler.runLive`, alongside `UprobeBinaryVerifier` (`/proc/<pid>/map_files/<range>` `(st_dev, st_ino)` checks). Split-privilege registration files and rootful Docker gates retain `--pid=host`.
5. **No inference from quiet rings**: Collector retirement verifies `process_incarnation` before attach and at terminalization (`PID reuse -> incomplete evidence`). Live 100 ms `MZSE v2` snapshots accelerate dictionary visibility but never prove producer exit.

## Ownership & Kotlin CLI Tooling

All Kotlin code (`JvmtiEbpfProfiler`, daemon, collector/attribution internals), BTF generation (`invocation_state.c`), operational test harnesses, and test suites live in the opt-in unpublished `:profiler-jvmti-ebpf` module (`-PincludeJvmtiEbpfProfiler=true`; builds `jvmti-ebpf-daemon` / `jvmti-ebpf-tools`), while JSON experiment configs and the native C++ agent live in `profiler-jvmti-ebpf/config/` and `profiler-jvmti-ebpf/native/`. Core `:profiler` stays decoupled.

Per [ADR-008](../decisions/ADR-008-observational-seeding-of-live-corridor-plans.md), `ProfileDocument.toLiveCorridorPlanJson(...)` (`@MazewallExperimental` + `@ApiStatus.Experimental`), `LiveCorridorPlanExporter` / `LiveCorridorClassIndex` in `:profiler`, and `jvmti-ebpf-tools corridor-plan` (including `--verify`) let `MazewallProfiler` (`USER_NOTIF`), `JvmtiEbpfProfiler` (`--mode ebpf`), or unprivileged `AgentCollectionMode.JVMTI_ONLY` (`--mode jvmti-only`, `MZOB` + `MZSE` joined strictly by `invocation_id`) seed operator-reviewed `LiveCorridorPlan` v1 JSON via offline JDK 25 `ClassFile` verification over `jrt:/modules/java.base` and SHA-256-pinned JARs. Unprivileged conformance and 4-way `OPEN0`+`OPENAT0` parity across `USER_NOTIF`, Arch B (`profileProcess` and `JvmtiUserNotifProfiler`), and `JVMTI_ONLY` are gated in CI by `:profiler:stackSlotIntegrationTest` (`ProfilerConformanceIntegrationTest`, replacing the retired `JvmtiStackSlotUserNotifIntegrationTest`) and `:profiler-jvmti-ebpf:conformanceDifferentialTest` (`ProfilerFlavourDifferentialTest`).
