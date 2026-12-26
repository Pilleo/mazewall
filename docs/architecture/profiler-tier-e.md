---
status: frozen
owner_packages: ["io.mazewall.profiler.jvmtiebpf", "io.mazewall.platform.lifecycle"]
last_verified: 2026-12-25
---

# Tier E Profiler (Frozen Architecture Reference)

> **Frozen Scope (`REJECT_DEFAULT_PROMOTION`, `policy_eligibility = false`):** Tier E is retained as a frozen experimental eBPF + JVMTI syscall attribution engine. It is **not** a containment or policy-authorization mechanism, and default promotion to production enforcement remains rejected. For the complete historical design specification, appendices, and 2026-08/09 benchmark matrices, check out tag `archive/pre-doc-prune` (`docs/internals/designs/profiler/tier-e-design.md`, `tier-e-split-privilege-deployment.md`, `tier-e-testing-migration.md`).

For a consolidated peer-review overview covering both the observational profiler and enforced Live Stack Scoping (`FrozenStackScoping.Live`), see [Tier E Architecture Description](tier-e-architecture.md).

## Architectural Overview

Tier E attributes Linux kernel `raw_tp/sys_enter` syscall events back to Java call stacks without blocking threads like `SECCOMP_RET_USER_NOTIF`:

- **Target JVM (`UNTRUSTED`)**: Loads `libmazewall_jvmti_ebpf_profiler.so` (JVMTI), intercepts 12 allowlisted HotSpot NIO bindings via `NativeMethodBind`, emits `mazewall_stack_marker` / `mazewall_stack_marker_v2` USDT/uprobe transitions (`MAZEWALL_TIER_E_USDT_MARKER`), and writes symbol/stack dictionaries (`MZSE v2` wrapping raw `MZSD`). `MazewallContext.withContext(ContextId)` in `:platform` (`io.mazewall.platform.lifecycle`) currently remains a pure-JVM JDK 25 `ScopedValue<ContextId>` scope; no `mazewall:context_switch` native probe exists in the repository.
- **Privileged Collector**: Attaches eBPF probes to the registered target PID, stores `invocation_id` in BPF `task_storage`, captures syscalls into an eBPF ring buffer, drains/joins dictionaries, and writes terminal attribution artifacts.
- **Default `x86_64` Marker**: Validated ELF `.note.stapsdt` USDT probes (`AUTO` selects USDT on `x86_64`, retaining plain symbol uprobe explicitly/fallback). Non-`x86_64` ABIs remain unqualified.

## Critical Correctness & Security Invariants

1. **Untrusted attribution metadata (`policy_eligibility = false`)**: A compromised tracee can emit arbitrary markers and dictionary entries at will. Tier E output feeds profiling and diagnostics **only**; never consume it in Seccomp, Landlock, or authorization logic.
2. **Fail-unknown sentinel (`ContextId.UNKNOWN = 0`)**: Every uncertain window (pre-attach syscalls, ring-buffer drops, storage-create failure, missing dictionary closure) must degrade cleanly to `UNKNOWN (0)`, never to a neighbor context.
3. **Platform threads only — Loom prohibited (§11 Risk 5)**: `MazewallContext.withContext` fails closed on `Thread.isVirtual()`. eBPF `task_storage` attaches to the kernel OS task (`carrier LWP`); parking a virtual thread mid-scope leaks carrier state onto unrelated virtual threads subsequently scheduled on that carrier (silent misattribution rather than `UNKNOWN`).
4. **PID namespace matching (initial and container)**: In the initial PID namespace, `TierEBpfProgramBuilder` uses `bpf_get_current_pid_tgid()` (helper `14`, unchanged bytecode). In container PID namespaces, `HostPidGate.resolveNamespaceFromProc()` follows `/proc/self/ns/pid` (`stat`, not `lstat`) and `TierEBpfProgramBuilder` emits `bpf_get_ns_current_pid_tgid()` (helper `120`) matching `(st_dev, st_ino)` for `JvmtiEbpfProfiler` / `AgentProfiler.runLive`, alongside `UprobeBinaryVerifier` (`/proc/<pid>/map_files/<range>` `(st_dev, st_ino)` checks). Split-privilege registration files and rootful Docker gates retain `--pid=host`.
5. **No inference from quiet rings**: Collector retirement verifies `process_incarnation` before attach and at terminalization (`PID reuse -> incomplete evidence`). Live 100 ms `MZSE v2` snapshots accelerate dictionary visibility but never prove producer exit; incremental wire publication and Kubescape IG/OTel reuse remain deferred per [ADR Issue 20260917](../decisions/issue-20260917-000001-defer-incremental-tier-e-dictionary-publication.md) and [ADR Issue 20260913](../decisions/issue-20260913-000001-defer-kubescape-otel-reuse-route.md).

## Ownership & Kotlin CLI Tooling

All Tier E Kotlin code (`JvmtiEbpfProfiler`, daemon, collector/attribution internals), BTF generation (`invocation_state.c`), operational test harnesses, experiment runners, benchmark verifiers, and Tier E test suites live in the opt-in unpublished `:profiler-jvmti-ebpf` module (`-PincludeJvmtiEbpfProfiler=true`; builds `jvmti-ebpf-daemon` / `jvmti-ebpf-tools`), while JSON experiment configs and the native C++ agent remain in `profiler-jvmti-ebpf/config/` and `profiler-jvmti-ebpf/native/`. Core `:profiler` stays decoupled from Tier E. Per [ADR-008](../decisions/ADR-008-observational-seeding-of-live-corridor-plans.md), `ProfileDocument.toLiveCorridorPlanJson(...)` (`@MazewallExperimental` + `@ApiStatus.Experimental`), internal `LiveCorridorPlanExporter` / `LiveCorridorClassIndex` in `:profiler`, and `jvmti-ebpf-tools corridor-plan` in `:profiler-jvmti-ebpf` let either `MazewallProfiler` (`USER_NOTIF`) or `JvmtiEbpfProfiler` (`EBPF`) seed operator-reviewed `LiveCorridorPlan` v1 JSON via offline JDK 25 `ClassFile` verification over `jrt:/modules/java.base` and SHA-256-pinned JARs (never auto-applying; `toPolicy()` still throws `IncompleteProfileException`). `TierESourceFingerprint` isolates child `git` invocations (`GIT_*` stripped, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CEILING_DIRECTORIES`) to prevent ambient hook/worktree leakage. Historical Python/Node harness scripts remain archived only in earlier Git history (`07dcdb22`).
