---
status: experimental
owner_packages: ["io.mazewall.profiler.jvmtiebpf", "io.mazewall.enforcer", "io.mazewall.platform.lifecycle"]
last_verified: 2026-12-25
---

# Tier E Architecture Description

This document gives reviewers a single end-to-end architectural view of **Tier E** in Mazewall as of `2026-12-25`. It covers both Tier E modes, their trust boundaries, native/eBPF/FFM internals, wire formats, security invariants, current verification evidence, and open review questions.

For historical design rationale and deferred decisions, see [profiler-tier-e.md](profiler-tier-e.md) and [ADR-003](../decisions/ADR-003-loom-virtual-thread-prohibition.md). For the full Live Stack Scoping ABI specification and formal concurrency proofs, see [proposal-live-stack-scoping.md](proposal-live-stack-scoping.md).

## 1. Executive Summary: The Two Modes of Tier E

"Tier E" spans **two strictly separated modes** built from independent CMake trees with zero shared C++ sources (`profiler-jvmti-ebpf/native/` and `enforcer/native/` with static `mazewall_live_core`) into **two distinct JVMTI agent binaries**, with opposite trust boundaries:

- **Mode A — Tier E Observational Profiler (`:profiler-jvmti-ebpf`, opt-in `-PincludeJvmtiEbpfProfiler=true`, unpublished, `libmazewall_jvmti_ebpf_profiler.so`):** Uses eBPF + JVMTI to attribute Linux `raw_tp/sys_enter` syscalls back to Java stack frames without blocking application threads. Supports diagnostic mode and test-only `live-stack=shared`; refuses `live-stack=only` and protected startup bindings. It is **strictly observational** (`policy_eligibility = false`, `REJECT_DEFAULT_PROMOTION`): its output must never feed Seccomp, Landlock, or authorization logic.
- **Mode B — Tier E Live Stack Scoping (`FrozenStackScoping.Live` in `:enforcer`, `libmazewall_live_stack.so`):** Minimal enforcement-only JVMTI agent (`live-stack=only[,live-dir=<abs>]`) enforcing fail-closed JNI `open0`/`openat0` stack-corridor checks inside confined workers, paired with Landlock + Seccomp `USER_NOTIF` + `SECCOMP_IOCTL_NOTIF_ADDFD`. Protected Manifest v2 launches run `io.mazewall.platform` and `io.mazewall.enforcer` as named boot-layer JPMS modules (`--module-path=`, `--add-modules=`, `--enable-native-access=io.mazewall.platform`, `--illegal-native-access=deny`, `--sun-misc-unsafe-memory-access=deny`, disjoint from `-cp` user app JARs with zero `io/mazewall/**` classes and zero FFM access). `SupervisorDaemon` and `SocketHelperMain` launch modularly when loaded as named modules. Corridors are supplied via SHA-256-pinned `LiveCorridorPlan` v1 JSON (`StrictArtifactJson`, `LiveCorridorPlanResolver`, single-target bridge `ClassFile` verification, auto-enrolled JDK 25 + `:enforcer` worker tail, `O_NOFOLLOW` allowed on read-only opens). Startup binding capture validates canonical `live-dir`, no-symlink traversal, trusted owner (`0` or `geteuid()`), non-group/world-writable leaf directories and regular files, initial user namespace (`uid_map`), a closed production launch grammar (safe `-XX:`, console `-Xlog:`, `-Dapp.*`), and 1:1 `getInputArguments()` == `/proc/self/cmdline` parity (`LiveDeploymentHandle.fromProtectedStartup()`, `@MazewallExperimental LiveCorridorBootstrap`, `:enforcer:distLiveCorridorNative`). It contains **zero eBPF, zero ring buffer, zero USDT, zero `MZSD`/`MZSE` dictionary code, and zero extra NIO proxies**; it is the sole agent artifact pinned in `MAZEWALL-MANIFEST 2`.

| Dimension | Mode A: Observational Profiler | Mode B: Live Stack Scoping |
|---|---|---|
| Primary Modules | `:profiler-jvmti-ebpf` + `profiler-jvmti-ebpf/native/` | `:enforcer` + `:platform` + `enforcer/native/` |
| Kernel Mechanism | `uprobe`/USDT + `raw_tp/sys_enter` + eBPF maps | Landlock LSM + Seccomp `USER_NOTIF` + `ADDFD` |
| Trust Boundary | Target is untrusted; metadata is advisory only | Two-module trusted JVM + confined helper relay |
| `policy_eligibility` | **`false`** (never feeds policy) | Enforces `open0`/`openat0` corridor inside Tier 2 |
| Blocking Semantics | Non-blocking (ring buffer drain post-entry) | Synchronous trap; denied calls return `EPERM` |
| Project Loom (`ADR-003`) | Prohibited (`Thread.isVirtual()` fails closed) | Prohibited (`Thread.isVirtual()` fails closed) |
| Status (`2026-12-25`) | Frozen; A-0/A-1/A-2 passing; Mode A hygiene synced | B7 qualified + automated confined E2E (`LiveStackModeBConfinedIntegrationTest`) |

This combined document carries `status: experimental` because it spans two modes with distinct lifecycles: **Mode A** is `frozen` (`policy_eligibility = false`), while **Mode B** is `B7 real-kernel qualified` with its Live Corridor plan and bootstrap types (`LiveCorridorPlan`, `LiveCorridorFrame`, `LiveCorridorEntry`, `LiveCorridorRoute`, `LiveCorridorProvenance`, `PinnedPlanArtifact`, `ReviewedLiveCorridorPlan`, `LiveCorridorBootstrap`, `ProtectedLiveOwner`) and `ProfileDocument.toLiveCorridorPlanJson(...)` exposed under `@MazewallExperimental` + `@ApiStatus.Experimental` (legacy `FrozenStackScoping.Legacy` / `StacktraceScopingPolicy` / `ManagedRuntimeAcquisitionOwner` remain unchanged and unpromoted). Note that `MazewallContext.withContext(ContextId)` in `:platform` (`io.mazewall.platform.lifecycle`) currently remains a pure-JVM JDK 25 `ScopedValue<ContextId>` scope; no `mazewall:context_switch` USDT probe exists in the repository. See [ADR-008](../decisions/ADR-008-observational-seeding-of-live-corridor-plans.md) for the accepted boundary allowing observational profiles to seed operator-reviewed Live Corridor plans.

## 2. System Topology & Module Ownership

```mermaid
flowchart LR
    subgraph Target["Unprivileged Target JVM (--cap-drop=ALL, no-new-privileges)"]
        App["Java Application (Platform Threads Only)"]
        Agent["libmazewall_jvmti_ebpf_profiler.so (Mode A JVMTI)"]
        Marker["mazewall_stack_marker / v2 (USDT or uprobe)"]
        Dict["MZSE v2 / MZSD Dictionary Writer"]
        LiveAgent["libmazewall_live_stack.so (Mode B live-stack=only)"]
        LiveSlot["LiveStackContext Slot"]
        Worker["OwnedDomain + RuntimeWorkerContext"]
        App --> Agent
        Agent --> Marker
        Agent --> Dict
        Worker --> LiveAgent
        LiveAgent --> LiveSlot
    end

    subgraph Kernel["Linux Kernel (x86_64, Initial PID NS)"]
        Uprobe["PROG_KPROBE (uprobe/USDT)"]
        SysEnter["raw_tp/sys_enter"]
        TaskStore["BPF_MAP_TYPE_TASK_STORAGE + BTF"]
        RingBuf["BPF_MAP_TYPE_RINGBUF (88 B Events)"]
        Lsm["Landlock + Seccomp USER_NOTIF + ADDFD"]
        Uprobe --> TaskStore
        TaskStore --> SysEnter
        SysEnter --> RingBuf
    end

    subgraph Collector["Privileged Collector (--privileged --pid=host)"]
        Engine["TierEbpfEngine (Pure-Kotlin FFM bpf(2))"]
        Joiner["TierEProfilerSession + InvocationDictionaryJoiner"]
        Daemon["jvmti-ebpf-daemon / jvmti-ebpf-tools / jvmti-ebpf-target-helper"]
        Evidence["*.events.jsonl + *.tier-e.json (0600/0640)"]
        RingBuf --> Engine
        Engine --> Joiner
        Dict --> Joiner
        Joiner --> Daemon
        Daemon --> Evidence
    end

    subgraph Supervisor["Live Mode Supervisor & Confined Helper"]
        FFM["RealNativeStackContexts (FFM Copy)"]
        Relay["ConfinedHelperRelay (AF_UNIX + ADDFD)"]
        LiveSlot -. "Read & Validate Snapshot" .- FFM
        Lsm -- "USER_NOTIF" --> Relay
        FFM --> Relay
    end

    Marker -. "Trap on Entry/Exit" .- Uprobe
    Worker -. "open0 / openat0" .- Lsm
```

| Component | Repository Path | Responsibility |
|---|---|---|
| Observational Agent | `profiler-jvmti-ebpf/native/src/agent.cpp` (`libmazewall_jvmti_ebpf_profiler.so`), `profiler-jvmti-ebpf/native/include/binding_manifest.hpp` | Exact 12-method HotSpot `NativeMethodBind` proxies, stack capture, USDT/uprobe markers, and `MZSE v2`/`MZSD` writer (decoupled from `mazewall_live_core`; refuses all `live-stack=` options) |
| Live Scoping Agent | `enforcer/native/src/live_stack_agent.cpp` (`libmazewall_live_stack.so`), `enforcer/native/include/open_mode.hpp` | Minimal `live-stack=only` TCB (`open0`/`openat0` + `LiveStackContext` only, zero `MZSD`/`MZSE`/USDT/marker code); links static `mazewall_live_core` |
| Manifest v2 Probe | `enforcer/native/tools/live_manifest_probe.cpp` | Standalone JVMTI probe (`libmazewall_manifest_probe.so`) verifying `MAZEWALL-MANIFEST 2` JDK/`libnio` bindings |
| BTF Schema | `profiler-jvmti-ebpf/src/main/c/btf/invocation_state.c` | Defines `mazewall_invocation_state` (24 B) and `mazewall_invocation_state_v2` (32 B) for `TASK_STORAGE` |
| eBPF Bytecode & Engine | `profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/engine/` | Pure-Kotlin eBPF emitter (`TierEBpfProgramBuilder`), FFM `bpf(2)` loader (`TierEbpfEngine`, `TierEBpfMapAllocator`) |
| Ring Buffer Decoder | `profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/ringbuf/` | `BpfRingBufferReader` and 88-byte `SyscallInvocationEvent` decoder |
| Attribution & Join | `profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/attribution/` | `AgentDefinitionFile`, `SnapshotEnvelope`, `InvocationDictionaryJoiner`, `TierEProfilerSession` |
| Split-Privilege Daemon | `profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/daemon/` | `ControlProtocol`, `TierETargetRegistration`, `TierEProcessIdentityVerifier`, `jvmti-ebpf-target-helper`, evidence sinks |
| Agent CLI & Tooling | `profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/api/`, `src/tooling/` | `JvmtiEbpfProfiler`, `jvmti-ebpf-tools agent-run`, split-fixture controllers, benchmark/matrix harnesses |
| Experiment Configs | `profiler-jvmti-ebpf/config/` | JSON profiles (`smoke.json`, `coverage.json`, `fault-recovery.json`, `trustworthy.json`, etc.) |
| Live Scoping Host | `enforcer/...`, `platform/...` (`RealNativeStackContexts.kt`) | `FrozenStackScoping.Live`, `ProductionDeploymentVerifier.observeV2`, `OwnedDomain`, `ConfinedHelperRelay` |

Core `:profiler` remains decoupled from `:profiler-jvmti-ebpf`; `:profiler-jvmti-ebpf` is opt-in (`-PincludeJvmtiEbpfProfiler=true`) and unpublished.

## 3. Observational Profiler Architecture (`:profiler-jvmti-ebpf`)

### 3.1 Target-Side JVMTI Agent & Dictionary Format

The observational agent attaches via `-agentpath:<abs-path>/libmazewall_jvmti_ebpf_profiler.so=...` and intercepts HotSpot native bindings using `JVMTI` `NativeMethodBind` against an exact 12-method allowlist in [binding_manifest.hpp](../../profiler-jvmti-ebpf/native/include/binding_manifest.hpp):

- `sun/nio/fs/UnixNativeDispatcher`: `open0(JII)I`, `openat0(IJII)I`, `close0(I)V`, `unlink0(J)V`
- `sun/nio/ch/UnixFileDispatcherImpl`: `read0(Ljava/io/FileDescriptor;JI)I`, `write0(Ljava/io/FileDescriptor;JI)I`, `closeIntFD(I)V`
- `sun/nio/ch/SocketDispatcher`: `read0(Ljava/io/FileDescriptor;JI)I`, `write0(Ljava/io/FileDescriptor;JI)I`
- `sun/nio/ch/Net`: `socket0(ZZZZ)I`, `connect0(ZLjava/io/FileDescriptor;Ljava/net/InetAddress;I)I`, `accept(Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;[Ljava/net/InetSocketAddress;)I`

Lookalike method signatures are rejected (`BindingKind::unsupported`). When an admitted binding is invoked in observational mode, the proxy captures the stack via `GetStackTrace`, resolves a canonical ID guarded by `SymbolizationGeneration` (invalidated on class redefinition/retransformation), mints a monotonic `invocation_id`, calls `mazewall_stack_marker(invocation_id, flags)` (or `mazewall_stack_marker_v2(invocation_id, stack_trace_id, flags)`), executes the original JNI function, and clears the marker on exit.

On `x86_64`, `AUTO` selects ELF `.note.stapsdt` USDT probes (`MAZEWALL_TIER_E_USDT_MARKER`), retaining plain symbol uprobe as explicit/fallback mode.

- **Data-plane overhead & `capture-profile`:** Under default `CaptureProfile::full()`, every admitted binding — including high-frequency `read0`/`write0` calls — pays a synchronous `GetStackTrace` walk plus 3–4 marker transitions (`admission_clear`, `exact_set`, `exit_clear`, and `generic` restore), even in `UNIQUE_STACK_SYSCALL` mode (where BPF LRU deduplication suppresses ring-buffer emission, not userspace proxy traps). Setting a narrowed `capture-profile` / `capture-bindings` ([capture_profile.hpp](../../profiler-jvmti-ebpf/native/include/capture_profile.hpp), e.g., `jdk25-unix-openat0`) skips installing `NativeMethodBind` proxies for excluded bindings (while preserving `BindingManifest::classify` signature validation and unconditional Mode B `open0`/`openat0` binding in `live-stack=only`/`shared`), eliminating both C++ proxy trampolines and `mazewall_stack_marker(0, ...)` uprobe/USDT traps on excluded methods. In standard Mode A (`allTargetCapture == false`), BPF `raw_tp/sys_enter` routes unbound/inactive syscalls to counter-only handlers (`ambient-inactive` / `task-storage-unavailable`) without reserving ring-buffer records.
- **Agent self-noise & unwrapped I/O paths:** Periodic 100 ms `MZSE v2` flushes execute on a dedicated background thread (`live_publisher` in `agent.cpp`) that never enters `InvocationScope` and never holds an active marker; agent-internal JVMTI work during `InvocationScope` is bracketed by `admission_clear` / `exit_clear`, preventing misattribution. Unwrapped JVM/OS paths (`stat`/`access`, `ProcessBuilder`, `libzip`, GC/JIT threads, third-party JNI, FFM downcalls) and `live_publisher` writes intentionally land as `FLAG_INACTIVE_INVOCATION` (`ambient-inactive`).

The agent writes a binary **`MZSD`** record stream (versions 1–3) decoded by [AgentDefinitionFile.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/attribution/AgentDefinitionFile.kt):
- Record types: `STACK`, `INVOCATION`, `INLINE_INVOCATION` (v3), `EXECUTION` (v2+), and `STATS` (carrying `agentLosses` plus `virtualPinnedScopes` / `virtualPinnedNanos`).
- Wrapped in **`MZSE v2`** ([SnapshotEnvelope.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/attribution/SnapshotEnvelope.kt)), a 40-byte little-endian header: magic `"MZSE"`, version `2`, flags (`CLOSED = 1`), `sessionEpoch` (8 B), `publicationId` (8 B), `watermark` (8 B), and `payloadLength` (8 B).
- Optional `live-definitions` mode publishes periodic 100 ms snapshots to accelerate visibility, but only a closed artifact (`CLOSED` flag) after verified producer exit is terminal.

### 3.2 Pure-Kotlin eBPF Engine & Maps

Tier E does **not** link `libbpf` or compile a C eBPF object. [TierEBpfProgramBuilder.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/engine/TierEBpfProgramBuilder.kt) emits eBPF bytecode directly in Kotlin, and [TierEbpfEngine.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/engine/TierEbpfEngine.kt) + [TierEBpfMapAllocator.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/engine/TierEBpfMapAllocator.kt) call `bpf(2)` via JDK 25 FFM downcalls using BTF compiled from [invocation_state.c](../../profiler-jvmti-ebpf/src/main/c/btf/invocation_state.c).

| BPF Map | Type | Key / Value Size | Purpose |
|---|---|---|---|
| `invocationStorage` | `BPF_MAP_TYPE_TASK_STORAGE` (`BPF_F_NO_PREALLOC`) | `4 B` / `24 B` (v1) or `32 B` (v2) | Per-OS-task active `invocation_id`, `sequence`, `flags`, optional `stack_trace_id` |
| `ring` | `BPF_MAP_TYPE_RINGBUF` | `0` / `0` (sized by `ringCapacity`) | Streams 88-byte `SyscallInvocationEvent` records to userspace |
| `session` | `BPF_MAP_TYPE_ARRAY` | `4 B` / config size (1 entry) | Holds `sessionTag`, `targetTgid`, `markerAttached`, `markerGeneration`, capture admission flag |
| `loss` | `BPF_MAP_TYPE_ARRAY` | `4 B` / `8 B` | Explicit drop, marker-failure, ambient-inactive, task-storage-unavailable, and stale-generation counters |
| `inFlight` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `4 B` / `8 B` | Tracks active `sys_enter` handlers for quiescence before teardown |
| `contextMetric` | `BPF_MAP_TYPE_LRU_HASH` | `8 B` / `8 B` | Bounded per-context diagnostic counters |
| `coverageEdge` | `BPF_MAP_TYPE_LRU_HASH` (optional) | `16 B` / `8 B` | Kernel deduplication for `UNIQUE_STACK_SYSCALL` mode |
| `recoveryEdge` | `BPF_MAP_TYPE_HASH` (optional) | configurable | Marker-v2 coverage recovery edge map |

Two kernel programs cooperate:
1. **Marker Program (`PROG_KPROBE`):** Attached to `mazewall_stack_marker` / `v2` (USDT or symbol uprobe) inside the target's mapped `.so`; writes or clears the active `invocation_id` in `invocationStorage` for `bpf_get_current_task_btf()`.
2. **Syscall Program (`raw_tp/sys_enter`):** Checks host TGID (`bpf_get_current_pid_tgid() >> 32`) against `session.targetTgid`, reads `invocationStorage`, and reserves/submits an 88-byte little-endian `SyscallInvocationEvent` ([SyscallInvocationEvent.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/ringbuf/SyscallInvocationEvent.kt)): `ktimeNs` (0), `tgid` (8), `tid` (12), `syscallNr` (16), `flags` (20), `invocationId` (24), `sequence` (32), and 6×`u64` `args` (40..87). Any missing storage, detached marker, stale generation, or ring reservation failure increments an explicit counter or sets diagnostic flag bits (`FLAG_TASK_STORAGE_UNAVAILABLE`, `FLAG_MARKER_DETACHED`, `FLAG_STALE_MARKER_GENERATION`, `FLAG_INACTIVE_INVOCATION`, `FLAG_MARKER_STATE_UNAVAILABLE`, `FLAG_ARGUMENT_READ_FAILED`).

### 3.3 Split-Privilege Protocol, Join Semantics & Operator CLI

```mermaid
sequenceDiagram
    participant Op as Operator / jvmti-ebpf-target-helper
    participant Target as Target JVM (unprivileged)
    participant Daemon as jvmti-ebpf-daemon (--privileged --pid=host)
    participant Kernel as Linux Kernel (eBPF)

    Op->>Op: Write target.reg (v1: host pid, process_incarnation, session_tag, marker_path, offset, artifact_file)
    Daemon->>Kernel: Load BTF, create BPF maps, load marker + sys_enter programs
    Op->>Daemon: AF_UNIX ATTACH <pid> <auto|uprobe|usdt> <agent.so> <offset> <session-hex>
    Daemon->>Daemon: Exact match via TierETargetRegistrationResolver + verify /proc/<pid>/stat starttime
    Daemon->>Kernel: Attach uprobe/USDT + raw_tp/sys_enter, enable admission
    loop Active Execution
        Target->>Kernel: Invoke marker & syscalls
        Kernel-->>Daemon: 88 B SyscallInvocationEvent via RINGBUF
    end
    Target->>Target: Write closed MZSE v2 artifact on exit
    Daemon->>Daemon: Verify process_incarnation (EXITED vs REUSED -> INCOMPLETE)
    Daemon->>Daemon: Open artifact NOFOLLOW_LINKS, single-read SHA-256 + sessionEpoch check
    Daemon->>Daemon: Join strictly by invocation_id (never timestamps)
    Daemon->>Daemon: Write 0600/0640 *.events.jsonl + *.tier-e.json (policy_eligibility=false)
    Daemon->>Kernel: Quiesce in-flight handlers, close BPF/perf FDs
```

- **Control Protocol v1 ([ControlProtocol.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/daemon/ControlProtocol.kt)):** Line-oriented `AF_UNIX` commands (`ATTACH`, `DETACH`, `STATUS`, `SHUTDOWN`) returning `OK ...` / `ERR ...`. An untrusted client cannot pick an arbitrary PID, `.so`, or artifact: `TierETargetRegistrationResolver` enforces an exact match against the operator-owned registration file ([TierETargetRegistration.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/daemon/TierETargetRegistration.kt)).
- **Join & Retirement:** Observations join to stack definitions strictly by `invocation_id` (never by timestamps). `TierEProcessIdentityVerifier` re-reads `/proc/<pid>/stat` starttime at terminalization to distinguish `EXITED` from `REUSED` (PID reuse marks evidence incomplete).
- **Single-Command Developer Mode:** `jvmti-ebpf-tools agent-run` ([JvmtiEbpfProfiler.kt](../../profiler-jvmti-ebpf/src/main/kotlin/io/mazewall/profiler/jvmtiebpf/api/JvmtiEbpfProfiler.kt), [TIER_E_AGENT.md](../../profiler-jvmti-ebpf/TIER_E_AGENT.md)) spawns a child JVM with a `ready-gate` handshake, collects into an owned temp dir, deletes the temp dir on return or throw, and emits `ProfileDocument` JSON with `coverage.complete = false`. Calling `toPolicy()` throws `IncompleteProfileException`.
- **Observational Corridor-Plan Seeding (`ADR-008`):** `LiveCorridorPlanExporter` + `LiveCorridorClassIndex` in `:profiler` ([LiveCorridorPlanExporter.kt](../../profiler/src/main/kotlin/io/mazewall/profiler/compiler/LiveCorridorPlanExporter.kt), [LiveCorridorClassIndex.kt](../../profiler/src/main/kotlin/io/mazewall/profiler/compiler/LiveCorridorClassIndex.kt)) export canonical `LiveCorridorPlan` v1 JSON from either `MazewallProfiler` (`USER_NOTIF`, inferred descriptors) or `JvmtiEbpfProfiler` (`EBPF`, explicit descriptors) `ProfileDocument`s using offline JDK 25 `java.lang.classfile` verification over `jrt:/modules/java.base` and SHA-256-pinned JARs (zero classloading, single-target bridge verification, forbidden frame filtering, deterministic output). `jvmti-ebpf-tools corridor-plan` ([CorridorPlanCommand.kt](../../profiler-jvmti-ebpf/src/tooling/kotlin/io/mazewall/profiler/jvmtiebpf/tools/CorridorPlanCommand.kt)) writes exact canonical JSON bytes (matching `sha256sum` to `LiveCorridorPlan.loadReviewed(...)`), prints an untrusted/observational review report, and never auto-applies. Raw `JvmtiEbpfProfiler` output stays permanently `policy_eligibility = false` (`toPolicy()` throws `IncompleteProfileException`).

## 4. Enforced Live Stack Scoping Architecture (`FrozenStackScoping.Live`)

Mode B uses the minimal standalone `libmazewall_live_stack.so` (`live-stack=only` only, linked against static `mazewall_live_core` with `-fvisibility=hidden -fvisibility-inlines-hidden`) as a **fail-closed runtime enforcement seam** inside `:enforcer`. It exports only 6 dynamic symbols (`Agent_OnLoad`, `Agent_OnUnload`, and the 4 `mazewall_live_*_v1` functions), contains zero `MZSD`/`MZSE`/USDT/marker code, and shares zero runtime dependency with `:profiler-jvmti-ebpf`.

1. **Deployment Verification (`MAZEWALL-MANIFEST 2` sole contract):** `MAZEWALL-MANIFEST 1` (`T4V1`/`T4V2`), workstation-pinned JDK 25.0.5 hashes/GOT offsets, and `managedT4Fixture` are retired. Before enrolling any worker, `ProductionDeploymentVerifier.observeV2` verifies the pinned Linux `amd64` JDK, `libnio` (`>= 4` GOT slots), `libjvm` (`>= 6` GOT slots), `/proc/self/map_files` + `NT_GNU_BUILD_ID`, and `libmazewall_live_stack.so` hashes/symbols against a manifest produced by the standalone JVMTI probe `libmazewall_manifest_probe.so` ([live_manifest_probe.cpp](../../enforcer/native/tools/live_manifest_probe.cpp)).
2. **Clean Executor Tails:** Confined platform workers execute through `OwnedDomain.WorkerRunnable` -> unmangled `OwnedDomain.runWorker` -> `RuntimeWorkerContext.{enter,exit}*` -> flattened `OwnedInvocation.deliverLiveTask`, eliminating unenrollable hidden `$$Lambda` and synthetic `access$runWorker` bridge frames.
3. **Mode Normalization:** `mazewall::live::effective_open_mode(flags, mode)` in [open_mode.hpp](../../enforcer/native/include/open_mode.hpp) (shared by both agents) matches glibc `open64`/`openat64` `__OPEN_NEEDS_MODE(oflag)` (`O_CREAT` or full `O_TMPFILE`): non-creating calls like `Files.readString` (OpenJDK 25 passes `mode = 0666` with `O_RDONLY`) normalize `mode_bits` to `0` to match the kernel `openat` syscall argument while preserving exact mode checks when creating files.
4. **Synchronous Trap & `ADDFD` Injection:**
   - The JNI proxy records enrolled corridor frames and invocation metadata into a lock-free `LiveStackContext` slot.
   - Seccomp `USER_NOTIF` traps `open0`/`openat0` (never `CONTINUE` on path opens).
   - The supervisor copies the snapshot via `RealNativeStackContexts` (FFM confined arena), validates exact `(pid, startTicks, cookie, installation, worker, tid, task, codeGeneration, invocation, publication, corridor, mode)`, opens the approved regular file via the confined helper (`ConfinedHelperRelay`, which publishes `setupReady = true` before emitting `Frame.Ready`; `ConfinedHelperJob.beginDirectRead` enforces `MAX_DIRECT_QUEUED_READS = 256` independently of `MAX_RELAY_QUEUED_READS = 2`), and injects the FD via `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND`.
   - Any `Busy`, `Stale`, `Absent`, `Incomplete`, retransformation/redefinition, non-`AMD64` runtime (`requireSupportedLiveArchitecture()`), or direct/helperless Live call fails closed (`EPERM` or `UnsupportedOperationException`).

**In-process memory boundary & single-consumption note:** Because `LiveStackContext` slots live in worker JVM memory, Mode B defends against confused-deputy Java code inside the trusted two-module JVM — **not** arbitrary native memory writes via unrestricted `--enable-native-access` FFM, `sun.misc.Unsafe`, or unvetted JNI (use `:portals:*` OS-process isolation for hostile native/JVM boundaries). `LiveStackContext` reads stay read-only (`copy`/`match_arguments` never mutate worker memory), while the supervisor daemon (`ConfinedHelperControl.LiveAdmission` + `LiveListenerHandler`) enforces monotonic single-use `(invocation, publication)` consumption strictly after atomic `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND` returns `Sent`, leaving consumption unadvanced on `-ENOENT` (`NotificationGone`) or pre-`ADDFD` invalidation so `ERESTARTSYS`/`EINTR` retries succeed cleanly while replays fail closed with `-EPERM`.

## 5. Security Invariants & Threat Model

1. **Untrusted profiler metadata (`policy_eligibility = false`):** A compromised tracee can emit arbitrary `ContextId` or marker values. Mode A output is strictly diagnostic and never authorizes Seccomp, Landlock, or capability decisions.
2. **Fail-unknown degradation:** Every uncertain window (pre-attach syscalls, ring-buffer drops, storage-create failure, missing/unclosed dictionary) degrades explicitly to `ContextId.UNKNOWN = 0`, `NO_ACTIVE_INVOCATION`, or `INCOMPLETE` — never to a neighbor context or timestamp guess.
3. **Platform threads only (`ADR-003`):** `Thread.isVirtual()` fails closed at scope entry. Both eBPF `task_storage` and Landlock/Seccomp bind to kernel OS tasks (`carrier LWP`), so parking a virtual thread mid-scope would leak state onto unrelated virtual threads.
4. **Container & initial PID namespace support:** In the initial PID namespace, `TierEBpfProgramBuilder` emits `bpf_get_current_pid_tgid()` (helper `14`) with zero bytecode change. In non-initial container PID namespaces, `HostPidGate.resolveNamespaceFromProc()` reads `nsfs` `(st_dev, st_ino)` via `stat` (following `/proc/self/ns/pid` without `NOFOLLOW_LINKS` and cross-checking the symlink inode), and `TierEBpfProgramBuilder` emits `bpf_get_ns_current_pid_tgid(dev, ino, &nsdata, 8)` (helper `120`) for `AgentProfiler.runLive` / `JvmtiEbpfProfiler`. `UprobeBinaryVerifier` verifies mapped agent `(st_dev, st_ino)` via `/proc/<pid>/maps` and `/proc/<pid>/map_files/<range>`. Split-privilege registration files and privileged Docker fixture gates still default to `--pid=host`.
5. **Split-privilege registration & artifact hygiene:** Operator-owned registration files bind host `pid` + `process_incarnation` + `session_tag` + `.so` path/offset. Dictionary artifacts are opened with `NOFOLLOW_LINKS`, bounded single-read hashed, and checked for matching `sessionEpoch`; evidence files are written `0600` (or `0640` for selected group) with ACL sanitization.
6. **Live Stack Scoping fail-closed boundary:** Zero `CONTINUE` on path opens; any `Instrumentation.retransformClasses` or `redefineClasses` event permanently invalidates the enrolled generation; direct/helperless Live installs are refused.
7. **Architecture qualification:** Mode A's `x86_64`-only constraint stems from its hand-rolled eBPF `pt_regs`/USDT emitter; non-`x86_64` ABIs remain unqualified for Mode A. Mode B uses zero eBPF or USDT and can be qualified independently on `aarch64`.

## 6. Current Verification State & Open Review Questions

| Scope | Environment / Branch | Result (`2026-12-25`) |
|---|---|---|
| Mode B (PR #740/#742/#841/#842/#843) | `master` (`f2ad52c94`) | **All CI lanes green**; `MAZEWALL-MANIFEST 1` retired; automated 5th confined suite `LiveStackModeBConfinedIntegrationTest` (`CAP_CHECKPOINT_RESTORE` + `/etc/mazewall/live` `tmpfs` + 4-worker `ADDFD_SEND` + tampered-JAR refusal) passing |
| Mode A Host & CI (`jvmti-ebpf-quality`) | `master` (`-PincludeJvmtiEbpfProfiler=true`) | Dedicated parallel `jvmti-ebpf-quality` PR lane; 6/6 source sets compile; **909/909** `test`; **20/20** `installedDistributionTest`; `ktlintCheck`, `detektMain`, `detektTooling` (0 errors) |
| Mode A Real-Kernel `agent-run` (A-1) | `mazewall-tier-e-rootful:latest` (kernel `7.2.11-x64v3-xanmod1`) | **PASS** (`exit=0`, `stack-captures=19`, `stack-failures=0`, `droppedEvents=0`, `OPENAT`/`READ`/`UNLINK`/`WRITE` with stacks, `complete=false`) |
| Mode A Rootful Suite (A-1) | `:profiler-jvmti-ebpf:rootfulContainerTest --rerun` | **26/26 PASS** (0 failed, 0 skipped, 13m35s; no leaked containers) |
| Mode A `freshJvmTest` (A-1) | `mazewall-tier-e-rootful:latest` (separate JVMs) | **4/4 PASS** (`TierEEndToEndIntegrationTest` 3/3, `TierEDaemonNativeWorkflowIntegrationTest` 1/1; 0 failed, 0 skipped) |
| Mode A Differential Smoke (A-1) | `TierEDifferentialSmoke` (100 iters, vs `USER_NOTIF`) | **PASS** (`resolved=514/514`, `wrong=0`, `lost=0`, `tierENs=95.8ms`, `userNotifNs=2.44s`, **25.48x speedup**; `go` absent from image) |

### Peer Review Decisions (`2026-12-20`)

1. **CI Coverage for `:profiler-jvmti-ebpf` (Done):** Wired a standalone host-only `jvmti-ebpf-quality` job running `-PincludeJvmtiEbpfProfiler=true` compilation across all 6 source sets, `unitCheck`, `ktlintCheck`, `detektMain`, and `detektTooling` (with `clang` BTF generation) when `profiler-jvmti-ebpf/**`, `enforcer/native/**`, `profiler-jvmti-ebpf/native/**`, `platform/**`, `enforcer/**`, Kotlin `profiler/**`, `test-support/**`, or build/config files change. The 13.5m `rootfulContainerTest` suite stays off default PR CI.
2. **Tooling Footprint vs. Detekt Debt:** Prune superseded 2026-08/09 benchmark subcommands from `profiler-jvmti-ebpf/src/tooling/` (retaining `agent-run` and active verification fixtures), then fix remaining violations so `:profiler-jvmti-ebpf:detektTooling` passes cleanly.
3. **Split Native Agent Artifacts (Done):** Factored shared Live/startup/manifest code into static `mazewall_live_core` (with `-fvisibility=hidden -fvisibility-inlines-hidden`) and shared `open_mode.hpp`; replaced `libmazewall_stack_agent.so` with minimal `libmazewall_live_stack.so` (`live-stack=only` only, zero `MZSD`/`MZSE`/USDT/marker code, sole agent in `MAZEWALL-MANIFEST 2`) and `libmazewall_jvmti_ebpf_profiler.so` (Mode A + test-only `live-stack=shared`, refuses `live-stack=only`).
4. **Permanent Boundary Confirmation:** Reaffirm Mode A as permanently `policy_eligibility = false`; route all enforcement investments through Mode B (`FrozenStackScoping.Live` + Landlock/Seccomp `USER_NOTIF` + `ADDFD`).
5. **Non-`x86_64` Scope:** Keep Mode A `x86_64`-only; treat Mode B's `aarch64` portability independently.
6. **Bind-Time `capture-profile` Exclusion (Done):** Narrowed `capture-profile` / `capture-bindings` leave excluded bindings unbound at `NativeMethodBind` (preserving `BindingManifest::classify` validation and unconditional Mode B `open0`/`openat0` hooks); verified BPF `raw_tp/sys_enter` suppresses ring-buffer reservation for inactive syscalls when `allTargetCapture == false`.
7. **Single-Use Live Publication Consumption (Done):** `LiveObservationProtocol` carries `(invocationId, publicationId)` from `LiveTaskAuthorizer` to supervisor-owned `ConfinedHelperControl.LiveAdmission`; `LiveListenerHandler` holds `inFlight` until `NotificationProgress.Ready.onReply`, commits consumption only on `UserNotifReplyResult.Sent` after atomic `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND`, and preserves `NotificationGone` (`ENOENT`) and pre-`ADDFD` `ID_VALID` failure retries without mutating `live_stack_context.cpp`.
