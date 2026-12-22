---
status: active
owner_packages: ["io.mazewall.profiler.api", "io.mazewall.profiler.internal.engine", "io.mazewall.profiler.ffi"]
last_verified: 2026-12-21
---

# Profiler (`USER_NOTIF` & `BillOfBehavior`)

`:profiler` runs untrusted or exploratory JVM workloads under `SECCOMP_RET_USER_NOTIF` to record observed syscalls, socket families, and accessed filesystem paths into a `BillOfBehavior` (BoB) policy candidate.

## Tier S Architecture

- **Observer-only contract**: Unlike `:enforcer` containment profiles, `Profiler.profile` issues `SECCOMP_RET_USER_NOTIF` on monitored syscalls, inspects path/flag arguments out-of-band in `ProfilerSessionHandler`, and ACKs with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`. `ProfilerSessionHandler` processes notifications exclusively via the nonblocking `beginNotification` / `ControlSocketExchange` reactor path (the legacy synchronous `processNotification` path and `HandshakeSession` have been removed).
- **Two-step process-wide `TSYNC`**: Because Linux forbids `SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_NEW_LISTENER` in a single syscall (`EINVAL`), `processWide = true` runs:
  1. `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, realFilter)` -> yields `listenerFd`.
  2. `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, dummyAllowFilter)` -> synchronizes the calling thread's filter tree (including Step 1's listener filter) across all pre-existing JVM GC/JIT threads.
- **Liveness invariant**: Every received notification ID must be ACKed (`CONTINUE` or terminal cleanup on shutdown/death) by `SeccompNotifLoop`. Failing to ACK permanently deadlocks the tracee thread. See [usernotif-liveness.md](usernotif-liveness.md).

## Tracee Memory Inspection & Yama `ptrace_scope`

- Resolving path arguments (`openat`, `openat2`, `execve`, `statx`) reads tracee virtual memory via `process_vm_readv` or `/proc/<pid>/mem`.
- **Yama constraint**: On hosts with `kernel.yama.ptrace_scope = 1`, cross-thread or non-child `process_vm_readv` fails with `EPERM` unless `PR_SET_PTRACER` permits the profiler daemon or same-process/unconfined read rules allow it. Kernel tests check `KernelEnvironmentFingerprint` explicitly rather than downgrading assertions.
- **TOCTOU guard & process context**: Always invoke `SECCOMP_IOCTL_NOTIF_ID_VALID` before and after reading tracee path strings or preparing cross-process evidence:
  - In Tier S `ProfilerSessionHandler`, `ID_VALID` runs before submitting preparation and again before classifying noise or publishing a `TraceEvent`; `ENOENT` discards the notification without publishing and terminates the single-session daemon cleanly.
  - In `SubprocessUserNotifCollector`, `ID_VALID` `ENOENT` skips the stale descendant notification without terminating healthy sibling notifications (and `SubprocessSocketInspector` checks `ID_VALID` after `pidfd_open` and before `pidfd_getfd`, as well as after `getsockopt`).
  - `ExecArgvResolver` reads bounded `execve`/`execveat` `argv` arrays from tracee memory (`[⋯⋯]` + `partial` on failure), `OpenHowFlagDecoder` decodes Linux `openat2(2)` `struct open_how.flags` (failing closed on truncated, non-zero-padded, or unreadable extension structs, transported over `OpenHowWire` v4), and `ProfilerMemoryReader.resolveExecutable` attributes open flags to `/proc/<tid>/exe` only when resolved on that event.
- **Iterative Landlock discovery**: Repeated profiling runs combine observed path/port footprints to suggest `PolicyPresets` / Landlock rules without auto-promoting unreviewed broad permissions into production enforcement.

## `BillOfBehavior` Lifecycle

- **`BillOfBehavior`**: Immutable value object capturing allowed/observed syscalls, filesystem read/write paths, and network intents.
- **Monoidal composition**: Multiple observed runs compose associatively (`combine`) without losing attribution uncertainty (`PathResolutionFailure` stays explicit rather than inventing a clean path).
- **Export / review separation**: `RuntimeProfileExporter` (`BillOfBehavior.toRuntimeProfile` / `toRuntimeProfileYaml`, exposed via `ProfilingResult` and `ProfileDocument`) emits learned SBOB v0.4.0 `RuntimeProfile` YAML manifests without `sbob/managed-by: User`. `ProfileDocument` JSON preserves `BillOfBehavior.sbobEvidence` (`openDetails`, `execDetails`, `connectProtocols`) and nullable `StackTraceElement` metadata for lossless offline `toRuntimeProfileYaml(...)` export. Runtime discovery never mutates an active `ContainerState` or bypasses `PreparedOperationResources` review requirements.

## `SUBPROCESS_USER_NOTIF` (`MazewallProfiler.profileProcess`)

- **Ephemeral launcher & single-owner listener handoff (`SubprocessObservedLauncher`)**: Installs `PR_SET_NO_NEW_PRIVS` + `SECCOMP_FILTER_FLAG_NEW_LISTENER` (normalized via `F_DUPFD_CLOEXEC >= 3` / `FD_CLOEXEC` and `O_NONBLOCK`, never Landlock and never `TSYNC`) on `mazewall-profile-spawn-N`, transfers `notifFd` atomically through `ListenerFdSlot`, awaits collector startup before `posix_spawn`, and registers `notifFd` with `ExtraChildCloseSink` for `ExplicitCloses`.
- **3-rule `CLONE_VFORK` gate (`SubprocessUserNotifCollector`)**: Discards events from `spawnerTid`, skips pre-`execve` child setup until the child's first `EXECVE`/`EXECVEAT`, then records child + descendant filesystem opens/mutations, execs, sockets/`CONNECT`/`BIND`, and `io_uring_*`.
- **Drain & `io_uring` contract**: Polls `[notifFd, stopEventFd]` checking `POLLIN` before `POLLHUP`, performs one `receiveOne` per wakeup, guards remote reads (`process_vm_readv`, `readlink`, `pidfdGetFd` + `getsockopt`) with `SECCOMP_IOCTL_NOTIF_ID_VALID` before/after, and defaults `SubprocessIoUringMode.DENY` to `-EPERM` (yielding `BLOCKED`/`DISABLED_FOR_HYBRID` with `complete = true`; `ALLOW` records `IO_URING_*` -> `BLIND`/`complete = false`).
- **Pure compiler (`SubprocessSpecCompiler`)**: Shared identically by `ProfilingResult.toProcessSandboxSpec` and `ProfileDocument.toProcessSandboxSpec`. Normalizes and classifies `/proc/*` and `/dev/fd/*` before canonicalization and re-verifies resolved targets after `toRealPath()` / symlink resolution, strips baseline `SAFE_CHAR_DEVICES`/`SYSTEM_LIB_DIRS`/`PT_INTERP`, omits `#!` scripts and `ENOENT` probes with warnings, inspects writes with `NOFOLLOW_LINKS` + nearest existing ancestor promotion under the Forbidden Promotion Ceiling (`/` and depth-1 dirs, `/var/tmp`, `/dev/shm`, `/var/lock`, `/run/lock`, `/usr/local`, `user.home`), parses IP literals via `InetAddress.ofLiteral` (no live DNS), and maps observed TCP endpoints into `ProcessNetworkPolicy`.

## Scoped SBoB Profiling (`ScopedProfiler` / `ScopedBillOfBehavior`)

- Experimental `@MazewallExperimental` + `@ApiStatus.Experimental` multi-window Layer 1 verification lives inside `:profiler` (`io.mazewall.profiler.api`).
- Uses fail-closed `TCP_INFO` 216-byte `<linux/tcp.h>` prefix conservation keyed by `(SO_COOKIE, st_ino)` with double-`fstat` `(st_dev, st_ino)` stability checks, `VanishedSocketPolicy.FAIL_CLOSED` by default, and optional slow-path `jdk.jfr` attribution fenced by `io.mazewall.ScopeFence`. Layer 2 (`FULL_OS` `USER_NOTIF`) is planned as a follow-up PR. See [scoped-sbob-profiling.md](scoped-sbob-profiling.md).

## Upstream Status

`profiler/hotspot-agentless/` implements the canonical out-of-process collector (Track 4.1, Go + eBPF) distinct from JVM `RuntimeProfileExporter`:

- **Collection philosophy (Kubescape SBoB accumulation):** `hotspot-agentless` is not designed to guarantee 100% single-run syscall capture; its primary goal is integration with Kubescape to accumulate a complete SBoB incrementally over cluster lifetime, with future work prioritizing capturing **rarer calls and stacktraces** over time.

- **Standalone JVM stack enricher (`profiler/jvm-enricher/`):** Implements a two-container Option A2/2C/3A collector (`mw-jvm-enricher`, direct `cilium/ebpf` + patched `opentelemetry-ebpf-profiler` with zero `inspektor-gadget`/`containerd` deps, kprobes covering `openat`/`openat2`, `unlink`/`unlinkat`/`rmdir`, `mkdir`/`mkdirat`, `rename`/`renameat`/`renameat2`, `connect`/`bind`, `clone3`/`vfork`/`clone`, and `execve`/`execveat`, pinned Temurin 25.0.4.1+1-LTS allowlist + `mw-pin-jvm` operator pinning CLI, fast-path clone filtering, `FLAG_ARGV_TRUNCATED` propagation, document-level `unpinned_rejections`, `/proc/<pid>` normalization, `AT_FDCWD` `relative:` + `O_PATH` accuracy, and Layer 1 adaptive ephemeral collapse; live `mw-jvm-enricher` → `sbob reconcile` parity verified via `scripts/local-sbob-reconcile-e2e.sh`) and an unprivileged UID-65532 `cap-drop=ALL` `distroless/static-debian13` merger (`mw-kubescape-merge` with watch-cache `resourceVersion=0` node-scoped K8s resolution preferring `controller: true` owners, `defaultMode: 288`/`0440` projected SA token reload, `443`/`6443`/`16443` CNI egress support, `/healthz`/`/readyz`/`/metrics`, cached workload identity + dirty-tracked reconciliation, compact `.merger-state.json` under `GOMEMLIMIT`, per-class/global caps, Layer 2 persistent ephemeral collapse, demand-driven in-cluster `--kubescape-join`, atomic `manifest.json` + `mw-kubescape-merge export` + opt-in loopback `--artifacts-listen-addr`) emitting `jvm-stack-enrichment.v1` and per-workload isolated `sbob-go` + `:enforcer`-validated SBOB 0.4.0 `RuntimeProfile` YAML (`sbob/*.sbob040.yaml` + `sbob/index.json`, `subject`, lowercase Linux syscalls, `⋯` path tokens, multi-argv `execs`, `{protocol: TCP}` collapsed ephemeral entries, `policy_eligibility: false`, `coverage_complete: false`) joined against unified Kubescape `1.43.0` `ContainerProfile` or legacy `ApplicationProfile`/`NetworkNeighborhood` CRDs. (`profiler/hotspot-agentless/` is maintenance-frozen and excluded from Dependabot.) Verified locally in a 65s containerized two-container soak (`windows=5`, `resolved=1337`, `ratio=0.999`, `matched=7`, `177.9 MiB` reader RSS, `0` `govulncheck` vulnerabilities) and live on MicroK8s `v1.35.6` + Kubescape `1.43.0` (`storage:v0.0.451`). See [profiler/jvm-enricher/README.md](../../profiler/jvm-enricher/README.md) for deployment manifests and the staged 3-step upstreaming order (`opentelemetry-ebpf-profiler` -> `inspektor-gadget` -> `kubescape`).

- **Upstream disposition (`local-only`)**: Both external upstream submissions opened during agentless profiler development are closed and archived:
  - `kubescape/storage#455`: closed `not planned`.
  - `golang/vulndb#6827`: closed as `superseded`.
- **Overlay maintenance budget**: Local patches under `profiler/hotspot-agentless/patches/` are capped at one upstream pin bump per minor cycle; freeze/re-evaluate if a rebase breaks more than 3 overlay families or requires >2 engineering days. Every patch change requires `make unit` / `make upstream-test` coverage.
- **Scoped bracketing & collector cleanup**: `ScopedBehaviorRunner` enters the JFR scope before the opening `TCP_INFO` snapshot (releasing on throw) and calls `markScopeEnd` after the closing `TCP_INFO` snapshot inside `try` so `releaseScope()` always runs in `finally`. `SubprocessProfileRunner` spawns `collectorThread` inside `try/finally` and retires `listenerSlot`, collector, child process, and `stopEventFd` independently via `ResourceRetirement`. `SubprocessUserNotifCollector.requestStop()` retries `eventfd` writes on `EINTR`.
