---
status: active
owner_packages: ["dev.mazewall.enforcer.internal.seccomp", "dev.mazewall.seccomp", "dev.mazewall.ffi"]
last_verified: 2026-12-26
---

# Enforcer BPF Compilation & Filter Installation

`:enforcer` compiles closed declarative policies directly into classic BPF (`cBPF`, `struct sock_filter`) via pure JVM code and installs them through JDK 25 FFM downcalls in `PureJavaBpfEngine` / `NativeEngine`.

## BPF Construction

- **Linear scan architecture**: `BpfFilter` emits a deterministic, forward-only classic BPF program ordered by syscall number and verdict action. No loops, backward jumps, or unbounded state exist.
- **Unified chunked rule compiler (`BpfRuleCompiler`)**: `PortalWorkerSeccompComposer`, `SealedSpawnerSeccompComposer`, `SubprocessSeccompComposer`, `UserNotifDaemonSeccompComposer`, `SubprocessUserNotifFilter`, and `TestProfilerBpfFilter` compile declarative `BpfRuleSet` definitions through `BpfRuleCompiler` (`dev.mazewall.seccomp`). It enforces architecture/x32 guards, duplicate-NR conflict detection, JVM-floor disjointness (for non-ALLOW groups), and bounded jump chunks (`<= 100` syscalls per block).
- **64-bit `ArgCheck.MaskEquals` & alias symmetry**: `BpfFilter` never emits a vacuous `(argHi & 0) == 0` check — when `maskHi == 0 && maskLo != 0`, it explicitly checks `argHi == 0` so upper-32-bit flags (such as `CLONE_INTO_CGROUP = 1L << 33`) cannot bypass `clone` or `mmap` inspections. `ThreadCloneInspector` denies `CLONE_NEW_MASK` and high-32-bit flags even when `allowNonThreadClone == true`. `SocketAddressFamilyInspector` never downgrades `ACT_NOTIFY`/`ACT_LOG` to `ACT_ALLOW` and never punches an unconditional `AF_UNIX` `socket()` hole without explicit `allowedSocketDomains` opt-in. `validateSupervisedAliasSymmetry` includes `Syscall.CREAT` in the `"open"` family on `AMD64`.
- **8-bit relative jump limit**: Every `BPF_JMP` instruction encodes `jt` and `jf` as unsigned 8-bit offsets (`0..255` instructions). Forward label resolution fails closed if a branch target overflows 255 instructions or attempts a backward jump, using bounded dispatch groups when policies grow.
- **32-filter depth & instruction budget**: Linux enforces a cumulative limit across stacked seccomp filters (4096 total instructions and practical filter depth caps; mazewall tests guard the 32-filter stacking limit and compact dispatch groups).
- **Inspection pipeline invariants**: Argument inspections (such as `socket` address family or `prctl` commands) run through `SyscallInspectionPipeline`. Every fragment **must** end with explicit return paths so no fragment silently falls through into an unintended verdict.
- **Strict differential verification**: `ContainmentDesignSpec` and differential seccomp tests cross-check emitted BPF instructions against an independent kernel/simulator verdict oracle so missing or conflicting verdicts fail build gates.

## JVM Syscall Floor

Even under `PURE_COMPUTE`, the HotSpot JVM will crash or deadlock at safepoints, GC, or allocation if required coordination syscalls are blocked. Never block:

- **Synchronization / Signals**: `futex`, `rt_sigreturn`, `rt_sigprocmask`, `rt_sigaction`, `restart_syscall`, `sched_yield`
- **Memory & Safepoints**: `mmap`, `mprotect`, `munmap`, `mremap`, `brk`, `madvise`
- **Thread Exit & Identification**: `exit`, `exit_group`, `getpid`, `gettid`, `getuid`, `geteuid`, `clock_gettime`, `gettimeofday`
- **Unconditional `clone3` Trap**: `BpfFilter` unconditionally traps `clone3` with `SECCOMP_RET_ERRNO | ENOSYS` so modern `glibc` falls back cleanly to legacy `clone`, whose flags (`CLONE_THREAD`, `CLONE_VM`) are directly inspectable in classic BPF (`seccomp_data.args[0]`). Blocking `clone3` with `EPERM` instead of `ENOSYS` breaks `glibc` fallback and aborts thread creation.

## FFM Struct Layouts

All UAPI structs live exclusively in `dev.mazewall.ffi.Layouts` using explicit `MemoryLayout.structLayout(...)` definitions verified against native headers:

- **`struct sock_filter`**:
  - `code`: 16-bit (`ValueLayout.JAVA_SHORT`, native byte order)
  - `jt`: 8-bit (`ValueLayout.JAVA_BYTE`)
  - `jf`: 8-bit (`ValueLayout.JAVA_BYTE`)
  - `k`: **32-bit unsigned value** stored in `ValueLayout.JAVA_INT` (native byte order). **Never widen `k` or any C `int` field to `JAVA_LONG`.**
- **`struct sock_fprog`**: `len` (16-bit unsigned count) + padding + `filter` pointer (`ValueLayout.ADDRESS`).
- **`seccomp_data`**: Syscall `nr` at offset 0 (`JAVA_INT`), `arch` at offset 4 (`JAVA_INT`), `instruction_pointer` at offset 8 (`JAVA_LONG`), and 64-bit `args[6]` starting at offset 16. Note classic BPF `BPF_LD | BPF_W | BPF_ABS` loads 32-bit words, so inspecting a 64-bit syscall arg inspects low/high halves separately.
- **Confined arenas & errno**: FFM calls use short-lived `ConfinedSegment` / `NativeArena.ofConfined()` and capture `Linker.Option.captureStateLayout()` (`errno`) immediately after the downcall.

## Installation Ordering

`ContainedExecutors` and `PureJavaBpfEngine` enforce one immutable installation sequence:

1. **Platform-thread guard**: Verify `!Thread.currentThread().isVirtual()`. Virtual threads fail closed immediately (carrier contamination).
2. **Landlock first**: Create ruleset, add `path_beneath` / `net_port` rules, and call `landlock_restrict_self` (with `LANDLOCK_RESTRICT_SELF_TSYNC` when installing process-wide Tier 1 / ABI v8+ workers).
3. **`PR_SET_NO_NEW_PRIVS`**: Execute `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` (skipped only if already permanently set).
4. **`seccomp(SECCOMP_SET_MODE_FILTER, flags, &fprog)`**: Install BPF filter (with `SECCOMP_FILTER_FLAG_TSYNC` for Tier 1 baseline; without `NEW_LISTENER`). Fallback to `prctl(PR_SET_SECCOMP)` is gated strictly on `!useTsync && errno == ENOSYS` (fail-closed on `EPERM`/`EACCES`/`EINVAL`).
5. **Immutable state publication**: Update `ContainmentStateRegistry` (`ContainerState`) only after kernel installation succeeds. Tier 1 locks down the baseline before Tier 2 worker threads tighten further.

### Internal Monotonicity & Compile-Time Proofs

- `SeccompMonotonicInspector` permits strictly `seccomp(SECCOMP_SET_MODE_FILTER, flags in {0, TSYNC}, ...)` on default-deny (`ALLOW_LIST`) policies (rejecting `NEW_LISTENER`, `STRICT`, `GET_ACTION_AVAIL`, and non-zero high-32-bit flags).
- `SeccompInstallMode` (`ThreadLocal` | `ProcessWideTsync` | `ThreadLocalWithListener`) makes combining `TSYNC` and `NEW_LISTENER` unrepresentable at compile time and is wired directly into `PureJavaBpfEngine.installFilter` and `installInternal` (rejecting `ThreadLocalWithListener` outside `SupervisorSeccompNotifInstaller`).
- `LandlockOrderProof` is a required (non-defaulted) parameter on `ContainedExecutorSeccompInstaller.installPlannedFilter`, enforcing ADR-001 ordering at every call site.
- `PolicyDefinition.equals`/`hashCode`/`toString` include `allowIoUringWithKernelRestriction`, verified exhaustively via `PolicyFieldDifferentialWitnessTest` (JDK 25 `java.lang.classfile`).
- `FilterInstallationPlanner.plan` and `ContainerState.withAppliedFilter` are verified against Linux's newest-wins equal-rank `ACT_ERRNO` tie-breaking in both `StackedFilterDifferentialOracleTest` and real-kernel `SeccompDifferentialVerdictTest`.
- `TerminalSupervisorRoute` narrows `SupervisorRoute` to terminal decisions excluding `AskJvm`.
- `BpfFilter.build(..., profilingMode = true)` bypasses implicit `allowNonThreadClone = false` on default-ALLOW policies to avoid glibc `fork()` malloc-arena deadlock under synchronous `USER_NOTIF` ACK while still trapping `execve`/`execveat`.
- `Syscall` / `SyscallGroups` (`METADATA_MUTATION`, `SYSV_IPC`, `POSIX_MQ`, `KERNEL_SURFACE_AND_MOUNT`) unify Linux 5.x–7.x metadata-mutation, SysV IPC, POSIX MQ, and mount/kernel-surface syscalls (`fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `open_tree_attr`, `open_by_handle_at`, `lsm_set_self_attr`, `delete_module`, `kexec_load`, `kexec_file_load`, `quotactl_fd`, `fchroot`, `setxattrat`, `removexattrat`, `file_setattr`, `mq_timedsend`, `mq_timedreceive`, `mq_notify`, `mq_getsetattr`), cross-checked against host `<sys/syscall.h>` in `CAbiLayoutOracleTest`. `Arch` is a closed `sealed class` (`AMD64` | `AARCH64`).
- `UnifiedBpfComposerMatrixTest` verifies all 5 Seccomp composers (`BpfFilter`, `PortalWorkerSeccompComposer`, `SealedSpawnerSeccompComposer`, `SubprocessSeccompComposer`, `UserNotifDaemonSeccompComposer`) on both `AMD64` and `AARCH64` against one formal invariant matrix plus Kotest monotonicity and `Policy.combine` semilattice laws.
- **Strict W^X (`allowMmapExec = false`) & `personality(READ_IMPLIES_EXEC)` denial**: `PolicyDefinition` and `PolicyBuilder` default to `allowMmapExec = true` because HotSpot 25 crashes with `VMError::report_and_die` when `mmap(MAP_FIXED, PROT_READ|PROT_WRITE|PROT_EXEC)` receives `EPERM`. `RuntimeProfile` has been removed; callers opt into strict W^X explicitly with `.denyExecutableMappings()`. `WxRuntimeGuard` fails closed with `UnsupportedOperationException` in `ProcessFilterInstaller`, `ManagedRuntime.open`, and `SupervisorInstaller` before any Landlock, `lockNonDumpable`, `io_uring`, CET, daemon, or quarantine side effects whenever `allowMmapExec = false` is requested outside GraalVM Native Image (`Substrate VM`, zero `/proc` I/O), and `InstallationAssessor` reports it as a blocker (`installable = false`) for both `PROCESS` and `THREAD` scopes. When `allowMmapExec = false` on Substrate VM, `MmapExecInspector` denies `PROT_EXEC` on `mmap`, `mprotect`, and `pkey_mprotect` (never downgrading stricter `ACT_KILL_PROCESS`/`ACT_TRAP` actions) and unconditionally denies `Syscall.PERSONALITY`. `SeccompComposerPrimitives.wxMemoryProtectionCustomRules` provides the equivalent custom rules for `PortalWorkerSeccompComposer` (and opt-in `SubprocessSeccompComposer(enforceWx = true)`). `SealedSpawnerSeccompComposer` runs on a HotSpot `-Xint` helper and omits Layer 1 W^X while still denying `Syscall.PERSONALITY`. Zero-JVM validation of emitted `sock_filter[]` bytes lives in `enforcer/src/test/c/wx_seccomp_probe.c`.
