---
title: "Technical Design: Containment Engine & Incremental Filter Stacking"
scope: "enforcer"
target_files: ["enforcer/src/main/kotlin/io/mazewall/enforcer/ContainedExecutors.kt", "enforcer/src/main/kotlin/io/mazewall/seccomp/PureJavaBpfEngine.kt", "enforcer/src/main/kotlin/io/mazewall/enforcer/BpfFilter.kt", "enforcer/src/main/kotlin/io/mazewall/landlock/Landlock.kt"]
keywords: ["seccomp", "bpf", "landlock", "filter stacking"]
---

# Technical Design: Containment Engine & Incremental Filter Stacking

This document covers the implementation details of the enforcement tier in `mazewall`:
how policies become live BPF filters, how filters stack incrementally, and how Landlock
integrates with the seccomp pipeline. Read this before modifying `ContainedExecutors.kt`,
`PureJavaBpfEngine.kt`, `BpfFilter.kt`, or `Landlock.kt`.

---

## 1. The Enforcement Pipeline

```
Policy (syscallActions: Map<Syscall, SeccompAction>, defaultAction: SeccompAction, allowMmapExec, ...)
    │
    ▼
BpfFilter.build(arch, policy)
    │  - architecture check prologue (AUDIT_ARCH_* constant), rejecting unsupported x32 aliases
    │  - clone3 ENOSYS trap (unconditional)
    │  - argument-inspection sequences for mmap/mprotect, clone, prctl
    │  - small forward BST or grouped linear scan over restricted syscall numbers
    │  - default ALLOW (DENY_LIST) or DENY (ALLOW_LIST) at the tail
    │
    ▼  immutable BpfProgram<Verified> (local structural verification)
PureJavaBpfEngine.install(policy)  /  installOnProcess(policy)
    │  1. prctl(PR_SET_NO_NEW_PRIVS, 1)
    │  2. pack sock_fprog struct via FFM Arena
    │  3. syscall(seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog)
    │  4. fallback: prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)   [thread-local only]
    │  5. verify: prctl(PR_GET_SECCOMP) == 2
    │
    ▼
ContainedExecutors.installInternal(processWide, vararg policies)
    │  - deduplicates against THREAD_BLOCKED / PROCESS_BLOCKED state
    │  - enforces 32-filter depth limit
    │  - synchronized(processLock) to prevent TOCTOU race
    │  - updates thread-local or process-wide tracking state
```

### 1a. Architecture: Decoupled Transaction & Feature Detection

The enforcement engine follows a strict **Dependency Inversion** pattern to ensure testability and version-resiliency:

*   **TransactionManager:** The FFM `Arena` lifecycle and `NativeTransaction` boundaries are decoupled from `LinuxNative`. This allows `mazewall` to be tested using a `MockNativeEngine` without requiring a real Linux kernel, and enables future optimizations like thread-local arena pooling.
*   **KernelFeatureMatrix:** Instead of static version checks, `mazewall` uses a cached, probe-based `KernelFeatureMatrix` (via `Platform.featureMatrix`). This matrix detects capabilities like Seccomp TSYNC, Landlock ABI versions, and USER_NOTIF support at initialization, allowing the engine to fail-closed or safely degrade based on `FallbackBehavior`.
*   **SyscallInspectionPipeline:** Argument-inspection generation (for `mmap`, `clone`, etc.) is implemented as a pipeline (`SyscallInspectionPipeline`). This enforces the **Open/Closed Principle**, allowing new inspections (e.g., for `openat2`) to be added without modifying the core `BpfFilter` compiler.

---

## 2. BPF Construction and Dispatch Guarantees

The compiler uses closed instruction variants: aligned word loads, AND, conditional
comparisons, unconditional jumps and typed Seccomp returns. Callers cannot select an
opcode independently of the instruction's operands. `Ja` carries its skip count in
32-bit `k`; conditional `Jmp` carries unsigned 8-bit `jt`/`jf`. Native packing retains
the Linux `sock_filter` field widths **16/8/8/32**, totaling eight bytes.

`BpfBuilder` has concrete `Uninitialized → ArchVerified → Active → Terminated`
stages. Its owner and append-only instruction buffer are private; there is no generic
state-conversion method. Initialization cannot be repeated through retained aliases.
A terminated result fixes its instruction prefix, so later branch emission cannot
change that result. Labels belong to their issuing builder; unknown, duplicate,
foreign, backward and oversized conditional destinations fail compilation. `expect`
reloads the syscall number and requires a current, same-builder terminated block.

`BpfProgram` privately owns an immutable instruction snapshot. Its constructor cannot
be used to assert a verification status: the only `Verified` factory first runs
`BpfStaticVerifier`. Both ordinary and supervised installers retain this type through
`ScopedBpfProgram` to native packing. The verifier checks **every** instruction,
including unreachable instructions, a nonempty size of at most 4096, and all forward
destinations with overflow-safe arithmetic. With all successors advancing within the
program and a RET tail, every path terminates. This establishes structural validity
of the supported subset, not policy correctness, kernel support or installation.
The kernel's verifier and installation-result checks remain required.

Argument slots are a six-value enum. Equality checks own immutable value collections;
masked checks cannot require bits outside their mask. Duplicate argument inspections
for one syscall are rejected rather than silently shadowing a later restriction.
Returns use the existing sealed
`SeccompAction` hierarchy with validated errno (`1..65535`) and TRACE (`0..65535`)
payloads, including data-class copies. One encoder retains payloads; profiling-mode
ERRNO-to-USER_NOTIF substitution remains explicit in the policy compiler.

The architecture prologue rejects mismatched audit tokens with KILL_PROCESS. AMD64
also rejects `__X32_SYSCALL_BIT` and the legacy x32 number range 512–547 before any
argument inspection or policy dispatch. x32 shares `AUDIT_ARCH_X86_64`; checking the
audit token alone cannot protect native-number deny lists. The guard follows the
audit ABI even when an architecture metadata object is copied.

The existing dispatch implementation uses a small BST for 1–32 explicit actions when
the default is ALLOW. Otherwise it scans action groups in chunks of at most 100
syscalls, sharing each group's RET. The same symbolic label resolver checks both
paths; unconditional jumps are not incorrectly limited to 255. Dispatch boundary
tests compare explicit/default/profiling verdicts on AMD64 and AARCH64, including
sizes around the BST and chunk thresholds and the unconditional JVM floor.

References: Linux v6.18 [`bpf_check_classic`](https://github.com/torvalds/linux/blob/v6.18/net/core/filter.c)
and [`seccomp_check_filter`](https://github.com/torvalds/linux/blob/v6.18/kernel/seccomp.c),
and the x32 ABI discussion in [`seccomp(2)`](https://man7.org/linux/man-pages/man2/seccomp.2.html).

---

## 3. Argument-Inspection Sequences

`BpfFilter` does **not** block these syscalls by number — it emits multi-instruction
BPF sequences that inspect arguments. **Do not replace these sequences with simple
`BPF_JEQ` checks against the syscall number.** Doing so silently removes the nuanced
protections.

### 3a. `mmap` and `mprotect` — block `PROT_EXEC`

`struct seccomp_data` byte offsets: `nr`=0, `arch`=4, `instruction_pointer`=8 (8 bytes), `args[0]`=16, `args[1]`=24, `args[2]`=32, ...
For `mmap`/`mprotect`, `prot` is the 3rd argument → `args[2]` → **byte offset 32**.

The argument-inspection decision is:

```
if nr in {mmap, mprotect, pkey_mprotect} and executable-mapping inspection is enabled:
    if (args[2] & 0x04) == 0: ALLOW
    else: ERRNO(EPERM)
```

`MaskEquals` emits separate high/low word loads, ANDs and comparisons. Its high-word
mask is zero here, so irrelevant upper bits do not affect the verdict. The builder
reloads `nr` before each inspection; symbolic labels determine the actual offsets.

This blocks only `mmap` / `mprotect` calls where the caller requests executable memory.
HotSpot executable CodeHeap growth also requests `PROT_EXEC`; this check does not
distinguish JVM-generated code from shellcode or automatically whitelist it.
An explicit `HOTSPOT_JIT` profile permits executable mappings; a strict
`NATIVE_IMAGE` profile does not. JVM coordination-syscall allowances do not make
the latter profile safe for arbitrary HotSpot work.

### 3b. `clone` — allow only `CLONE_THREAD`

`clone` flags are the 1st argument → `args[0]` → **byte offset 16**.
`CLONE_THREAD = 0x00010000` is the inspected bit.

```
if nr == clone:
    if (args[0] & CLONE_THREAD) == CLONE_THREAD: ALLOW
    else: per-syscall action, or the policy default
```

> **`BPF_AND` note:** There is no standalone `BPF_AND` opcode. This is `BPF_ALU | BPF_AND | BPF_K` = opcode `0x54`. The operand `K` is the mask value.

The JVM creates threads via `clone(CLONE_THREAD | CLONE_VM | CLONE_SIGHAND | ...)`.
The thread branch always returns ALLOW, even when the policy denies or supervises
CLONE. Non-thread clone follows policy; `fork` and `vfork` are separate syscall rules.
Removing this inspection in favor of a syscall-number denial can deadlock JVM
thread creation. The kernel still validates the dependencies between clone flags.

### 3b. Int-ABI arguments — `EqualsAny32` low-word comparisons
For `int`-defined arguments (prctl option, socket domain) use `ArgCheck.EqualsAny32`: emit
LD_ABS of ONLY the args[i] LO word followed by per-value JEQ. The HI word of the u64 slot is
unspecified garbage on int ABI and must never participate in the comparison (issue-075 p3).
Adopted: UnsafePrctlInspector, SocketAddressFamilyInspector.

### 3c. `clone3` — always return `ENOSYS`

`clone3` is blocked unconditionally with `ENOSYS` (not `EPERM`) to force libc to
fall back to the inspectable `clone`. This is not controlled by `allowNonThreadClone`.

### 3d. `prctl` — whitelist safe options

```
BPF_LD(nr)
BPF_JEQ(syscall_nr == prctl, inspect, next_syscall)
BPF_LD(args[0])                    # load option
BPF_JEQ(PR_SET_NAME (15), allow, ...)
BPF_JEQ(PR_GET_NAME (16), allow, ...)
BPF_JEQ(PR_GET_SECCOMP (21), allow, ...)
BPF_JEQ(PR_SET_SECCOMP (22), allow, ...)
BPF_JEQ(PR_SET_NO_NEW_PRIVS (38), allow, ...)
BPF_JEQ(PR_GET_NO_NEW_PRIVS (39), allow, ...)
BPF_RET(DENY)
```

The JVM calls `prctl(PR_SET_NAME)` constantly for thread naming. Blocking `prctl`
outright (via `Syscall.PRCTL` in the block list) is **not safe and must never be done**:
it would block the whitelisted options and prevent `PR_SET_SECCOMP` from being called
during filter-stacking. The argument-inspection path above restricts `prctl` to the
safe subset while leaving installation and naming intact.
The safe branch always returns ALLOW, even under explicit PRCTL denial or a
denying default; unsafe options remain denied.

> **`allowUnsafePrctl = true`:** Setting this flag on the policy skips the argument
> inspection entirely. The ordinary per-syscall/default policy action then applies
> to every option. Use this opt-out only when options beyond the whitelist are required.

### 3e. Intentionally Unrestricted JVM Syscalls

The following syscalls are **deliberately not present in any argument-inspection sequence
or block-list**. They are left completely unrestricted because blocking them causes
catastrophic JVM instability:

| Syscall        | Reason left unrestricted                                                                                                                |
|----------------|-----------------------------------------------------------------------------------------------------------------------------------------|
| `futex`        | JVM thread parking/unparking and monitor synchronization. Blocking causes deadlock at the next `synchronized` block or `Object.wait()`. |
| `sched_yield`  | Thread scheduler cooperation during spinlock contention.                                                                                |
| `rt_sigreturn` | Return from JVM signal handlers (HotSpot uses `SIGSEGV` for safepoint polling). Blocking causes instant JVM abort.                      |
| `rt_sigaction` | HotSpot installs its own signal handlers at JVM init. Blocking prevents the JVM from starting.                                          |
| `madvise`      | GC page lifecycle management (ZGC, G1).                                                                                                 |
| `gettid`       | Thread identification used by GC and diagnostic paths.                                                                                  |
| `close`        | JVM and FFM close file descriptors constantly. Blocking causes fd leaks and runtime instability.                                        |

Do not add any of these to a policy's block-list. See `designs/core/security-considerations.md §9`
for the full safepoint/GC deadlock analysis.

### 3f. `allowMmapExec = false` Is a Hidden Default for ALL Policies

`allowMmapExec` defaults to `false` on every `Policy.Builder`, including **DENY_LIST**
(default-ALLOW) policies like `NO_NETWORK` and `NO_EXEC`. Regardless of a policy's
`defaultAction`, if `allowMmapExec` is `false`, the BPF program emits the `mmap(PROT_EXEC)`
argument-inspection sequence that blocks `mmap` calls with the `PROT_EXEC` bit set.

**Consequence for process-wide installation**: When `ContainedExecutors.installOnProcess()`
is called with any policy where `allowMmapExec = false`, the BPF filter applies to **all
threads**, including the JVM's JIT compiler background threads. The JIT compiler allocates
code-cache pages via `mmap(PROT_EXEC)`. These calls are blocked, causing:

```
os::commit_memory(addr, size, 1) failed; error='Operation not permitted' (errno=1)
# Native memory allocation (mmap) failed to map N bytes.
# JVM crashes fatally.
```

**Thread-local limitation:** A strict no-executable-mapping profile can also crash
HotSpot when installed only on a worker. Late JNI native-nmethod generation can
occur synchronously on that contained thread and require executable CodeHeap
growth. The retained relative-file read failure involved a late `size0` JNI
wrapper and a 64 KiB non-profiled executable heap expansion denied with `EPERM`.
The unsupervised installer returns no supervisor lease instead of constructing a
dummy callback after the irreversible boundary; cold lambda linkage can itself
require such executable CodeHeap growth. The [scoped correction](../../../plans/2026-10-17-containment-post-install-bootstrap-evidence.md)
removes that unnecessary bootstrap without permitting executable mappings.
Class loading or one successful warm read does not prove that all late native
nmethods are ready. Select the runtime profile explicitly for the substrate:
strict profiles remain fail-closed, without automatic detection or fallback.
Permitting executable mappings does not itself permit `execve` or `execveat`.

**Correct pattern when blocking network but NOT JIT:**
```kotlin
// WRONG — kills the JIT compiler process-wide:
ContainedExecutors.installOnProcess(Policy.NO_NETWORK)

// CORRECT — restricts network, leaves JIT alone:
ContainedExecutors.installOnProcess(
    Policy.builder().base(Policy.NO_NETWORK).allowMmapExec().build()
)
```

The preset `NO_EXEC` documents this and is **not** the process-wide HotSpot recipe.
Use `Policy.NO_EXEC_HOTSPOT` (or `.allowMmapExec()`) when installing on a JIT JVM.
`NO_NETWORK` and any custom DENY_LIST
policy must be treated with equal care.

### 3g. ALLOW_LIST Policies and Lazy Class Loading

When a policy uses `defaultAction = ACT_ERRNO` (allow-list mode), all syscalls not in the
explicit allow set are blocked — including `openat` and `open`. The JVM loads classes
lazily: a class is only loaded from its `.jar` via `openat` the first time it is referenced.

**Consequence**: If `openat` is not in the allow-list, **any class not yet loaded at filter
installation time cannot be loaded afterward**. This produces:

```
java.lang.NoClassDefFoundError: io/mazewall/seccomp/SeccompInstallationState$Failed
```

even though the class is on the classpath. The class loader makes an `openat` call,
which is blocked, causing `ClassNotFoundException`, which is wrapped as `NoClassDefFoundError`.

**Rule**: When writing code that will execute under an ALLOW_LIST policy that excludes
`openat`, all classes that code will reference must be explicitly touched (loaded)
**before** the filter is installed. This is distinct from `JitWarmup` (which was a
misguided global warm-up): this is **targeted pre-loading of the specific class graph**
that will execute under the restricted policy.

```kotlin
// Pre-load all internal state classes before installing the ALLOW_LIST filter.
SeccompInstallationState.Failed::class.java       // touched → loaded now
SeccompInstallationState.Verified::class.java     // touched → loaded now
// ... install ALLOW_LIST filter ...
// SeccompInstallationState.Failed can now be instantiated without openat.
```

This requirement does NOT apply to `PURE_COMPUTE` (which uses Landlock for filesystem
enforcement and does not block `openat` in the BPF filter), or to any DENY_LIST policy
(where `openat` is allowed by the default-ALLOW action).

---

## 4. Incremental Filter Stacking

### Why stacking exists

Seccomp filters are monotonic: once a syscall is blocked on a thread, it cannot be
unblocked. The kernel accumulates filters in a linked list; each new filter is evaluated
in order, and the most-restrictive result wins. `ContainedExecutors` stacks filters
incrementally to allow multiple `installOnCurrentThread` calls (e.g. from nested
internal experimental dispatch or the profiler) without wasting filter slots.

### How deduplication works

`ContainedExecutors` maintains an immutable **`ContainerState`** data class, updated atomically via `ThreadStateRegistry` (ThreadLocal) and `ProcessStateRegistry` (AtomicReference). This ensures a consistent view of the sandbox state across concurrent installations.

Before installing, `installInternal` computes:
- `newBlocks`: Syscalls in the new policy that map to a *higher priority (more restrictive) action* than the currently installed action.
- `needsMmapProtection`, `needsCloneProtection`, `needsPrctlProtection`: Gates for argument-inspection blocks.

**Optimization (Optimized Stacking):** Seccomp BPF filters are additive. If a previous filter already restricts `mmap(PROT_EXEC)`, non-thread `clone`, or unsafe `prctl` calls, `FilterInstallationPlanner` skips compiling duplicate argument-inspection blocks for these syscalls in the new stacked filter, preserving kernel instruction memory and the 32-filter depth budget.


### The `synchronized(processLock)` requirement

The deduplication check and the state update are inside `synchronized(processLock)`.
This prevents two threads from simultaneously calculating "this syscall is not yet
blocked" and both installing redundant filters, which would waste depth slots.
**Do not remove or weaken this lock.**

### The 32-filter depth limit

The kernel hard limit is 32 seccomp filters per thread (thread-local + process-wide combined).
- Depth ≥ 32: `IllegalStateException` is thrown before the install.
- Depth > 10: a `WARNING` log is emitted. Do not suppress this.

Exceeding 32 causes the next `seccomp()` call to return `EINVAL`, silently leaving
the policy partially unenforced. The current limit of 32 is enforced by the kernel
regardless of any library-level tracking.

### Process-wide vs. thread-local path

```
installOnProcess()  →  PureJavaBpfEngine.installOnProcess()
    - uses SECCOMP_FILTER_FLAG_TSYNC
    - TSYNC synchronises the new filter to **all threads in the same thread group,
      including those created after the call**
    - if seccomp(2) + TSYNC fails → throws `IllegalStateException` immediately;
      **never falls back to thread-local installation**
    - Kernel 5.7+ changed TSYNC semantics: pre-5.7, any mismatch returns `EINVAL`;
      5.7+ returns `EINVAL` only for true incompatibilities. In all cases,
      `mazewall` treats any TSYNC failure as a hard error.
    - updates PROCESS_BLOCKED, PROCESS_FILTER_DEPTH, PROCESS_ALLOWS_* atomics

installOnCurrentThread()  →  PureJavaBpfEngine.install()
    - uses flags=0 (thread-local only)
    - falls back to prctl(PR_SET_SECCOMP) on old kernels
    - updates THREAD_BLOCKED, FILTER_DEPTH, THREAD_ALLOWS_* ThreadLocals
```

`SECCOMP_FILTER_FLAG_TSYNC` and `SECCOMP_FILTER_FLAG_NEW_LISTENER` are mutually
exclusive. `NEW_LISTENER` is used exclusively by `Profiler`. Never combine them.

---

## 5. Landlock Integration

### Ordering requirement

Landlock installation calls `landlock_create_ruleset(2)`, `landlock_add_rule(2)`,
and `landlock_restrict_self(2)` — all standard syscalls. If seccomp is installed
first with a policy that blocks `openat` (e.g. `PURE_COMPUTE_UNSAFE`), these Landlock
syscalls fail before Landlock can activate.

**Enforced order in `ContainedExecutors.installInternal`:**
1. `applyLandlockIfNecessary(processWide, policy)`  ← first
2. `installSeccompFilter(...)`                      ← second

Owned preparation and the internal experimental dispatcher wrapper reach
`installInternal` through `installOnCurrentThread`. Public borrowed wrappers and
executor factories are retired; explicit required installation remains supported.

Dedicated child processes use the internal `installOnDedicatedProcess` entry. It accepts
filesystem policies only with Landlock TSYNC support, rejects fallback, and delegates to
the same process-wide installation transaction. It therefore records successful irreversible
stages before returning or throwing and preserves the ordering above. Portal workers require
this permanent baseline before dispatcher construction or readiness publication.

Do not change this order.

Installation fallback is captured once by `InstallationAttempt` before capability
probes/native stages. Platform rejection, CET failure handling, Landlock ABI/right
validation and errno classification, and receipt construction use that selection.
Standalone `LandlockSession` construction captures its own selection. Failed/bypassed
receipts preserve the original failure or unsupported-feature reason and the newly
applied Seccomp/Landlock progress snapshot. `requireInstalled()` rethrows a recorded
failure; successful inherited coverage can therefore have an empty attempt delta.
Receipt/progress/failure classes are preloaded before restrictive class-read rules
can make diagnostic allocation fail. This does not broaden the compiled policy.

`LandlockSession` captures its backend and structured kernel capabilities at
construction. `LandlockRuleset` retains the selected native owner; path operations,
add-rule/restrict calls, and owned descriptor cleanup use it explicitly. Applied
ABI diagnostics consume the captured capability value rather than probing again
after restriction. `Rejected`/`ProbeFailed` capabilities preserve errno/cause and
cannot be collapsed into ABI-zero unsupported bypass. Standalone legacy helpers
still select their own context; application-owned unified capture is subsequent
runtime work.

Supervised installation and cached task registration receive the attempt's selected
native backend explicitly. Reusing a shared daemon authorizes the calling thread
through that backend; daemon startup resources and retirement retain the manager's
lifecycle owner. The explicit installer captures notification support before native
callbacks. This preserves authority across Landlock-to-USER_NOTIF installation and
does not imply unified application-owned capability/runtime or daemon-lifecycle
capture. Registration leases remain receipt-owned and close after task execution.

The shared daemon manager now captures its lifecycle native owner at construction;
default socket transport is bound to that owner for acquisition, transfer and
retirement. Caller authorization remains a separate explicit selection when reusing
the daemon. Standalone socket entry retains live behavior through the same transport
implementation. Application-scoped shared-daemon lifetime is managed-runtime work.

Optional post-install self-verification also receives the attempt's selected backend
and enablement decision, captured before native stages. Default real/mock engine
classification belongs to the immutable native snapshot; explicit property opt-in/out
is read once per attempt. Liveness, denied-only and union-aware probes cannot switch
backends during execution. Standalone verifier entry selects its own snapshot and
gate before probing. Every enabled verification executes the bounded probe plan for
the current installation; identical instructions are not reusable installation
evidence across workers, native backends or merged filter trees. Stacked verification
requires merged state and cannot silently skip enabled checks. Compilation caches
remain independent of installation evidence.

Each installation attempt also retains a `CapturedPlatform`. Production capability
probes are bound to the selected native owner through the shared real-provider
implementation; support, Linux validation, Landlock, CET and USER_NOTIF decisions
retain the selected provider. Plain Seccomp privilege validation and TSYNC checks
receive the same selection. This does not consume the global provider-generation
cache as proof for an independently selected native backend. Standalone diagnostic
entry points remain live; application-owned prepared-context lifetime is subsequent
managed-runtime work.

`InstallationEnvironment` retains native backend, captured platform, fallback and
self-verification selection independently of mutable per-attempt progress. Dedicated
process preflight and installation share this environment, so capability callbacks
cannot replace the required FAIL selection between the two stages. The internal
worker entry accepts explicit environment reuse for owned prepared runtimes; ordinary
manual entries select a fresh environment. No ambient native override is involved.

JVM runtime-read closure admits exact classpath artifact files; their parent
directories are not implicitly granted. Actual class/resource directory entries
remain directory grants, and file rules omit directory-only read rights. Explicit
`allowJvmClasspath()` policy construction retains the same granularity. Required
runtime path-open or add-rule failures reject installation, retaining the errno in
failure evidence. Owned `ManagedRuntime` preparation now pins genuine descriptors and
builds a shared immutable ruleset before worker setup, rejecting missing grants rather
than silently widening future output to its parent. The additive actual-operation
resource owner validates selected ordinary-JAR bytes and generation; its packaging,
alias and physical-content limits are specified in
[prepared-resources-design.md](prepared-resources-design.md).

`ContainmentRegistryEffect.InstallationFailed` records terminal failure independently
of policy coverage and Seccomp engine-state rank. The interpreter retains the first
failure without rewinding applied stages. Registry merges carry thread/process
quarantine, and precomputed coordinator publications preserve an already-recorded
failure. Ordinary and dedicated-process installation entry reject quarantined scopes;
operator bypass or repaired probes cannot silently make a failed carrier reusable.

CET locking is a current-thread, verify-and-lock step before Landlock/Seccomp.
`ARCH_SHSTK_STATUS` uses Linux UAPI `0x5005` (not unlock `0x5004`) and only reports
enabled bits. Confirmation requires pre-enabled SHSTK, native LOCK success zero,
and enabled-status verification; late ENABLE is not used. `CetLocked` publishes
thread/backend-bound proof through the same effect interpreter. Quarantine and proof
survive later publication, and process merges never promote another thread's proof.
Requests for process-wide CET coverage fail before native installation. The
[CET guide](../../intel-cet-jvm-sandbox-integration.md) records exact runtime and
acceptance prerequisites.

### Per-thread application (THREAD_LANDLOCK_APPLIED_*)

`THREAD_LANDLOCK_APPLIED_READS` and `THREAD_LANDLOCK_APPLIED_WRITES` are `ThreadLocal<Set<String>?>`
that ensure the Landlock ruleset is applied only when the requested paths are not already covered
by an existing domain. Applying it a second time on the same thread creates a second
intersective Landlock domain that **narrows** permissions further. This can block JVM
classpath reads and cause `NoClassDefFoundError` at unpredictable points during lazy classloading.

### ABI version negotiation

Landlock `Landlock.kt` negotiates the highest ABI version the running kernel supports
via `landlock_create_ruleset(size=0, flags=LANDLOCK_CREATE_RULESET_VERSION)`. Requesting
unknown access bits can be rejected with `EINVAL`; userspace masking a required right
out for an older ABI is also insufficient protection. Required recipes explicitly
reject unavailable support. Strict prepared read-only/read-write recipes require ABI
3+ for truncation coverage, including `open(O_TRUNC)`. Always document and enforce
the minimum ABI version when adding required access rights.

### JVM classpath whitelist (`allowJvmClasspath()`)

If Landlock is active and a restricted thread triggers lazy classloading of a class
whose `.jar` file is not in the allowed read paths, the kernel returns `EACCES` and
the JVM throws `NoClassDefFoundError`. `WorkerPolicyBuilder.allowJvmClasspath()` reads
`java.home` and `java.class.path` at policy-build time to prevent this.

Always call `allowJvmClasspath()` when writing tests that activate Landlock on a
thread that may still lazy-load test infrastructure classes.

### ALLOW_LIST syscall floors: the bootstrap-read closure (`pread64`)

For **seccomp** allow-list floors (distinct from the Landlock path rules above), lazy
boot-class reads are served by *positional* reads on the modules image. A floor containing
`READ`+`LSEEK` but missing `pread64` fails those reads mid-stream with `EPERM`, which the JVM
surfaces as `ClassFormatError: Incompatible magic value <garbage>` — deterministic corruption,
not a clean IOException (issue-20260823-190000; proven via AllowListTest 2/2 fail → 0/2 pass).

Use `io.mazewall.enforcer.engine.JvmFloorPresets.fullJvmFloor()` (or at minimum
`BOOTSTRAP_READ_CLOSURE`) instead of hand-rolled lists, and validate narrow floors once with
`-Dio.mazewall.selfVerify=true` in CI. See `security-considerations.md §9.1`.

### Landlock TSYNC (ABI 8 / Linux 7.0+) & Ordering

Historically, Landlock rulesets were strictly thread-scoped and could not be applied retroactively to sibling threads. To lock down a multi-threaded JVM process on older kernels, a wrapper launcher (e.g., C or Rust) must apply the ruleset before invoking `execve` on the JVM.

Linux 7.0 (ABI 8) introduces `LANDLOCK_RESTRICT_SELF_TSYNC`, which synchronizes a Landlock ruleset across all existing threads in a process atomically. Mazewall separates its usage by containment boundary:
1. **In-Process Workers (`flags = 0L` default):** For `ManagedRuntime` / `ContainedExecutors` worker threads sharing a host JVM, `LANDLOCK_RESTRICT_SELF_TSYNC` remains **disabled by default** (`flags = 0L`) because retroactively restricting HotSpot JIT compiler, GC, and sibling test/service threads with worker VFS paths would break JVM internal paths and unrelated sibling workloads.
2. **Process-Wide Dedicated Enforcement (`LANDLOCK_RESTRICT_SELF_TSYNC` when requested):** Dedicated single-purpose worker processes (such as `:portals:worker` before readiness) explicitly enable `LANDLOCK_RESTRICT_SELF_TSYNC` (requiring ABI v8+) so every carrier/helper thread inside that isolated child process shares the Landlock filesystem domain.
3. **Baseline-Before-Local-Domain Ordering:** Always install the Tier 1 process baseline before entering local filesystem domains (including manually restricted parked sibling threads). Note also that process-wide Seccomp installation uses `SECCOMP_FILTER_FLAG_TSYNC` while `MazewallProcess` subprocess launch strictly forbids both `SECCOMP_FILTER_FLAG_TSYNC` and `LANDLOCK_RESTRICT_SELF_TSYNC`.

### `applyRestrictiveBarrier()` vs. `applyRuleset(policy)`

- `applyRuleset(policy)` — enforcement path; used by `ContainedExecutors`.
- `applyRestrictiveBarrier()` — applies a restrictive Landlock domain. This is used by the **Iterative Profiler (Tier A)** to trigger path denials that are then caught and resolved. In older design iterations, it was used with `MAZEWALL_PROFILER_AUDIT=true` to trigger kernel audit events, but this is now deprecated for transparent profiling as Landlock lacks a permissive mode.

---

## 5a. Owned synchronous runtime generations

`ManagedRuntime.open` runs explicit process-baseline installation on a trusted platform
manager using one retained `InstallationEnvironment`. Baseline mapping-floor/runtime
mismatch and bootstrap from narrower/failed worker scopes are rejected. The manager
uses a bounded queue, and only that manager may construct domain workers. New workers
do not inherit another domain through an automatic executor replacement path.

Each fixed JDK executor generation requires every worker receipt before publishing
readiness. Receipt registration is retained through physical retirement. Definitions
use the same immutable snapshot/compiler pipeline. `DomainLimits` bounds worker count
and admitted logical work; AbortPolicy never redirects protected work to callers.
Generation readiness/drain/failure/retirement decisions have a pure lifecycle evaluator.
An early installation failure may stop executor prestart before all requested
workers exist. Startup accounting excludes those uncreated workers while keeping
the generation failed and preserving its original cause. Physically created
workers still require retirement and receipt cleanup before release.

Invocation result delivery and physical `ExecutionEnd` are separate minimal-stage
views. Queued cancellation removes the never-started body and releases admission;
running cancellation interrupts cooperatively and holds admission until body/cleanup
ends. Worker association is synchronized against late cancellation. Failed generations
stop admission; live failed work cannot be concealed by new capacity. Drain checks
actual thread retirement and receipt cleanup, not only executor counts or completed
result futures. Incomplete bounded close remains explicit and non-admitting.

Canonical synchronous entry is `Mazewall.callContained(runtime, domain, Callable)`.
The pure closed transition guard dispatches from an unbound host, permits inline
execution only in the exact active domain, and rejects different/unknown scopes.
Logical invocation context is installed only around the body and restored in finally;
it never overrides native authority or copies arbitrary caller ThreadLocals. Read-only
evidence retains library-observed nested containment and transition failure, including
when business code catches it. Normal caught business exceptions do not manufacture
containment evidence. Unobserved/swallowed kernel errors are not detectable through
this metadata, and uncertain permission provenance remains uncertain.

### Independently owned helpers and late callbacks (R1/A12)

An independent JDK executor is outside the owned worker's Landlock domain only
when its actual execution thread has that placement. Merely constructing an executor
does not start its threads: lazy creation from a restricted body can inherit that
body's irreversible native restrictions. Acquire and prestart intentional independent
helpers during trusted bootstrap, before entering the protected body. They still retain
the permanent Tier 1 process baseline; "outside worker Landlock" does not mean
unconditionally unrestricted, protected by that worker, or a production escape fix.

[OwnedIndependentHelperNativeTest](../../../../enforcer/src/integrationTest/kotlin/io/mazewall/enforcer/api/execution/OwnedIndependentHelperNativeTest.kt)
uses the public owned runtime and a separately
acquired, actually prestarted JDK helper. The installed body offloads a successful
read, then fails its own read of the same file. The genuine NIO `AccessDeniedException`
is retained as the default classifier's cause, with `INFERRED_PERMISSION_FAILURE`
and no invented syscall/errno attribution. Required worker installation and actual
same-file behavior establish placement without authenticating JDK exception provenance.

Only after observing the invocation's physical `ExecutionEnd` does the fixture attach
`handleAsync` with that explicit helper executor. A latch holds the actual callback
while owned drain completes and the actual worker thread is dead. The callback then
reads the same file successfully. Its result and finally are not helper retirement:
the separate helper owner shuts down, awaits termination and joins its acquired
physical thread. Invocation delivery/primary failure/end identity remain unchanged.
No sleep, common pool or future-done flag establishes these lifecycle boundaries.
In applications, intentional asynchronous work needs its own explicit containment
and lifetime owner; attaching a callback never extends the synchronous body contract.

### Explicit custom supervised preparation

`runtime.prepare(policy, limits, scopingPolicy)` copies the selected handler map once
on the trusted invoking caller, outside lifecycle locks and before manager dispatch.
The exact callback references and immutable syscall membership are retained for all
workers of that generation, using the existing captured `InstallationEnvironment`
and installer. Callback state itself is trusted application code, not deeply frozen.
Existing preparation signatures keep default scoping and transfer no caller metadata.
Capture failures preserve original ordinary/fatal identity; required worker startup
failures publish no domain and enter no body. Receipt/session ownership lasts through
physical worker retirement, with the existing bounded incomplete-drain reporting.

Custom supervision requires explicit `Supervision.prepareSupervisor()` during trusted
bootstrap **before** `ManagedRuntime.open` installs its permanent process baseline.
The agent demo preserves its launch-compatible PTRACE/MOUNT/UNSHARE/CHROOT baseline,
custom public-address CONNECT callback and exact authorized-analysis VFORK/FORK
callbacks. It deliberately permits CLONE/CLONE3/EXECVE/EXECVEAT in those worker
policies; an additional no-process baseline would destroy the approved analysis tool.
Synchronous HTTP connect executes on the owned web worker; unrelated helper executors
are not covered merely by being created there.

The agent's synchronous HTTP path returns normal/error bodies and respects supported
response Content-Type charsets with UTF-8 fallback. One monotonic two-second timer
covers connection and response-header acquisition, then ends before buffered body
consumption; a per-read inactivity timeout is not an equivalent contract. The deadline
observer only requests disconnect and is joined before actual body end, with no HTTP
execution fallback. Tool closing rejects new admission and captures cancellation under
a short monitor. Submission/resource waits and execution/drain occur outside it;
publication crossing the snapshot requests cancellation itself, while the existing
owned invocation retains physical end and admission until body/cleanup completion.

The demo requires VFORK selected before JDK ProcessImpl initialization. Actual JDK25
FORK-mode testing bypassed those exact spawn callbacks (glibc fork can use the allowed
CLONE route; the fixture is not a syscall trace); the demo rejects
an explicitly incompatible launch setting before tool construction. A changed system
property cannot prove or change an already initialized ProcessImpl mechanism. The
existing application startup argument and trusted early bootstrap remain required.
Native fixtures prove the custom callbacks actually allow/deny acquired connections,
approved shell work and denied web-stack spawn, and retain cause/fatal identity and
physical retirement. This experimental mechanism is not a complete ACE boundary.

### Explicit declared invocation metadata (C8)

Existing `submit(domain, Callable)` and `Mazewall.callContained(runtime, domain, Callable)`
transfer no caller metadata. An application can explicitly call
`runtime.captureInvocation(domain, InvocationContextBridge, Callable)` **on the current
invoking caller, before admission**, then pass the decorated Callable to either existing
entry point. Capture runs immediately, outside lifecycle locks, without manager dispatch.
The returned Callable requires the exact registered domain and an active owned invocation;
it cannot install context on a caller or unrelated executor. Same-domain synchronous nesting
uses the existing inline transition and the outer admission, not another permit.

`InvocationContextBridge.capture(): InvocationContextSnapshot` is a trusted application
seam. The final snapshot takes `Map<String, String>` and a JDK
`Function<Map<String, String>, AutoCloseable>` installer. It defensively copies declared
string values with `Map.copyOf`; mutation of the caller's input cannot change admitted
metadata, and the installer receives an unmodifiable map. Application-specific installers
read invocation values from that map, use stable configured collaborators, change only
declared context, and return an exact prior-context restoration. The callback itself is
trusted code, not a deep-immutable closure or a new authorization capability. No automatic
ThreadLocal scan, request/connection/transaction transfer or framework dependency is added.

The existing `OwnedInvocation` boundary applies the snapshot on the actual owned worker
and restores in finally. Nested restoration returns to the exact outer context, rather than clearing it.
Queued cancellation never applies the snapshot. Running cancellation can deliver to the
caller before restoration ends; restoration still holds physical `ExecutionEnd` and admission.
Application failure (including a missing restoration token) or restoration failure records
observed failure and quarantines the entire generation using its existing retirement owner:
unproved context is never reused. A caught nested context failure cannot make the outer result
successful. A captured body fatal likewise retires after restoration even if outer code catches
it. Cleanup ordering retains the original primary and suppresses cleanup; a later cleanup
`Error` promotes over a nonfatal primary, but never replaces an existing fatal primary.
Ordinary body failure with successful restoration retains healthy worker reuse and existing
containment classification/cause identity.
Generation failure does not pre-publish the originating worker's raw body failure: that
invocation still performs canonical caller classification and publishes its matching end
outcome. Other admitted work retains existing generation-failure/cancellation handling.

For example, a trusted Java application with its own `ThreadLocal<Map<String, String>> labels`
can supply the bridge without changing the Callable API:

```java
InvocationContextBridge bridge = () -> new InvocationContextSnapshot(labels.get(), metadata -> {
    var previous = labels.get();
    labels.set(metadata);
    return () -> { if (previous == null) labels.remove(); else labels.set(previous); };
});
Callable<String> captured = runtime.captureInvocation(domain, bridge, () -> labels.get().get("request"));
String result = Mazewall.callContained(runtime, domain, captured);
```

The public bridge, snapshot constructor and runtime capture method exist for this Java/Kotlin
application interop; snapshot execution and failure ownership remain internal. Strings are
declared metadata, not Spring `Authentication`. The existing optional Spring
`InvocationContextBridge` and supported `DelegatingSecurityContextCallable` keep their separate
context-reference qualification and published API: Security capture occurs once per invocation,
not again through this bridge. Trusted callers must not mutate captured Security context or
Authentication objects. Actual Spring Security/H2 controls verify that caller transaction
resources are excluded and actual worker transactions remain on their own advisor chain.

This API covers synchronous materialized bodies. Completion observers and arbitrary
helper/lazy work do not inherit coverage merely from a future. Current nested dispatch
is rejected; canonical synchronous nesting uses the exact inline/reject contract above.
Thread-scoped containment shares memory and descriptors and is not a complete ACE
boundary. Portal ownership and immutable artifact-generation binding retain their
separate required gates.

## 6. `PureJavaBpfEngine` Installation Sequence

One immutable native-engine view owns the plain installation sequence. BPF packing,
`no_new_privs`, raw seccomp, prctl compatibility fallback, EINTR retries, and mode
verification receive the same `NativeEngine` explicitly. The enclosing installation
attempt supplies its captured backend to both CET and this pipeline. Standalone
engine entry captures its own view once. No scoped ambient engine override or
mutable singleton provider setter is used. Native I/O still crosses trait methods;
the architecture rules recognize `snapshot()` as trait selection and independently
ban mutable trait lookups inside the plain engine/state pipeline.

For reference: the exact steps performed by `PureJavaBpfEngine.installInternal()`:

```
1. prctl(PR_SET_NO_NEW_PRIVS, 1)         → required before any unprivileged seccomp call
2. Arch.current()                         → resolve arch (x86_64 / aarch64)
3. BpfFilter.build(arch, policy)          → compile BPF program
4. Arena.ofConfined().use { arena ->
     LinuxNative.newSockFProg(arena, filters)   → pack sock_fprog struct (FFM)
     syscall(seccompNr, SECCOMP_SET_MODE_FILTER, flags, &prog)
   }
5a. If syscall returns 0 → success
5b. If thread-local and syscall fails:
       prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)  ← older kernel fallback
    If process-wide (TSYNC) and syscall fails → IllegalStateException (no fallback)
6. prctl(PR_GET_SECCOMP) == 2             → verify filter is active
   (skipped if Syscall.PRCTL is in the blocked set — prctl would be blocked)
```

---

## 7. FFM Struct Layouts

Supervisor and profiler daemon startup share the platform `ChildStartupTransaction` resource
mechanism, not a lifecycle reducer. Endpoint, process, output pump, and shutdown hook remain
provisional until readiness commits a `ChildProcessResources` owner. Failed authorization
(`PR_SET_PTRACER`, including `EPERM`/`EACCES`), launch, hook registration, readiness, or
interruption triggers rollback. Cleanup attempts all owned releases, bounds child reaping
and pump joining, and uses the same launcher that created the endpoint. A supervisor is not
published as running before readiness; an unexpected exit after publication retains the
supervisor's fail-closed halt policy. Intentional retirement first removes the running state
so pump EOF cannot be mistaken for an unexpected exit. Output observation does not take the
manager lock while cleanup joins the pump.
Failed retirement remains owned and retryable before another daemon can be spawned, including
provisional startup rollback. `stop()` retries that provisional owner even when no running context
was published. Fatal cleanup errors outrank ordinary startup failures, retaining earlier failures
as suppressed evidence; every independent release is attempted. Completed resource releases are
not repeated. See the [startup migration guide](../api/daemon-startup-migration.md).

The notification daemon retains each session's eventfd wakeup with its original connection owner.
Admitted signal and drain operations are counted through physical exit; retirement remains Pending
while they are active. A dispatched close with an uncertain result remains Unknown, retains its
original owner and failure, and is never replayed. Eventfd Unknown closes admission and requests
global shutdown. A connection descriptor with an uncertain close also remains owned and consumes
one of the existing `maxConnections` reservations, but does not by itself close admission or stop
other sessions; this permits later helper retirement while capacity remains. Admission reserves
capacity before accepting or taking a direct connection, and the public `clientSockets` list is
observational rather than admission authority. At capacity, the listener poll is disabled until
capacity returns, without a readable-backlog spin. The daemon's supervisor exchange borrows its
control socket; the original connection is its sole closer. See
[`EventFdCompletionWakeup`](../../../../platform/src/main/kotlin/io/mazewall/platform/seccomp/daemon/EventFdCompletionWakeup.kt),
[`SeccompDaemonEngine`](../../../../platform/src/main/kotlin/io/mazewall/platform/seccomp/daemon/SeccompDaemonEngine.kt),
[`SupervisorDaemonEngine`](../../../../enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorDaemonEngine.kt)
and the owning [eventfd](../../../../platform/src/test/kotlin/io/mazewall/platform/seccomp/daemon/EventFdCompletionWakeupTest.kt) and [supervisor daemon](../../../../enforcer/src/test/kotlin/io/mazewall/enforcer/supervisor/SupervisorDaemonEngineTest.kt) tests.

The internal daemon's JVM-callable `handleConnection` descriptor remains callable, but capacity,
cutoff or duplicate rejection now leaves the supplied socket with its caller. An unadmitted direct
`processConnectionStep` cannot start an Active session. Callers must not infer native Live readiness
or physical listener retirement from these controls. Eventfd construction and arena pre-return windows,
actual arena-close failure qualification, and the separate profiler and daemon cleanup diagnostics
remain open; see the bounded acceptance record (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task-eventfd-ownership-full-build-fixed2/controller-decision.md`).

Transient off-heap structs use `Arena.ofConfined()` for automatic deallocation.
The daemon's reusable notification and response buffers use process-lifetime shared
`SegmentPool.owned(...)` pools. Each session holds generation-specific `SegmentLease`
objects and closes those leases during cleanup; it never returns a raw native address
or closes a global pool. Partial session-buffer acquisition returns any acquired lease
and closes the session's confined ACK arena. See the
[SegmentPool migration guide](../api/segment-pool-migration.md) for pool ownership and
the limits of the checked segment accessor. Key layouts:

### `sock_filter` (8 bytes)
```
offset 0: code  (unsigned short / JAVA_SHORT, 2 bytes)
offset 2: jt    (unsigned byte  / JAVA_BYTE,  1 byte)
offset 3: jf    (unsigned byte  / JAVA_BYTE,  1 byte)
offset 4: k     (unsigned int   / JAVA_INT,   4 bytes)   ← MUST be JAVA_INT, not JAVA_LONG
```

### `sock_fprog` (16 bytes on x86_64)
```
offset 0: len     (short / JAVA_SHORT, 2 bytes)  — number of sock_filter instructions
offset 2: padding (6 bytes for alignment)
offset 8: filter  (address / ValueLayout.ADDRESS, 8 bytes)  — pointer to sock_filter array
```

Getting `k` wrong (using `JAVA_LONG` instead of `JAVA_INT`) produces a silently-corrupt
BPF program. The kernel BPF verifier may or may not catch this depending on the values
involved — it is not safe to rely on the verifier as a correctness check.

The FFM packer owns the writable filter array. It populates each entry through
the width-specific `SockFilterSegment` setters and returns a read-only view of
the completed `sock_fprog` header for installation. The header and array share
the caller's arena lifetime.

---

## 8. `errno` Capture Pattern

```kotlin
// Correct pattern (from LinuxNative.kt):
val capturedState = CAPTURED_STATE_LAYOUT.allocate(arena)
val handle = Linker.nativeLinker().downcallHandle(
    addr,
    descriptor,
    Linker.Option.captureCallState("errno")
)
val result = handle.invokeWithArguments(capturedState, ...)
val errno = capturedState.get(ValueLayout.JAVA_INT, errnoOffset)
// Read errno BEFORE any other FFM call — the captured state is not thread-safe
// across multiple calls.
```

Do not call `Native.getLastError()` — this method does not exist in the standard
JDK FFM API. Do not read errno after performing another FFM downcall, as the
captured state segment reflects only the most recent call.

---

## 9. Logging & Metrics inside a Sandboxed Thread

Applying strict sandboxing rules (like `Policy.PURE_COMPUTE_UNSAFE` or restricted Landlock paths) to individual worker threads introduces a critical operational challenge: **logging and metrics execution**.

### The Problem
If a sandboxed task thread attempts to execute synchronous logging or metrics updates (e.g., standard file writes, TCP/UDP socket transmissions, or JMX updates):
1. The kernel intercepts the filesystem write (`write`, `writev`) or network system call (`sendto`, `sendmsg`, `connect`).
2. The system call is aborted, returning `EPERM` or `EACCES`.
3. The sandboxing engine catches this and throws a `ContainmentViolationException`, crashing the task prematurely.

### The Solution: Asynchronous Logging & Metrics
To avoid crashing JVM tasks when logging under a sandboxed thread, you must ensure that all logging and telemetry output is decoupled from the task execution thread:

* **In-Memory Decoupling**: The sandboxed task thread must write its log events and metrics data directly to an in-memory queue (e.g., a lock-free Log4j2 `Disruptor` ring buffer, a `ConcurrentLinkedQueue`, or a lock-free telemetry buffer).
* **Out-of-Process / Helper Thread Offloading**: An unrestricted, uncontained background helper thread (which runs outside the thread-scoped sandbox) consumes the events from the queue and performs the actual systems-level I/O operations (writing to the disk or pushing metrics over network sockets).

---

## 10. Future Roadmap: Process-Wide Namespaces & cgroups (Tier 1 Expansion)

To reinforce process-wide (Tier 1) security boundaries without breaking JVM thread orchestration, the roadmap includes introducing optional native integrations for **Linux Namespaces** and **cgroups**:

1. **Process-Wide Namespaces (Mount / Network / PID):**
   - **Why:** Running the entire JVM within its own dedicated namespaces at startup establishes a physical boundary that mitigates ACE escapes to the host.
   - **Implementation:** Leveraged strictly at startup/initialization (Tier 1) via a custom native launcher or early process bootstrap (e.g., via `unshare` before JVM thread pool creation). Thread-local namespace isolation is explicitly avoided due to GC signal routing and thread-dumping breakages.
2. **cgroups v2 Resource Restrictions:**
   - **Why:** Mitigate Denial of Service (DoS) attacks (e.g., CPU exhaustion, memory ballooning) initiated by sandboxed tasks.
   - **Implementation:** Bind the JVM process or specific system cgroup slices to strict resource boundaries at initialization.

---

## 11. Experimental: Stacktrace-Enforced Scoping (L4 Call-Path Binding)

The existing `Thread.getStackTrace` mechanism below is legacy/experimental. The
separate [live stack scoping contract](live-stack-scoping.md) has a native core only;
its reviewed guard, bridge and enforcement remain proposed, unimplemented and
unqualified, and never silently fall back to that mechanism.
Executable-memory restrictions do not make JVM stack metadata unforgeable; neither
path is an ACE or hostile-plugin boundary in shared memory and FD space.

In addition to static syscall filtering, `mazewall` supports dynamic **Stacktrace-Enforced Scoping** (using `StacktraceScopingPolicy` and `JvmStackInspector`). This binds a system call's permission check to the calling JVM execution stack trace in real time.

### The Safepoint Deadlock Problem
* Thread creation (`Thread.start()`) and process spawning (`ProcessBuilder.start()`) both rely on `clone` (or `clone3`) syscalls under the hood.
* When a syscall is supervised under `USER_NOTIF`, the kernel suspends the tracee thread.
* The supervisor must obtain the JVM stacktrace of the suspended thread using `Thread.getStackTrace()`. This forces a JVM safepoint.
* However, because the tracee thread is suspended in `Thread.start()` holding internal classloader and thread monitors, it cannot reach the safepoint.
* This results in a permanent circular deadlock.

### The JVM-Independent Solution (BPF-Level Separation & State-Based Propagation)

Rather than relying on JVM-specific configuration arguments (like `-Djdk.lang.Process.launchMechanism=vfork`), `mazewall` implements a clean, system-level design to enforce stacktrace-based scoping for process spawning safely:

1. **BPF-Level Clone Flag Inspection (Preventing Deadlocks):**
   JVM thread creation (`Thread.start()`) utilizes the `clone`/`clone3` syscalls with the `CLONE_THREAD` flag (value `0x00010000`). Blocking or suspending this path results in JVM-internal deadlocks.
   The BPF program is configured to inspect `clone` flags and **unconditionally allow** calls where `CLONE_THREAD` is set. Non-thread-creating `clone` calls (which indicate process creation, such as those from `posix_spawn`), along with `fork` and `vfork`, are routed to `USER_NOTIF`.

2. **Parent Stack Trace Capture on Spawn Entry:**
   When the parent JVM thread ($T_{parent}$) calls `vfork`, `fork`, or a process-spawning `clone`:
   - The seccomp filter traps the entry.
   - The JVM validation listener captures the stack trace of $T_{parent}$ and runs the spawn policy callback. Only an approved spawn with a nonempty stack may register authorization before the syscall continues.
   - Each `SupervisorRuntimeContext` owns a `SpawnAuthorizationStore`. The key is the parent's process ID (TGID) plus `/proc/<pid>/stat` start-time ticks, so reuse of a PID does not reuse authorization. Unavailable TGID or process identity rejects the spawn; there is no TID-only fallback.

3. **State-Based Propagation on Child `execve`:**
   When the child process ($PID_{child}$) calls `execve`/`execveat` to run the target binary:
   - The seccomp filter intercepts `execve`.
   - The supervisor daemon reads `PPID` from `/proc/$PID_{child}/stat` to verify it is a descendant of the JVM.
   - For an exec with no live JVM stack, the JVM validation listener resolves the parent's current process identity and atomically consumes authorization from its own session. Missing, expired, consumed, closed, or unresolvable authorization denies exec, even when no policy callback is installed.
   - Authorization lasts at most the existing ten-second monotonic TTL and is valid at its exact boundary. Each registration permits one consume, including when the subsequent exec policy rejects it. The last task lease clears pending authority without closing the reusable store. Listener termination and installation-owner retirement close it permanently.
   - Stack containers and frames are copied at registration and when constructing or reading a successful result.

The store holds one outstanding authorization per parent process identity. It does not bind a registration to a particular future child, and concurrent spawns from the same process can replace one another. Multiple exec attempts (including helper-to-target exec or PATH retries) need separately validated authority; they cannot replay one spawn entry. This experimental stack propagation does not replace the process-wide Tier 1 baseline, child ancestry checks, or the secure-exec path's existing fail-closed rewrite requirements. Thread-scoped containment remains an incomplete ACE boundary.

### Supervisor session and reply ownership

Supervisor/profiler installation uses one 30-second monotonic handshake budget,
covering the install notification, listener readiness and caller proceed waits.
`mazewall.supervisor.installTimeoutMillis` may lower this budget to 1–30000 ms;
invalid values fail before installation. Interruptions do not renew the deadline
and the caller's interrupt status is restored. A reducer retains the last completed
stage (prepared, filter applied, descriptor transferred, ready) when setup fails;
a late successful kernel installation cannot erase a previous failure or its
irreversible application. The permanent supervisor lifetime rejects later task
registrations after listener failure, including failure observed during startup.
Applied-stage publication is complete only after its callback returns or throws.
Timeout cleanup joins any in-flight publication and observes the same callback
failure without invoking it twice. This callback must be short and nonblocking;
its completion is required even after the handshake budget expires.

Default installation IPC creates a private CLOEXEC socket with nonblocking connect,
then restores its stream flags for the existing listener. SCM_RIGHTS sends use
MSG_DONTWAIT and deadline-bounded writable polling, with at most eight send attempts.
Permission failures are terminal. Supervisor and profiler production installers use
this shared transport; injected connect/send callbacks are fault-injection seams
and cannot provide the production deadline guarantee when they block arbitrarily.
The local seccomp listener has one atomic owner: the failing caller may reclaim it
until the coordinator claims it for send, after which only the coordinator closes
it. A late connection is closed before callback transfer. Socket ownership passes
to the listener callback on entry, including startup failure. Invalid supervisor
acknowledgments publish failed listener health before releasing readiness, and
cleanup failure cannot suppress that health notification. Neither a setup timeout
nor listener closure removes an installed kernel filter. Notification admission
and helper isolation are separate processing stages described below and in the
[cross-module liveness contract](../core/notification-liveness-contract.md).

The shared `SeccompSessionHandler` accepts one notification at a time and owns its
30-second monotonic deadline. `SeccompNotifHandler.beginNotification` returns
reactor-confined `NotificationWork`; every poll yields `Await` or a terminal reply
effect. Idle and interrupted reactor polls also advance pending work. Supervisor
helper completions are observed by the reactor; their completion callbacks have
resource-disposal authority only. A single CAS lease admits either the completed
reply or the deadline's one EPERM send attempt. ENOENT, hard native failure, and a
throwing terminal effect consume that lease permanently and terminate the session.
Normal SEND/RECV interruption retries have an eight-attempt ceiling; timeout denial
does not retry. Native notification/reply layouts and private control frames are
unchanged.

Before preparation, a daemon-owned admission ledger permits at most 128 admitted
notifications total and eight per TID, shared across all listener sessions. Each
notification owns an idempotent counted lease, released on completion, failure,
timeout, or listener teardown. Admission rejection bypasses argument inspection
and JVM validation and makes one EAGAIN terminal send attempt, including under
EINTR. Helper-queue EAGAIN replies also use one attempt. These limits count work
received by the reactor; they do not limit notifications still queued in the
kernel or impose a traps-per-second rate limit.

`ControlSocketExchange` moves a frame through partial nonblocking writes and reads,
using the same notification deadline throughout. It changes status flags only on
the daemon-owned private control endpoint, never on an imported tracee socket.
EAGAIN yields; EINTR has a finite per-exchange budget. Secure-exec rewrite exchange
is advanced before the terminal reply is admitted. No timer thread, watchdog, or
blocking JVM worker is introduced by this protocol.

The production daemon now uses an authority-helper conversation for every
notification. Tracee argument reads, proc inspection, cwd capture, descriptor
import, path resolution, open execution and secure-exec target/NUL preparation
run in an independently terminable helper process. The reactor admits the job,
polls immutable bounded snapshots, advances the JVM control exchange and owns
all reply ioctls. It checks ID_VALID after preparation, before releasing a JVM
decision, and before accepting a result. A late or invalid result can only be
disposed. The older synchronous coordinator and direct executors remain fixture
seams; the daemon factory explicitly selects authority-helper work.

The helper pins `/proc/<tid>` and the corresponding pidfd, rechecks the pinned
task after pidfd acquisition, and uses proc-relative handles thereafter. Memory
reads use read-only positional access through an opened `mem` capability, so
task exit cannot redirect a read to a recycled numeric PID. Memory ranges
are checked against readable mapping coverage before and after each memory read;
pathnames are read in page-sized chunks and stop at the first NUL. Non-readable
or unmapped arguments fail with EFAULT. `/proc/mem` reads and the mapping checks
are not atomic against concurrent tracee mmap/mprotect operations; this remains
a bounded argument snapshot, not a guarantee of atomic memory capture. Directory capabilities
are retained through authorization and execution. Relative opens use the tracee's
captured cwd or imported dirfd, including after rename. Absolute opens use its root
through a distinct typed capability key, never a numeric tracee-dirfd sentinel.
Relative operations reject negative dirfds other than AT_FDCWD with EBADF before
capability lookup. Absolute opens ignore the supplied dirfd as the kernel does,
with openat2 RESOLVE_IN_ROOT; the existing absolute-path RESOLVE_BENEATH rejection
and open_how values remain enforced. Canonical bypass roots are captured from the
daemon before notification processing; the helper's classpath cannot widen them.
The existing filesystem symlink/rename races and thread-containment limitations
still apply; this is not a claim of race-free policy path resolution.

Approved `accept` and `accept4` continue in the tracee. The kernel copies any
peer-address output under the original task identity and returns EFAULT for an
unwritable page. The helper does not accept the socket or write peer memory:
`process_vm_writev` has no pidfd form, and `/proc/task/mem` can force writes
through read-only mappings. Open and connect stay on copied-argument injection;
CONTINUE is not a pointer-resume for those routes.

The notification deadline no longer waits for these tracee filesystem/memory
operations on the reactor. As with any JVM service, scheduling and native-kernel
progress are external assumptions: SIGKILL cannot immediately reap a process
stuck in uninterruptible kernel sleep. Failed bounded reaping keeps the slot
unavailable, reports failure, and never permits replacement or a second reply.
This does not claim universally bounded kernel resource reclamation. Accept peer
output is the kernel's write on CONTINUE, not a helper memory capability.

`SupervisorSessionHandler` coordinates `SupervisorSessionMachine` transitions, bounded argument inspection, the JVM verdict exchange, route effects, and session teardown. `JvmVerdictExchange` owns the existing fixed-size control frame and returns a sealed verdict, timeout, malformed-frame, or transport-failure outcome. It rejects mismatched notification IDs and invalid path lengths/UTF-8, and closes the control connection on an unusable response.

An unusable exchange remains terminal even if closing its connection fails. Its typed outcome retains the cleanup exception alongside the primary failure; the session records both and refuses subsequent notifications. Preparation-only recovery cannot reinterpret an execution or exchange failure as successfully handled work.

Open, socket, and secure-exec route executors return `SupervisorReplyEffect` values. They cannot send a kernel reply. The single `SupervisorReplyInterpreter` owns CONTINUE, ERROR, value replies, atomic ADDFD-with-SEND, and secure-exec terminal operations. A notification reaches `Replied` only after confirmed native success. A failed native reply or post-reply cleanup terminates the session; it never triggers a second reply.

`SupervisorSessionHandler` reaches those route executors only through one
`SupervisorRouteDispatcher`. The dispatcher owns route preparation, authority and socket
helpers, executor lifecycle, and terminal-effect mapping. Route helpers are implementation
details of `io.mazewall.enforcer.internal.supervisor`; other packages may depend only on the
supervisor protocol/facade types and cannot execute a route directly.

Enforcement compilation rejects a default `ACT_NOTIFY` action and explicitly supervised syscall numbers without a known supervisor route. Profiling is exempt because it observes rather than authorizes operations. Unknown supervisor kinds deny before JVM validation and cannot gain authority from an allow or FD-injection verdict. An FD-injection verdict is accepted only for open, connect, and accept routes.

Open fast-path authorization requires a resolved path and a copied pathname. Unresolved names deny with EPERM regardless of `.class`, `.jar`, or `META-INF/` spelling. Resolved JVM bypass paths use the open executor and atomic FD injection, never CONTINUE; other resolved paths require JVM validation. This removes tracee-memory pointer resumption without claiming race-free filesystem resolution: the existing open executor and filesystem preparation limitations above still apply. Ordinary CONTINUE is confined to audited spawn and approved accept after JVM authorization. Fork/vfork and clone authorization depend on parent identity and register flags, not clone's stack/TID pointer contents. Accept continuation lets the kernel copy peer output; it is not a helper-side memory write. Secure exec retains its separate, experimental rewrite protocol and documented limitations.

Supervised `connect` imports the original socket with `pidfd_getfd` inside the authority helper and connects that same open-file description. It returns the terminal value zero, not a replacement FD. Socket type, binding, options, and status flags therefore remain attached to the original tracee descriptor. Approved `accept`/`accept4` continue in the tracee so the kernel creates the connected descriptor and applies requested flags, including CLOEXEC, under the original task identity. Native `EINPROGRESS`, `EAGAIN`, permission errors, and timeout errno are returned unchanged; neither route changes shared file status flags or retries by creating another socket.

The supervisor JVM owns one bounded `SocketHelperPool`, with four reusable independently terminable helper JVM slots and at most 64 queued operations. Internal settings `mazewall.supervisor.socketHelpers` (1–32) and `mazewall.supervisor.socketQueue` (1–4096) are validated before executor creation. Production prewarms all slots with ordinary counted jobs before announcing daemon readiness, under one shared startup budget of five seconds by default; failure prevents readiness and runs normal pool cleanup. An explicit `mazewall.supervisor.prewarmTimeoutMillis` value must be ASCII decimal from 1 through 15000 milliseconds; invalid values fail before supervisor child launch or direct-daemon prewarm. The manager forwards only the validated canonical value to its supervisor JVM. This outer budget does not change the separate five-second helper connection wait, ten-second pool cleanup budget, or 30-second parent readiness wait. Fixtures can retain lazy startup. Slots execute one operation at a time, retain clean children, and replenish failed/cancelled children only after reaping. Queue saturation releases request ownership and returns `EAGAIN`. Private mode-0700 UNIX endpoints carry owned CLOEXEC SCM_RIGHTS descriptors. Standalone socket-operation frames carry copied socket addresses (at most 128 bytes), accept flags, errno, and peer-address snapshots; no confined arena crosses the process boundary. Authority frames additionally carry the immutable notification registers so only the child performs tracee-memory reads.

The retained standalone-operation protocol also carries capability-relative opens. A request
contains a copied relative UTF-8 pathname (0–4095 bytes, rejecting NUL, malformed
UTF-8 and absolute names), the three 64-bit open_how fields, and an owned
SCM_RIGHTS directory duplicate. The helper executes openat2 against that
capability and transfers an owned result descriptor; the reactor alone can
inject it. Existing open flags/mode and openat2 RESOLVE_BENEATH composition
remain unchanged. Empty pathnames reach the kernel for normal errno validation.
Import permission errors deny without fallback. Cancellation,
late-result disposal and capacity accounting use the notification's existing
helper session, shared with its socket routes. Direct executors and this earlier
operation-stage seam remain available to fixtures; production preparation and
execution instead use the complete authority conversation below.

The authority protocol is a separate two-phase operation in the same bounded
pool: copied notification identity/registers and captured bypass roots produce a
prepared snapshot; only the reactor then releases its fast-path or JVM-authorized
decision. Proc/pidfd/memory/directory handles remain owned by the child for that
conversation. The authenticated parent supplies the notification identity; an
ID_VALID check binds the prepared authority to the outstanding notification before
execution. Kernel Yama allows descendants of the registered PR_SET_PTRACER daemon;
the broker does not change ptrace policy. EPERM/EACCES remain terminal. Both ends
verify SO_PEERCRED against the expected direct parent/child before exchanging
authority. Private pipe frames echo the notification ID, cap pathnames at 4095
UTF-8 bytes, socket addresses at 128 bytes, and bypass roots at 1024 entries.
Status reads are capped at 64 KiB and maps at 4 MiB. Oversized/malformed input
fails closed. Only successful result descriptors cross SCM_RIGHTS, with the
sender closing its owner after transfer and the receiver taking one CLOEXEC owner.
The child never receives a seccomp listener or terminal-reply capability.

Each reactor notification owns a helper request session under its listener owner.
Notification timeout or listener teardown removes queued work, retires active
helpers, and disposes late accepted descriptors. Cancellation returns without
waiting for helper startup or process reaping; bounded cleanup workers terminate
children independently of the reactor. It does not interrupt JVM operation
threads. Helper slots remain unavailable until the old child has been reaped,
including cancellation during factory startup. Explicit session/pool joins use
one aggregate ten-second cleanup deadline rather than a fresh wait for each job;
failed helper release remains retryable and cleanup failure is reported.
The reactor retains all reply authority and a closed notification can only dispose
a late result. The compatibility fixture entrypoint retains its reply gate.
The existing kernel response format is unchanged. Child startup and reap each
have a five-second bound. Cleanup tracks successful reap, channel closure and
endpoint deletion independently, without repeating completed releases.
Cancellation does not undo a connect already completed by the kernel or change
the original open-file description's flags.

Before opening IPC, a helper verifies its expected direct parent and registers an independent JDK ProcessHandle exit monitor. Owner death (including SIGKILL) halts the helper on the monitor thread, releasing imported descriptors even while the operation thread is blocked in native accept/connect. A parent that died before registration fails the direct-parent check; death during registration completes the exit notification. This private helper mechanism adds no FFM layouts or downcalls.

#### Private confined-read helper (B4 D1)

The internal `PrestartedConfined` mode now has a separate, socket-only branch in
the existing Pool/Session/Job/Process/Main owners. It spends one prestarted child
on one immutable manifest binding, with one active and one queued read. A setup
acknowledgment admits root transfer; `Ready` requires the child's actual platform
operation thread to install Landlock, then seccomp `NO_EXEC`, and complete a health
read. The mode has no replacement child and rejects legacy operation tags.

`PreparedHelperReadPlan` binds the canonical source policy, resource/owner
generation and independently observed ancestry. It borrows the explicit application
directory and separately owns 1–64 reviewed runtime-file pins. Static read denials
remain denials. Exact support digests and original names are revalidated; an explicit
no-writer lifetime premise is required because neither pins nor repeated hashes
make mutable bytes immutable. Application subtree grants include existing hardlinks.

The channel uses nonblocking bounded frames and SCM_RIGHTS with a single I/O owner.
Independently observed current/child time namespaces and zero offsets establish the
common `CLOCK_MONOTONIC` domain; each operation keeps its original at-most-five-second
deadline, possibly shortened by a local budget. Root adoption is acknowledged only
after the forwarding duplicate is closed. Results remain quarantined until the
upstream receipt, any relay intermediate close, helper close and matching `DONE`.
Cancellation waits for both I/O and any claimed-result owner to quiesce before reap;
failed quiescence/reap retains the same counted slot and original resources for retry.
Native close failure retires its FD generation and is never retried by integer.

The relay retains the received local cap across frame/descriptor effects and stage
waits while echoing the original wire deadline. Only completed setup/read clears
that cap. Confined worker failures publish after I/O quiescence; fatal failures
retain primary identity even after cancellation and reach the worker's uncaught
handler after retirement is scheduled. Transfer-duplication failures preserve typed
native permission/errno alongside the retained original resource owners.

Runtime inventory checks acquired mapped objects and reviewed exact-file identities;
genuine read-only Linux random/urandom preopens are recognized without device grants.
The child receives `/dev/null` stdin, discarded stdout and write-only stderr. Trusted
GC/JIT/reaper/housekeeping threads remain outside operation-thread Landlock; existing
FDs/mappings are not revoked. This is a controlled helper boundary, not whole-JVM ACE
containment. The process-wide Tier 1 baseline remains required for downstream use.

#### B4-local reviewed-support recipe

The internal ReviewedHelperSupportRecipe is an immutable structural snapshot used by existing B4 capture. It copies reviewed path/digest membership and checks 1–64 entries, SHA-256 syntax and lexical duplicates without filesystem access. Capture preserves its existing normalized-path validation and refusal order before opening support pins. File identity, content, authorization and rollback remain capture responsibilities. The recipe grants no authority and does not establish NoWriters custody, post-claim Live provenance, helper readiness or Live activation.

See the [conditional B5 helper recipe evidence](../../evidence/tier-e-b5-helper-recipe-20261112.md) for the bounded full-build result and its limits.

#### B4 domain-owned support capture (issue 338 bounded increment)

The current B4 domain route preattaches its actual typed support slots before opening support files. The domain gate counts any acquisition authorized before drain until preparation quiesces. Before changing ownership, cleanup validates the original domain, captured native engine and selected actor. Each native close is dispatched once; an `Unknown` result retains the exact failure and is not redispatched, while other independent undispatched pins may still be closed. Helper/session and support settlement precede release of original resources. The existing bare component capture path remains unchanged. No trusted producer or continuous NoWriters guarantee is added by this implementation.

See the [bounded retained-helper-capture evidence](../../evidence/tier-e-retained-helper-capture-20261112.md). This increment does not resolve issue 338 overall or authorize Live or public/native activation.

#### Owned-helper pre-SETUP observation (controlled sample)

The test-only observation reads bounded command-line and memory-map data for the retained genuine helper, with process identity checked around the reads. The accepted sample records seven ordered fixture classpath entries, false `-agentpath`/`-javaagent` presence, and 32 mapped paths with zero child-only paths relative to the contemporaneous parent sample. These observations were attributed through the inherited build log, not XML-attached output or an independent kernel trace. Both this helper sample and the managed T4 cohort are controlled fixtures, not the final production classpath. They do not establish cold-file closure, effective VM argument history, a final producer or custodian, Live readiness, or activation. See the [bounded child-observation evidence](../../evidence/tier-e-owned-helper-child-observation-20261113.md).

The [open D1 issue](../../backlog/issue-20261105-074955-139-b4-d1-implement-real-prestarted-confined-read-help.md)
records host and isolated real-child controls, including allowed bytes/EOF, forbidden
readable preopens and pinned reopen, actual socket backpressure, GC, owner death and
errno-preserving close failure.
The independent review's deadline, fatal-propagation and structured-errno findings
have compiling RED/GREEN regressions. Final-input rootful011 passed all18 real-child
cases with zero skips/failures and physical retirement of every acquired helper;
the host/static gate passed. The issue remains open for the combined whole-B4 gate.
The private D2 integration below is awaiting acceptance; listener/notification binding
and live-stack enforcement remain subsequent gates. Ordinary defaults stay legacy.

#### Private managed helper readiness and retirement (B4 D2)

`SupervisorDaemonManager.prepareConfinedReadBootstrap` acquires and observes the
daemon and its sole prestarted helper before the process baseline. The internal
`ManagedRuntime.prepareConfinedRead` path admits one exclusive helper-bearing domain,
registers its plan/session before SETUP, and requires all root receipts and actual
helper Ready before worker installation. Worker ancestry and current/child time
domains are checked again on the worker. Only the known Tier 1 delta (one seccomp
filter, mode 2, NNP 1) is normalized; other canonical observations must match.

The existing daemon accepted-connection worker relays the shared stages. Platform
cleanup still owns the accepted socket. Cleanup reconnection waits for the old I/O
loop and the platform's actual socket-cleanup publication; RETIRED must match the
binding, deadline and helper PID/start captured before setup. Failed cleanup retains
the same owners and first failure for a later bounded retry.

The relay applies completed job stages before processing a parent frame. Descriptor
delivery can precede the helper's forwarding acknowledgment; the relay retains at
most one early receipt matching the active binding, request ID and deadline until
that acknowledgment completes. The unchanged receiver state machine then validates
the receipt. A receipt alone never commits or releases the intermediate descriptor;
the original deadline, cancellation and failure cleanup remain in force.

Helper-bearing drain retains the existing manager and in-flight sweep. Caller
timeout/interruption does not cancel that sweep; a later drain retries only after
the initial retirement thread and workers end. Support pins and original resources
close only after authenticated physical helper retirement. Shutdown is claimed under
the runtime gate, then joined outside it. A historical cleanup failure remains
Incomplete even after successful release with zero live workers. Queued preparation
cancellation settles admission at the original task's run boundary.

An already-admitted concurrent drain that observes `CLOSED` must authenticate the original runtime, control and preparation identities and observe the retained terminal result. Closure permits no new release or helper-sweep effects; retained unknown outcomes and history remain incomplete.

The [D2 issue](../../backlog/issue-20261105-175119-373-b4-d2-integrate-pre-install-confined-helper-readin.md)
records 228 passing connected host cases and rootful006's eight passing isolated
cases (zero skips/aborts/failures), including actual repeated drain, helper loss,
root0-before-root1 and paused result receipt. Missing/premature Ready, peer EACCES
and time mismatch use labeled native/observation faults; the extra worker Landlock
restriction and helper loss are real. The authorized rootful envelope began with
NNP 1; NNP 0 transitions and unprivileged map-files access remain unqualified.
Independent D2 review and the combined whole-B4 build are still acceptance gates.
No-writer and no-later-namespace-mutation premises remain necessary; this private
path grants no notification or live-stack authority.

Independent review found terminal accepted-close disposal could strand retirement,
fatal setup rollback could be downgraded, and an unobserved fatal drain sweep could
be lost on replacement. All three now have compiling RED/GREEN regressions. Four
additional disposable-child controls verify published prepared-resource owners:
pre-dispatch exceptions retain their genuine tokens for retry; a dispatched close
is terminal even on error and must not be repeated. Helper plans preserve borrowed
application roots, operation resources reject admission after retirement starts,
and independent Landlock/resource cleanup still runs after failure.

The expanded connected selection passed268/268 enforcer tests; platform474/474 and
profiler32/32 passed. The warning ratchet now has zero added findings. Successor
rootful007 passed8/8 D2 cases and helper-regression-rootful001 passed18/18 D1 cases,
zero skips/aborts/failures; both containers exited0 with no OOM and unchanged input
checks. The first combined build failed its warning ratchet; the corrected successor
passed that gate but failed enforcer integration (18 failures/232 tests, two skips).
Qualification inputs remained unchanged after that build. Later shared-harness
correction preserved timeout/interruption output by signalling acquired process
handles rather than closing their pipes; focused tests and forced-path regression
checks passed. Renewed rootful010/helper004 controls passed8/8 and18/18 after the
first loaded harness bytes were verified. These are not a full-build pass.

The one-worker012 full gate passed10 consumer build-logic cases but failed18/232
integration cases. Seventeen failures came from test fixtures omitting an existing
read-only shared runtime mapping. Fixture inventory now reviews parent private and
non-writable shared regular-file mappings, preserving canonical identity/digest,
support limits and the no-writer premise. It never derives authority from arbitrary
helper mappings. Production mapping checks are unchanged. The corrected non-root
helper/readiness selection passed27/27 with no skips/errors/failures in014.

The independent socket-import failure reached native `pidfd_getfd` after policy
admission. The earlier conditional test stopped because running-daemon baseline
equivalence could not be established; that audit remains historical and equivalence
is still unproven. The operator subsequently selected official `moby/profiles/seccomp`
v0.2.4 commit `245180c51918481c0525424b3ee025d2b435d46c` as a new declared test
baseline. The reviewed candidate adds only `ALLOW pidfd_getfd` for argument 2 equal
to zero. Paired probes and the actual socket test passed under that candidate; the
socket test was 1/1 with no skips, aborts or failures, and the container exited
0/PID 0/no OOM. No library/source permission bypass or added capability was used.
See [the scoped issue](../../backlog/issue-20261106-081057-933-investigate-owned-worker-scoped-socket-denial-in-n.md)
for exact probe results, baseline hash and evidence. Full012 remains the last failed
full gate, full015 has not launched, and full acceptance remains pending; no
default-built-in or default-parallel pass is claimed.

**Acquisition rollback remains a separate limitation.** These retry controls cover
published owners, not failures before an acquisition returns an owner. In particular,
a pre-dispatch close exception during `PreparedLandlock.prepare` rollback has no
published runtime owner to retry. The operator retained ordinary-drain compatibility
and explicitly deferred that broader ownership-transfer protocol to
[its own issue](../../backlog/issue-20261106-013649-338-retain-failed-prepared-acquisition-rollback-owners.md).
This fault path is unqualified; a failed rollback must not be described as physical
resource retirement or successful cleanup.

Descriptor ownership also covers setup before a reply can be interpreted. The imported listening socket's cleanup scope encloses accept-buffer allocation and initialization. A completed route effect is held by a single-use `SupervisorReplyHandoff` while the handler creates its reply arena and response buffer. If setup fails, the handoff disposes any unconsumed AddFd or opened secure-exec descriptor before terminal failure accounting. Transfer goes directly to the sole reply interpreter and retires the handoff; neither a failed disposal nor a post-transfer failure can close the same descriptor again. The original setup failure stays primary, with cleanup failures retained as suppressed evidence.

A fatal supervisor worker failure completes its future exceptionally after resource cleanup, allowing the session owner to process `ReplyFailed` and shut down without a policy-denial reply. The worker then rethrows the original fatal failure; it is not converted to ordinary denial or successful handling. A child crash or malformed private reply produces `EIO` and retires that helper; the child has no kernel-reply authority. Fatal prerequisite-close failures also release any already acquired successor descriptor before propagation.

Reply interpretation and its post-reply cleanup are also terminal failure boundaries. A failure after confirmed ADDFD-with-SEND cannot enter pre-reply denial recovery. A fatal failure on the calling thread is rethrown with its original identity outside the future callback. For a pending async completion, the callback first terminates the session and finishes cleanup, then explicitly delivers the original fatal failure to the replying worker's uncaught-exception handler before that worker exits. This explicit delivery is necessary because `CompletableFuture` captures callback throws; no exceptional dependent completion is left unobserved. Shutdown or uncaught-handler failures remain attached to the primary failure as suppressed evidence.

The process boundary is also the authorization boundary: `SupervisorInstaller`'s JVM validation listener registers and consumes its session's spawn authorization. The sidecar routes carry the resulting JVM decision alongside their request context; neither argument preparation nor a route executor mirrors, consumes again, or independently grants that authority. Duplicating the store across processes would risk replay or incorrectly deny a legitimately consumed authorization.

The native `O_PATH` flag is verified against the host C headers as `0x00200000`; secure-exec, Landlock and profiler classification share this platform value ([resolved issue](../../backlog/resolved/issue-20260909-074606-812-correct-o-path-native-flag-value-against-linux-hea.md)). One secure-exec limitation remains explicitly tracked: `pidfd_getfd` plus local close does not remove an injected descriptor from the tracee's FD table ([backlog](../../backlog/resolved/issue-20260909-074418-909-correct-secure-exec-cleanup-of-injected-tracee-des.md)). Failed rewrite remains denied, but the injected remote descriptor can remain until tracee teardown. No remote-close protocol is introduced.

---



## Reversible JVM Tracking vs Irreversible Kernel/Daemon Effects

The following table clarifies which effects in mazewall are reversible and which are permanent:

| Effect | Reversible? | JVM tracking |
|---|---|---|
| Seccomp filter | No (thread/process lifetime) | `ContainerState.filterDepth` / actions — never clear after apply |
| Landlock domain | No (nest inward only) | `landlockPolicy` — never rewind after apply |
| Supervisor task session | Reference-counted registration lease | Closing a lease preserves outer leases and the installed runtime |
| Supervisor installation / USER_NOTIF listener | Platform-thread lifetime | An explicit owner joins the installing thread, then requests reactor-owned socket/arena cleanup |
| `InstallationReceipt` | Diagnostic only | `installed` is independent of `landlockApplied` |
| `sanitizeThreadState` | Forbidden | Throws |

Process-wide Seccomp planning reads only `processState`; a restriction on the calling
thread cannot satisfy a policy requested for every peer thread. Thread planning uses
the combined state. Each successful native stage publishes immediately: Landlock
at successful `restrict_self`, before outcome allocation, ruleset/arena cleanup, or
diagnostic emission; Seccomp before verification or supervisor readiness can
fail. The supervised coordinator uses a precomputed publication closure targeting
the installing thread's holder; it never publishes to its own ThreadLocal.
No wrapper or failure handler restores a previous policy snapshot.

`PartialInstallationException.progress` records this attempt's successful irreversible
stages, not a difference against shared process state that another installation may
change. Fatal errors retain their identity and carry
the same typed progress as suppressed diagnostic evidence. Partial failure does not
authorize execution; normal fail-closed propagation remains the default.

Repeated and nested supervised tasks acquire idempotent registration leases in the
same installation runtime. They do not create a compatibility runtime or retire the
validation listener. A different scoping-policy object is rejected on an already
supervised platform thread: use a new thread for a different authorization contract.
If native filter installation succeeds but connection or descriptor transfer fails,
the installation retains irreversible metadata and a failed owner record. Its runtime
is closed; every subsequent contained task on that thread is rejected before policy
planning, even when the next policy does not request supervision. Operator fallback
cannot convert a permanently failed listener into a usable installation.
Raw executor ownership stays with the caller; a dedicated daemon lifetime observer
joins each installing platform thread, without finalizer/cleaner inference. Retirement
requests stop, and the listener completes socket and arena cleanup in its own reactor.
An acknowledged validation connection can wait indefinitely between requests.
Idle polling remains interruptible and observes owner retirement. Once the first
byte arrives, one monotonic deadline bounds decoding the entire request. EOF
between requests ends the connection normally. EOF during a request fails the
listener.

Migration: callers that manually invoked `SupervisorInstaller.registerThread` or
`unregisterThread` must scope the `InstallationReceipt` itself with `use`; closing
the receipt releases only its private registration lease. It never closes an
installation listener or reverses containment. Wrapped executors manage receipts.
The old hidden `Unit`-returning `install*` overloads no longer exist: every installation call
returns that receipt, so Kotlin callers use `installOnCurrentThread(...).use { receipt -> ... }`
where a supervisor may be involved and Java callers use try-with-resources.

**Related issues:**
- WONTFIX: [issue-102-permanent-thread-pool-contamination-classloader-leaks-and-st](../../backlog/resolved/issue-102-permanent-thread-pool-contamination-classloader-leaks-and-st.md)
- WONTFIX: [issue-103-containedexecutors-thread-local-state-persistence-and-poison](../../backlog/resolved/issue-103-containedexecutors-thread-local-state-persistence-and-poison.md)
- [issue-20260821-113003-report-already-active-landlock](../../backlog/resolved/issue-20260821-113003-report-already-active-landlock.md)


### B5 carrier helper capture and handoff — bounded 2026-11-13

Missing helper authority rechecks exact Ready and gate eligibility before claim; absence refuses before claim/effects. An admitted request performs the actual full claim, retains real typed support pins on the carrier, and transfers at canonical exact-domain `DomainCommit`. Native/helper retirement precedes original resources; ambiguous close remains `Unknown` and is not replayed. Capture may finish after drain while counted, but prevents late commit, SETUP, or body execution; no hard read deadline is claimed. The checked-owner production path is implemented to use a real baseline observer; no protected-native positive was established. Synthetic native/Tier1 tests are not protected-native qualification. Trusted startup recipe plus `NoWriters` is a trusted-host premise, not OS enforcement or custody proof. No new helper daemon/session/common-timepair readiness, Live/B6 activation, final production manifest/custody, or child cold-closure proof is established. See the [bounded full004 evidence](../../evidence/tier-e-b5-carrier-helper-capture-20261113.md).


### B5 shared session-to-pin retirement — bounded fullsession001 checkpoint — 2026-11-13

The shared concrete session-to-pins retirement primitive is used by existing B4 and Live cleanup. Live native retirement remains first. If the same session retirement remains in flight, cleanup stays counted and helper pins/original resources remain retained until it settles. A thrown retirement failure is sticky and is not replayed; no retry guard was relaxed. Tests use genuine session objects and socket FDs but synthetic relay-protocol identity. They establish no helper-process readiness/retirement/lineage or production attachment/startup. See [bounded fullsession001 evidence](../../evidence/tier-e-b5-session-retirement-20261113.md).


### B5 canonical helper owner with proc-view limits — accepted bounded canonical001 checkpoint — 2026-11-13

For optional checked-support acquisition, the original canonical `STARTING` owner retains the manager built from the captured engine before helper startup/Tier 1 and binds the exact returned context to its gate, actor, and association. Unsupported/default paths do not start a helper. Startup failure uses automatic rollback and remains `Unknown` on that owner without an additional stop. Following successful startup, manager stop occurs once only after exact runtime/domain/native/session/pins/original retirement and manager termination, or when the original runtime remains null after a later construction failure. Stopping the manager does not establish helper exit: before `Complete`, the original helper PID/start identity must be absent or replaced by a valid different incarnation under the stable captured proc/PID-namespace/mount view. Same/live/zombie/denied/malformed/uncertain observations stay `Unknown`; there is no PID-derived kill or fabricated closeable. Fatal/interrupt identity is preserved and in-flight retirement clears in `finally`.

The checked helper path requires a readable stable proc view without `hidepid`, a trusted-host premise rather than universal privileged-mount proof. Synthetic reflection/mock-launcher/probe fixtures do not qualify protected-native behavior or an actual helper process. Context retention establishes ownership only, not Live/Ready attachment. Live/B6 remain closed. The [bounded canonical001 evidence](../../evidence/tier-e-b5-canonical-helper-owner-20261113.md) records 4,716 invocations, 45 skips, zero failures/errors, 36m50s, and coverage 82,432/100,520 unit and 82,864/100,520 combined. Original cold 20+20, skips, broader G4/G5/P5/P6/T4/vendor/JFR, and full-run 15-second propagation remain unqualified. Issues 842, 338, and 752 remain open.


### B5 transferred-helper Ready consumer with B6 refusal — accepted bounded fullproposal001 checkpoint — 2026-11-13

The transferred synthetic consumer follows the original context/private capture, exact transferred plan, retained actual session before connect, and exact Ready validation, then refuses unconditionally at B6 before worker startup/restrictions. Preparation is counted before publication and settled through callback/finally handling or a never-started abort. The six tests cover Ready/refusal, wrong binding, revalidation quarantine, blocked-connect retention/same retirement, post-commit drain, and callback failure. Relay/native fixtures are synthetic; this establishes neither actual-helper-process nor protected-native qualification and does not activate B6.

The [bounded fullproposal001 evidence](../../evidence/tier-e-b5-transferred-helper-ready-consumer-20261113.md) records 4,722 invocations, 45 skips, zero failures/errors, 37m16s, 248 tasks (102 executed, 146 up-to-date), and coverage 82,546/100,654 unit and 82,978/100,654 combined. Literal RED/failed/incomplete attempt history, 61-child freshness-only limit, FreshJvm-only 15-second setting, unresolved issue 752 retirement and other broader limits remain in the evidence. Issue 842 remains open; this does not complete B5/D4.


### B5 registered worker admission with B6 refusal — accepted bounded full001 checkpoint — 2026-11-13

The runtime `OPEN` phase and exact domain identity gate admission that reserves only the worker slot, linearized with drain. The original worker then prepares and stores its exact `WorkerRegistrationReceipt` before invoking `Register`. After physical join, the retirement owner recovers the exact `WorkerOwner` if needed and retires that exact `WorkerOwner` before retirement of the installation, helper session, pins, or original resources. The joined worker is terminated and does not execute recovery or retirement; helper startup has already occurred before `Register`. No `TaskLease`/`Begin` path is used. The synthetic path reaches Ready, registers, and is unconditionally refused at B6 before restrictions/body. See the actor correction supplement (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b5-registered-worker-admission-actor-correction-supplement-20261113-001.md`), which leaves immutable decision001 unchanged.

Pending, Refused, and ambiguous outcomes remain retained without replay; indefinite Pending is not liveness proof. Runtime→domain lock ordering is safe only while B6 is closed and Live cannot reach Ready. Moving the guard requires a fresh lock-order audit. The private-registry privacy test uses real admission state with no synthetic getter. The protocol/native tests remain synthetic and do not qualify protected-native or actual helper-process behavior. See the [bounded full001 evidence](../../evidence/tier-e-b5-registered-worker-admission-20261113.md) for exact test history, gate counts, and unresolved limits. This does not activate B6 or complete B5/D4.


### Private helper history observation (2026-11-13)

A private observation for the exact original runtime context may permit one stop attempt for an original helper whose stop was not previously attempted after `TransferredSettled`, all tracked resources retired, manager termination, and startup quiescence. It preserves the existing `Unknown` result and history; it does not replay drain or native cleanup and is not public drain completion. The default `Complete` path is unchanged. The supporting test is synthetic composition only and does not prove protected-native provenance or actual helper-process behavior. See [the scoped evidence](../../evidence/tier-e-b5-history-only-helper-retirement-20261113.md).


### B5 D4 Live task lifecycle boundary (2026-11-14)

Live task ownership is distinct from worker registration ownership: a task receipt is recovered and Ended on its original physical worker before exit; after join, the retirement owner may recover a worker only from its registration receipt. Pending task End is retained without retry. Early installation invalidation Pending may be retried only by a later explicit drain after quiescence. Live callback/restoration and late canonical observation handling remain task-scoped; Legacy behavior is unchanged. The current lifecycle tests are synthetic already-installed worker fixtures with B6 closed, not successful production Live/native/helper qualification. See [the scoped evidence](../../evidence/tier-e-b5-worker-task-lifecycle-20261114.md).


## B5 packaged-helper private-flow evidence — 2026-11-14

One bounded private experiment reached original helper Ready and unconditional B6 refusal, settled the original worker/session/native owner, attempted one original-helper stop, and observed the same original helper PID/start gone under the captured proc view. Both acquisition outcomes remain `Unknown` with original B6 history; no-Begin is source/control-flow inference. The measured 45-entry support set and private trusted-host NoWriters epoch do not establish general cold-file closure or production custody. See the [portable evidence](../../evidence/tier-e-b5-packaged-helper-qualification-20261114.md). B6, public/native Live activation and production qualification remain closed; issue 842 remains open.


### B6 bounded listener handshake — accepted first increment — 2026-11-14

Root accepted `ACCEPT_BOUNDED_LISTENER_HANDSHAKE_WITH_PRODUCTION_GUARDS_CLOSED`. The original-domain/worker socket and one-shot listener admission are authenticated and bound with bounded retirement. Full003 and Unit008 passed; see the [portable evidence](../../evidence/tier-e-b6-listener-handshake-20261114.md), controller decision (workspace-only artifact: `../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b6-listener-handshake-controller-decision-20261114-001.md`), and [issue 094](../../backlog/resolved/issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex.md). This is only B6's first increment: both production guards remain closed, and exact task observation/non-effect decision, READ/FD effects and lifetime/guard review remain open. The synthetic worker/regular-file SCM surrogate does not establish kernel USER_NOTIF, native bootstrap, production custody, or binding-to-raw-syscall route qualification. Historical B5 B6-refusal checkpoints above retain their original scope.


During Live retirement, the original actor waits until application workers physically stop, then joins the exact registered validation receiver outside owner gates. Native, helper, and prepared-resource release and retired/drain completion remain unavailable until that receiver physically exits; only the retained original owner may publish completion. Recorded failures remain visible, and ambiguous socket or native effects are not replayed. This lifecycle fix does not authorize self-read, effects, guard movement, or production Live activation. See the [bounded receiver-retirement evidence](../../evidence/tier-e-b6-receiver-retirement-20261114.md) and [issue 094](../../backlog/resolved/issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex.md).


The private native provenance prerequisite binds scalar inputs from the actual Open0/Openat0 proxy to the same worker publication as its captured frames; a hidden matcher can return only Match or Unavailable for that association. This is not kernel-request provenance or permission and does not authorize reading memory. No bridge, pointer output, effect authority, or production Live activation follows. See the [bounded native provenance evidence](../../evidence/tier-e-b6-native-argument-provenance-20261114.md) and [issue 368](../../backlog/issue-20261114-174301-368-bind-native-open-arguments-to-the-live-publication.md).


The accepted native-only wrapper adds one status-only export around the private proxy-argument matcher; it leaves the existing v1 ABI/layout/copy behavior unchanged. Its Match result exposes only the private proxy-input association and does not authorize a read, establish kernel-request provenance, or grant effect authority. No platform adapter, bridge, guard change, or Live activation follows. See the [native wrapper evidence](../../evidence/tier-e-b6-native-match-wrapper-20261114.md), [issue 192340](../../backlog/issue-20261114-192340-328-add-a-native-only-wrapper-for-private-argument-mat.md), and [parent issue 094](../../backlog/resolved/issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex.md).


### Durable Tier E pause/resume handoff — 2026-11-14

The [pause/resume handoff](../../evidence/tier-e-pause-handoff-20261114.md) is the durable continuation index for accepted bounded B5/B6 evidence, remaining Plan A/B qualification, security limits, and reproduction/merge constraints. Existing `.superpowers` references in earlier design history point to workspace-only receipts; they are not clean-checkout links and remain optional historical provenance. The handoff preserves the accepted scope and does not move either Live guard.
