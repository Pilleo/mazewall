# Guidelines for AI Coding Agents in mazewall-enforcer

Welcome, AI Agent. This is the **`:enforcer`** subproject of **mazewall**. It contains the core, production-grade security containment and enforcement code.

Because this library operates directly at the kernel-user space boundary and manipulates JVM OS threads, mistakes can cause fatal VM deadlocks or silent security bypasses. You MUST adhere to these strict limits, rules, and guidelines when modifying files in this subproject.

---

## 🚧 Core Invariants & Boundaries

### 1. Never Block JVM Coordination System Calls
If a seccomp policy blocks syscalls required for thread scheduling, signal routing, or memory management, the JVM will permanently freeze at the next safepoint or GC cycle.
**Prohibited from blocking:**
- `futex` — thread synchronization.
- `sched_yield` — lock contention.
- `rt_sigreturn` / `rt_sigaction` — signals and HotSpot error/exit routing.
- `close` — file descriptor management.
- `gettid` — thread identification.
- `mmap` — blocks only `mmap(PROT_EXEC)` via argument inspection.
- `mprotect` — blocks only `mprotect(PROT_EXEC)` via argument inspection.
- `clone` **with `CLONE_THREAD` flag** — JVM thread creation. **Blocking the clone syscall directly deadlocks the JVM during thread creation.**
- `prctl` — Thread naming and controls. Whitelists safe operations via argument inspection.

### 2. Protect Against Loom Carrier Poisoning
Seccomp filters bind permanently to the OS thread (LWP). Installs from virtual threads contaminate the carrier thread, poisoning all future virtual threads scheduled on it.
- **Rule:** Any new installation entrypoint must assert `!Thread.currentThread().isVirtual` and throw an `IllegalStateException` on failure.
- **Rule:** Restricted ephemeral spawn threads (e.g. `SubprocessLauncher` / `SubprocessObservedLauncher`) must never call `CompletableFuture.complete*` directly; doing so can unpark a waiting virtual thread and spawn a new `ForkJoinPool` carrier via `clone()` from the seccomp-restricted thread. Dispatch caller future completion via an unrestricted thread (`SubprocessEpollPoller.enqueueUnrestrictedTask`).
- **Virtual Threads + Seccomp Pattern:** To safely run virtual threads on seccomp-restricted carrier threads, pre-restrict carrier threads before mounting virtual threads:
  ```kotlin
  val carriers = Executors.newFixedThreadPool(4)
  val latch = CountDownLatch(4)
  repeat(4) {
      carriers.submit {
          ContainedExecutors.installOnCurrentThread(Policy.NO_EXEC)
          latch.countDown()
      }
  }
  latch.await()
  val vtFactory = Thread.ofVirtual().scheduler(carriers).factory()
  val pool = Executors.newThreadPerTaskExecutor(vtFactory)
  ```

### 3. Landlock-Seccomp Ordering Invariant
- **Rule:** Landlock's configuration system calls (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`) are blocked by Seccomp policies. Therefore, **Landlock must always be initialized first before Seccomp is installed**.
- `ContainedExecutors.installInternal` enforces this order: `applyLandlockIfNecessary` then `installSeccompFilter`. Wrapper wrap methods only call `installOnCurrentThread`. **Do not change this sequence.**

### 4. Fail Closed by Default
Ensure compliance with the global fallback policies defined in [Root AGENTS.md](../AGENTS.md#2-strict-protection-against-unsafe-fallback--bypass-scenarios).

### 5. BPF Compiler & Argument Safety
- **Multi-Instruction Argument Inspection:** When modifying `BpfFilter.kt`, preserve the multi-instruction argument-inspection sequences for `mmap`/`mprotect`, `clone`, and `prctl`. Do not replace them with simple `BPF_JEQ` checks against the syscall numbers; doing so deletes crucial protection context.
- **Sock Filter Field Layouts:** Linux `sock_filter` is exactly 8 bytes: `code` is a 16-bit unsigned short, `jt` and `jf` are 8-bit unsigned bytes, and only `k` is a 32-bit unsigned integer. Widening or treating every field as `JAVA_INT` corrupts the instruction stream.
- **Mutex Flags:** `SECCOMP_FILTER_FLAG_NEW_LISTENER` (used by profiler) and `SECCOMP_FILTER_FLAG_TSYNC` (used by enforcer) are mutually exclusive. Never combine them.

### 6. FFM API Patterns & Safety
- **Minimum JDK:** 22 (FFM API finalization). Target Java 25 idioms where applicable.
- **Off-heap Memory:** Use `Arena.ofConfined()` with `.use { }` for safe, deterministic off-heap allocations (`MemorySegment`).
- **Always Capture `errno`:** Native bindings must use `Linker.Option.captureCallState("errno")`.
- **Timing Constraint:** Read `errno` from the captured segment *immediately* after the downcall execution. Any subsequent FFM operation (even an unrelated one) may overwrite the underlying thread-local capture state.
- **Alignment Awareness:** When packing structs like `sock_fprog` or `msghdr`, ensure alignment matches the target architecture (8 bytes for pointers on 64-bit). Use `ValueLayout.ADDRESS` for pointers.

### 7. Native Engine Decoupling for Testability
Core enforcement logic (like `BpfFilter.kt` and `Landlock.kt`) must not call `LinuxNative` static methods directly for I/O. Instead, they must use the `NativeEngine` traits accessed via `LinuxNative.getFileSystem()`, `LinuxNative.getNetworking()`, etc.

**How to use in implementation:**
```kotlin
val fs = LinuxNative.getFileSystem()
val res = fs.openat(dirFd, path, flags, mode)
```

**How to use in tests:**
```kotlin
@BeforeEach
fun setup() {
    val mockFs = MockNativeFileSystem()
    LinuxNative.setEngine(mockFs)
}
```
This pattern is mandatory for any code that needs to be verified via unit tests with fault injection.

### 8. Containment Exception Translation
The violation detector in `ContainedExecutors.isDirectContainmentViolation()` uses a two-priority strategy:
1. **Priority 1 (locale-independent):** `\berror[=:]\s*(1|13)\b` — matches JVM-encoded errno 1 (`EPERM`) and 13 (`EACCES`).
2. **Priority 2 (for `IOException`/`SocketException` only):** `(?i)\bOperation not permitted\b|\bPermission denied\b|\brefusé\b|\bverweigert\b|\bnegado\b` and `"Cannot run"`.
3. `AccessDeniedException` (`java.nio.file`) — always treated as a violation.
4. **Prohibited:** broad fragments like `"denied"` without class restrictions (avoid false positives on standard business logic exceptions).
- **Traversing:** Always call `isContainmentViolation(t)` (performs cause-chain traversal) rather than calling `isDirectContainmentViolation(t)` directly.

### 9. Live Corridor Enforcement Invariants
- **Single-use `(invocation, publication)` consumption:** `LiveStackContext` snapshots stay read-only; the supervisor commits consumption only after atomic `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND` returns `Sent`, leaving it unadvanced on `-ENOENT` (`NotificationGone`) or pre-`ADDFD` invalidation so `ERESTARTSYS`/`EINTR` retries succeed cleanly while replays fail closed with `-EPERM`.
- **No `CONTINUE` on path opens:** `open0`/`openat0` traps are mediated exclusively via `ConfinedHelperRelay` + `ADDFD`. Any `retransformClasses`/`redefineClasses` event invalidates the enrolled generation.
- **Minimal native agent:** `libmazewall_live_stack.so` (`enforcer/native/`, `live-stack=only`) is the sole enforcement agent pinned in `MAZEWALL-MANIFEST 2` and shares zero C++ sources with `profiler-jvmti-ebpf/native/`. See [docs/architecture/live-corridor.md](../docs/architecture/live-corridor.md).

---

## 🔄 Verification & Testing
For test script commands and Podman orchestration parameters, refer to the parent registry in [Root AGENTS.md](../AGENTS.md#5-testing-and-verification-guidelines).

---

## 📓 Code Issues & Discoveries Journal
If you discover a kernel-level behavior, FFM nuance, or bug during development, log it immediately with `./scripts/adkw new-issue --title "..."` (creating an `open` issue under [docs/internals/backlog/](../docs/internals/backlog/)) and verify with `./scripts/adkw check-backlog`. Remove resolved issues via `git rm` in the resolving commit.
