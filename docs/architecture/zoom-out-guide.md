---
status: active
owner_packages: ["dev.mazewall.build"]
last_verified: 2026-12-24
---

# Zoom-Out Audit & 10-Minute Presentation Guide

Repeatable guide for navigating Mazewall without reading 800 files cold, running periodic clean-slate rewrite audits, and explaining the system to engineers in **5–10 minutes** using compact boundary diagrams (`<= 12` nodes each) instead of class soup.

## 1. 4-Zoom Progressive Disclosure (L0 -> L1 -> L2 -> L3)

| Zoom | Artifact / Tool | Budget | Purpose |
|---|---|---|---|
| **L0: System Spine** | [overview.md](overview.md) | 30 sec | 4 trust boundaries, module groups, and curated SVG index |
| **L1: Boundary Atlas** | [atlas.md](atlas.md) (`:verifyArchitectureAtlas`) | 3 min | Machine-verified topology, JPMS exports, `main()` table, kernel sprawl ledger (volume metrics via `./gradlew reportArchitectureMetrics`) |
| **L2: Subsystem Specs** | `AGENTS.md` `read_if` + `docs/architecture/*.md` | 5 min | Evergreen protocol/invariant contracts + `// @ref:` anchors |
| **L3: Live Microscope** | `jbcontext search` or offline `ast-grep outline` / `./scripts/sg.sh` | Targeted | Exact symbols, signatures, and call sites (ephemeral `codanna` discs in `build/scratch/`) |

```bash
# Refresh L1 structural baseline (verified automatically in unitCheck)
./gradlew updateArchitectureAtlas

# Generate on-demand volume metrics (files, LOC, .api lines, concepts, hotspots)
./gradlew reportArchitectureMetrics

# Semantic search (requires one-time `jbcontext login`)
jbcontext search "public entry point for installing seccomp and landlock containment policy"

# Offline structural TOC (always works)
ast-grep outline enforcer/src/main/kotlin/dev/mazewall/enforcer/api/ --items exports
```

## 2. 10-Minute Human Presentation Playbook

**Why class diagrams fail here:** Mazewall's real architecture is **OS trust boundaries and irreversible kernel transitions** (`fork`/`execve`, `NO_NEW_PRIVS`, `TSYNC`, `SCM_RIGHTS`), not OOP inheritance. Over 85% of raw `.api` lines are `` `$$serializer` `` classes, wire codecs, and SPI plumbing, and static edges cannot express temporal rules (*"Landlock before Seccomp"*, *"never install on a virtual thread"*, *"open `SealedProcessSpawner` before `ProcessLockdown`"*).

### Zoom 0 (0:00–0:30) — Thesis & 3 Pillars

> **Thesis:** Mazewall uses JDK 25+ FFM to enforce Linux kernel sandboxes (**Landlock LSM + Seccomp-BPF**) directly from Java/Kotlin — replacing the removed JVM `SecurityManager` with OS-enforced blast-radius limits across threads, processes, external binaries, and build-sealed apps.

- **Contain** (`:enforcer`, `:portals:*`): Pick the cheapest OS boundary matching the threat.
- **Discover & Verify** (`:profiler`, `jvm-enricher`): Observe real OS behavior to author policies or catch CI network leaks.
- **Seal & Ratchet** (`:sbob:*`): Statically analyze AOT/GraalVM builds and ratchet kernel locks from boot to ready.

### Zoom 1 (0:30–3:30) — Two Core Diagrams

```mermaid
flowchart TB
    K["Linux Kernel via :platform FFM (Landlock LSM + Seccomp-BPF + cgroups v2)"]
    R0["1. Process Baseline - ProcessLockdown (whole JVM TSYNC, blocks execve/memfd/io_uring)"]
    R1["2. Thread Enclave - ManagedRuntime / SbobEnclave (single platform thread, NOT heap/JNI ACE)"]
    R2["3. Subprocess Sandbox - MazewallProcess / SealedSpawner (external OS binary + scrubbed env)"]
    R3["4. Process Portal - PortalRuntime / RawPortal (child JVM + AF_UNIX RPC + one-way ReadFd + cgroups)"]
    K --- R0
    R0 --> R1
    K --- R2
    K --- R3
```

```mermaid
flowchart LR
    Dyn["Dynamic Discovery (MazewallProfiler USER_NOTIF / Go jvm-enricher eBPF)"]
    Stat["Static Build Analysis (:sbob:gradle-plugin / :sbob:cli)"]
    Art["Candidate Artifacts (BillOfBehavior / RuntimeProfile YAML)"]
    Seal["Sealed JAR (META-INF/sbob/* + SbobJvmProfile)"]
    Gate{{"Human Review Gate (TrustedPolicyReview / SbobFidelityReport)"}}
    Agent["Boot Ratchet (:sbob:agent K0 -> :sbob:spring-boot K1)"]
    Enf["Kernel Enforcement (:enforcer / :portals:*)"]
    Test["CI Test Only - No Seccomp (ScopedProfiler TCP_INFO + JFR)"]
    Dyn --> Art
    Art --> Gate
    Gate --> Enf
    Stat --> Seal
    Seal --> Agent
    Agent --> Enf
    Test -. "Never generates policies" .- Gate
```

### Zoom 2 (3:30–8:00) — "Which Tool Do I Pick?"

| You want to… | Entrypoint | Kernel Requirement | #1 Caveat |
|---|---|---|---|
| Stop RCE → shell/binary spawn JVM-wide | `ProcessLockdown.install(...)` | Linux + Seccomp `TSYNC` (`Localhost` profile) | Irreversible; blocks `MazewallProcess` unless `SealedProcessSpawner` opened first |
| Restrict a sync Java parser to paths/ports | `ManagedRuntime` + `InProcessDomain.call` | Linux + Landlock + Seccomp | Shared heap & open FDs; bypassed by sibling pools without Tier 1; no virtual threads |
| Run an untrusted external CLI binary | `MazewallProcess` (or `SealedProcessSpawner`) | Linux x86_64, `glibc >= 2.34`, Landlock v4+ | L4 ports only (no IP/DNS filter without `PreConnectedProxy`); no `#!` scripts |
| Isolate an untrusted Java/JNI/FFM plugin | `PortalRuntime` or `RawPortal` | Linux 5.13+ (ABI v8 for isolated daemon), cgroup v2 | Shared `STATELESS` worker pool does not isolate tenants across sequential calls |
| Seal a Spring Boot AOT / GraalVM app | `dev.mazewall.sbob` + `:sbob:agent` + `:sbob:spring-boot` | Linux 6.x (K0/W0-W1); ABI v8 for K1 `W2` | Closed-world AOT only; dynamic reflection/native libs need waivers |
| Discover syscalls/paths/ports pre-policy | `MazewallProfiler` or `profiler/jvm-enricher` | Disposable test JVM or K8s eBPF | Observer-only; requires human review (`policy_eligibility=false` for eBPF) |
| Catch leaked HTTP/gRPC in DB tx tests | `ScopedProfiler.capture(...)` | Any Linux + `/proc/self/fd` (`RuntimeDefault`-safe) | Process-wide capture (`@ResourceLock`); TCP only |

### Zoom 3 (8:00–10:00) — The 5-Diagram Toolkit & Live Proof

Keep every talk/onboarding diagram strictly `<= 12` nodes: (1) **4-Rung Containment Ladder**, (2) **Lockdown & Ratchet Timeline**, (3) **Policy & Evidence Flow**, (4) **Two-Process Boundary Sequence**, and (5) **5-Bucket Module & `jdeps` Firewall Map**. Close with `./gradlew presentationTest` and the verification pyramid (**C ABI Oracle → `BpfSymbolicVerifier` → `SimulatedLinuxKernel` → `SidecarConfinementWitnessTest`**).

## 3. Chesterton's Fence — Top 10 Non-Negotiable Kernel Invariants

Do **not** drop any of these during Kotlin refactors or ports to Rust/Go/Python/Node:

| # | Invariant | Lethal Bug It Defeats |
|---|---|---|
| 1 | **Single-shot `close(2)` + generation pinning (`FdEpoch`)** | `close(2)` frees the FD integer even on `EINTR`; retrying closes a sibling thread's new FD. |
| 2 | **`clone3 -> ENOSYS` + `ThreadCloneInspector`** | `EPERM` breaks glibc fallback to `clone(2)`; raw `clone` allows `fork`/`CLONE_NEWUSER`. |
| 3 | **Automatic `io_uring` closure + `ExtraHardeningSyscall` tail** | `io_uring` executes syscalls on kernel threads, bypassing Seccomp completely. |
| 4 | **Landlock-before-Seccomp + ABI-sized `ruleset_attr` + `O_PATH` `fstat` + zero-FS net mask** | Wrong struct size = `E2BIG`/`EINVAL`; dir bits on files = `EINVAL`; pathname `stat()` = TOCTOU; nonzero FS mask on TCP-only = deny-all. |
| 5 | **`NotifValidated.PreRead -> PostRead` `ID_VALID` sandwich + atomic `ADDFD_FLAG_SEND` + `F_DUPFD_CLOEXEC >= 3`** | Prevents PID-reuse reads/FD injection after `SIGKILL`, reply races, and stdio FD collisions. |
| 6 | **`TSYNC` vs `NEW_LISTENER` separation + two-step `TSYNC` + pre-armed coordinator** | Kernel rejects `TSYNC | NEW_LISTENER` (`EINVAL`); prevents self-trap deadlocks and Landlock inheritance. |
| 7 | **`openat2(RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS|NO_XDEV)` + `SCM_RIGHTS` `MSG_CMSG_CLOEXEC` & `MSG_CTRUNC` drain** | Blocks symlink/magiclink/bind-mount escapes and ancillary-FD `RLIMIT_NOFILE` exhaustion. |
| 8 | **`hook_ptrace_access_check` constraint + `ParentPidfd` (`getppid -> pidfd_open -> getppid`)** | Landlock blocks `process_vm_readv` on non-sub-domain tracees; `PR_SET_PDEATHSIG` fires on spawning *thread* exit. |
| 9 | **64-bit split-word `SeccompMonotonicInspector` + newest-wins ties + `PR_GET_NO_NEW_PRIVS` probe** | Stops upper-32-bit flag smuggling and supports K8s `allowPrivilegeEscalation: false`. |
| 10 | **LangSec canonical decode + pre-reserved host reply budget** | Prevents compromised Portal workers from OOMing or CPU-pinning the trusted host broker. |

## 4. 5-Language Portability Trap Matrix

| Dimension | JVM (Kotlin 25) | Rust | Go | Python (CPython) | Node.js / V8 |
|---|---|---|---|---|---|
| **Pre-`main()` OS Threads** | Yes (GC/JIT/Signal) | **No** (single thread at entry) | **Yes** (`sysmon`, GC, netpoller) | Mostly no (C exts spawn pthreads) | **Yes — lethal** (V8 + libuv pool) |
| **Carrier Poisoning Trap** | Loom `VirtualThread` | `tokio::spawn` & `spawn_blocking` | M:N goroutines (`LockOSThread` w/o unlock) | `asyncio` shares 1 OS thread | **Tier 2 illusory** (`fs.promises` uses libuv pool) |
| **Syscall Floor Gotcha** | `mprotect`/`pkey_mprotect`, `arch_prctl`, `clone` | Minimal (`futex`, allocator, `rt_sigreturn`) | **`tgkill(self, tid, SIGURG)`** for preemption | `futex`, `rt_sig*`, `getrandom`, stdlib `openat` | Heavy V8 JIT W^X (`pkey_mprotect`) |
| **Spawn Mechanism** | FFM `posix_spawn` + preload list | `pre_exec` (async-signal-safe only) | `ForkExec` / static pre-exec helper | `posix_spawn` / helper (avoid `fork`) | `child_process`; use Tier 1 + Portals |
| **ABI < 8 Landlock Gap** | Pre-exec launcher or Tier 2 | In-process ABI v1+ pre-spawn | Needs pre-exec trampoline | Pre-exec launcher for multi-thread exts | Needs pre-exec trampoline / Portals |
