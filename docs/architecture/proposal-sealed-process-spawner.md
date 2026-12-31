---
status: proposal
owner_packages: ["dev.mazewall.enforcer.api", "dev.mazewall.platform"]
last_verified: 2026-12-18
---

# Design Document: Opt-In Sealed Binary-Catalog Spawner (`SealedProcessSpawner`)

* **Status:** Implemented Experimental (Track 2C Architecture; Zone 0 Hostile Review Applied)
* **Target Modules:** `:platform` (internal `SOCK_SEQPACKET` + multi-FD `SCM_RIGHTS`, `PR_{GET,SET}_DUMPABLE`, `FdEpoch.withLiveDescriptors`), `:enforcer` (`dev.mazewall.enforcer.api` experimental public API + `dev.mazewall.enforcer.subprocess` pure-JVM helper and host proxy)
* **Target Runtime:** Linux 5.13+ (`x86_64`, `aarch64`), JDK 25+ (`--release 25`), zero breaking changes to `ProcessLockdown` or `MazewallProcess`

---

## 1. Context & Honest Threat Model

By default, Tier 1 `ProcessLockdown.install(...)` leaves **zero process-creation capability** (`spawnerChannelOpen = false`): `ContainmentChildLaunch.requireUnfiltered(...)` rejects `MazewallProcess` and `:portals` after `TSYNC` Seccomp installs, with no ambient spawner and no silent fallback.

`SealedProcessSpawner` provides an **opt-in, pre-lockdown** channel to spawn a fixed, immutable catalog of sandboxed `MazewallProcess` commands *after* Tier 1 lockdown (`ProcessLockdown.Preset.MAZEWALL`, or custom `ProcessPolicyBuilder` policies) is installed on the host JVM:

- **Explicit Threat-Model Floor:** If an attacker achieves arbitrary native or reflection code execution (ACE) inside the host JVM after lockdown, they can write bytes directly to the open spawner socketpair FD. Therefore, the **kernel-enforced blast radius** with `SealedProcessSpawner` enabled equals the **union of all registered catalog entries' sandbox policies, immutable executables, and host-writable data inputs**. Zero-exec (`spawnerChannelOpen = false`) remains strictly stronger and stays the default.
- **Same-UID Host vs. Helper Boundary:** Because host and helper run under the same UID (unless deployed with rootless user namespaces or separate pods), Zone 0 hardening must prevent a compromised host from corrupting helper memory, lazy-loaded helper JARs, catalog binaries, argument parsing, or IPC framing.

---

## 2. Locked Zone 0 Architectural Decisions (ADRs)

### ADR-1: Pure-JVM Helper (`-Xint`) Over Private `AF_UNIX` `SOCK_SEQPACKET` (FD 3)
- **v1 Runtime Choice:** Spawn one pure-JVM child helper (`SealedSpawnerMain` inside `dev.mazewall.enforcer.subprocess`) via `:platform`'s `SubprocessSpawnHelper` (`posix_spawn` + `Dup2Binding` to FD `3` + `ChildCloseStrategy.CloseFrom(4)` / `CloseRangeUnshare(4)`, never `BEST_EFFORT_LINUX` `/proc/self/fd`), keeping the binary `SOCK_SEQPACKET` wire protocol internal so a static native binary can replace the helper later without breaking public API.
- **Helper JVM Hardening:** Launch with `-Xint` (interpreted mode: eliminates C1/C2 JIT threads, shrinks RSS, and enables `allowMmapExec = false` W^X in the helper's own Seccomp ceiling), `-XX:+UseSerialGC`, `-Xms8m`, `-Xmx32m`, `-XX:ActiveProcessorCount=1`, `-XX:+ExitOnOutOfMemoryError`, `-XX:+DisableAttachMechanism`, `-XX:-EnableDynamicAgentLoading`, `-XX:-UsePerfData`, `-XX:-UseContainerSupport`, `workingDir = /`, scrubbed `envp` (stripping `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, and credentials), stdin/stdout redirected to `/dev/null`, and bounded stderr drain.
- **Minimal Trusted Classpath Resolution:** Resolve the helper runtime closure from `ProtectionDomain.codeSource.location` anchors (`:enforcer`, `:platform`, `kotlin-stdlib` — zero `kotlinx-serialization` dependency over binary `SOCK_SEQPACKET`, zero full host `java.class.path`), plus an optional `Builder.helperClasspath(List<Path>)` override. Unextracted `jar:nested:...` Spring Boot Fat-JAR layouts without an explicit `helperClasspath` or supported launcher fail closed at `open()`.

### ADR-2: Anti-Attach, `PR_SET_DUMPABLE = 0`, & Host-VFS Overwrite Defense (`verifyImmutablePathTree`)
- **`/proc/<helperPid>/mem` & Attach Closure:** Because even `ProcessLockdown.Preset.MAZEWALL` does not block `openat("/proc/<helperPid>/mem", O_RDWR)` and Yama `ptrace_scope = 1` allows parent→child attach, the helper MUST call `prctl(PR_SET_DUMPABLE, 0)` before sealing, verify `PR_GET_DUMPABLE == 0` in `READY`, and lock `prctl` in helper Layer 1 Seccomp so dumpability can never be restored. Startup fails closed (under strict mode) if `/proc/self/status` `CapEff` holds `CAP_SYS_PTRACE` or `CAP_DAC_OVERRIDE`.
- **Immutable Path Tree Verification:** Host `ProcessLockdown.Preset.MAZEWALL` does not block host filesystem writes. Before startup and pre-spawn, `verifyImmutablePathTree` walks every path component via `O_PATH | O_NOFOLLOW` / `openat2(RESOLVE_NO_SYMLINKS)` and requires each executable, ELF `PT_INTERP`, `extraExecutables` entry, helper JAR, and `java.home` root to either sit on a read-only mount (`fstatvfs` `ST_RDONLY`) or be non-owned by host `{ruid, euid, suid}` and fail `faccessat2(..., W_OK, AT_EACCESS)` with `EACCES`/`EROFS`. Exploded class directories are forbidden for helper `-cp`. `(st_dev, st_ino)` are recorded at catalog seal and re-checked pre-spawn.

### ADR-3: Dual Parent-Death Detection (`SOCK_SEQPACKET` EOF + `pidfd_open`) — Zero `PR_SET_PDEATHSIG`
- On Linux, `PR_SET_PDEATHSIG` triggers when the spawning **OS thread** exits, which immediately kills helpers spawned from ephemeral `mazewall-spawn-*` threads (or long-lived apps when `main()` exits).
- Replace `PR_SET_PDEATHSIG` with:
  1. Host socketpair end carrying `O_CLOEXEC` (kernel delivers `EPOLLHUP`/EOF on host exit or `SIGKILL`), AND
  2. Helper calling `pidfd_open(expectedHostPid, 0)` + `getppid() == expectedHostPid` pre-seal and monitoring that `pidfd` in its `epoll` loop (defeating `clone(SIGCHLD)` FD leaks).

### ADR-4: Two-Layer Kernel Ceiling, Dual `(Host, Helper)` PID Protection, & Per-Child Exit Pipe
- **Pre-Exec Layer 1 Landlock (ABI v1+):** Installed before `execve` via `SubprocessLauncher` Landlock union over helper runtime JARs + `java.home` + catalog executables/`PT_INTERP` + existing catalog RO/RW paths + union of catalog `AllowTcpConnect` ports (rejecting non-existent paths, `/`, `Unrestricted`, `BEST_EFFORT_LINUX`, and non-`PIPE`/`DISCARD` redirects at registration). Verified via `PR_GET_NO_NEW_PRIVS`, `PR_GET_DUMPABLE`, and denied filesystem probes before `READY`.
- **Post-Boot `TSYNC` Layer 1 Seccomp:** Installed process-wide inside the helper after `pidfd_open(hostPid)` and `PR_SET_DUMPABLE = 0`. Blocks `ptrace`, `process_vm_*`, `pidfd_getfd`, `memfd_*`, `io_uring_*`, `bpf`, `userfaultfd`, `keyctl`, `mount`, `unshare`, `setns`, `clone3`, `execveat(AT_EMPTY_PATH)`, `prctl` except safe options, and `mmap`/`mprotect` `PROT_EXEC` (`allowMmapExec = false`), while allowing `seccomp(SECCOMP_SET_MODE_FILTER, flags = 0)` + `landlock_*` + `posix_spawn` prerequisites. A dedicated internal helper-mode spawner path replaces `ContainmentChildLaunch.requireUnfiltered` while keeping child Layer 2 stacking strict.
- **Dual PID/PGID Signaling Protection:** Spawn helper with `POSIX_SPAWN_SETPGROUP(0)`. `SubprocessSeccompComposer` embeds **both** `(hostJvmPid, hostJvmPgid)` and `(helperPid, helperPgid)` as `EPERM` targets in both Layer 1 and Layer 2 (`ProtectedProcessTarget`), closing ABI v1–v5 child→host `kill`/`tgkill` bypasses.
- **Direct Kernel Pipes + Exit-Status Pipe (No Grandchild `waitid`, No Tombstone Map):** Host cannot `waitid(P_PIDFD)` on grandchildren. Instead, helper runs `SubprocessReaper` with `/proc`-free handle lookup, transfers child stdio + optional `PreConnectedProxy.SocketPair` + a per-child `exitReadFd` in one atomic `SCM_RIGHTS` `sendmsg` burst (`<= 5` FDs), writes the 4-byte exit status + closes `exitWriteFd` on reap, and handles `SIGNAL(handleId, term|kill)` under its own `reaperLock`. Host monitors `exitReadFd` via existing Loom-safe `SubprocessEpollPoller`.

### ADR-5: `SOCK_SEQPACKET` Wire Protocol, Closed Algebraic `ArgSlot`, & Attestation
- **Transport Separation for Preset Compatibility:** Host → helper requests use plain `write(2)` over `SOCK_SEQPACKET` (never `sendmsg`, preserving full compatibility with `ProcessPolicyBuilder.denyList().blockNetwork()` and `ProcessLockdown.Preset.MAZEWALL` / `ELASTICSEARCH` / `OPENSEARCH`). Helper → host replies use `sendmsg`/`recvmsg(MSG_CMSG_CLOEXEC)` walking all `CMSG_NXTHDR` headers (`SupervisorSocketUtils.decodeAllDescriptors` + `hasOnlyRightsHeaders`), closing all leaked FDs and aborting on any `MSG_TRUNC`/`MSG_CTRUNC` or unexpected ancillary data. Interrupted host RPCs complete/drain or poison fail-closed.
- **Irreversible Catalog Sealing:** One-shot `SEAL_CATALOG` transition (`INIT -> SEALED -> SERVING`) before `ProcessLockdown.install(...)`; any second `SEAL_CATALOG` fatally terminates the helper.
- **Closed `ArgSlot` Types & Environment:** Typed `ArgSlot` (`EnumChoice`, `BoundedInt`, `Token`, `ScopedPath` resolved via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` inside helper, forbidding leading `'-'`/`'@'`, control chars, and traversal) — zero arbitrary argv/env per invocation, `HOME=/nonexistent`, `TMPDIR=/nonexistent`, and loader-injection env keys (`LD_*`, `PYTHON*`, `GIT_*`, `JAVA_TOOL_OPTIONS`, etc.) rejected. `ProcessNetworkPolicy.Unrestricted` and `PreConnectedProxy.UnixSocket` are rejected in v1 (only `DenyAll`, `AllowTcpConnect`, and `PreConnectedProxy.SocketPair` are admitted).
- **W^X Dynamic Shared Libraries Rule:** Helper Seccomp always denies anonymous and writable `PROT_EXEC` (`mmap`, `mprotect`, `pkey_mprotect`), while permitting file-backed read-only `PROT_READ | PROT_EXEC` `mmap` when at least one catalog entry sets `includeSystemLibraries = true` so `ld-linux.so` can map Landlock-permitted `.so` dependencies inside spawned children.
- **Resource Quotas:** Helper enforces `maxConcurrentChildren` and per-entry `maxDuration`; true fork-bomb/OOM isolation uses opt-in `denyChildProcessFork` in `SubprocessSeccompComposer` plus optional disjoint delegated cgroup v2 (`spawner-ceiling/daemon` + `spawner-ceiling/children`).
- **Attestation & Deferrals:** `SealedProcessSpawner.open(...)` registers under `ContainmentStateRegistry.withProcessReadLock`; `ProcessLockdown.Receipt` adds binary-compatible `public val spawnerChannelOpen: Boolean` snapshotted under `withProcessWriteLock`. `:portals` worker replenishment and native C/Zig helper swaps are explicitly deferred to follow-up ADRs.
