---
status: active
owner_packages: ["dev.mazewall.landlock", "dev.mazewall.enforcer.api.execution", "dev.mazewall.platform.fd"]
last_verified: 2026-12-19
---

# Landlock, Prepared Workers & FD Ownership

## Landlock Rule Construction & Ordering

`dev.mazewall.landlock.Landlock` builds least-privilege filesystem, TCP port, and IPC rulesets using Linux Landlock ABI versions detected at runtime (`landlock_create_ruleset` with `LANDLOCK_CREATE_RULESET_VERSION`):

- **Ordering invariant**: Landlock setup and `landlock_restrict_self` always execute **before** Seccomp-BPF installation (`NO_EXEC` / `STRICT` filters block `landlock_*` syscalls). Non-directory inodes (including character devices such as `/dev/null`) strip directory-only `FS_*` bits before `landlock_add_rule`.
- **ABI capability gating**: Policies requiring unsupported features (e.g., `TcpPortPolicy.AllowPorts` or `AllowTcpConnect` on ABI < 4, signal/abstract-UDS scoping on ABI < 6/8, or `TSYNC` on ABI < 8) fail closed unless the caller explicitly configures degraded fallback. When `TcpPortPolicy` is restricted (`AllowPorts`) without filesystem grants (`enforceFilesystemLandlock == false`), Landlock sets `handled_access_fs = 0` and skips `PATH_BENEATH` rules so absent filesystem policies never turn into filesystem deny-all; empty `AllowPorts(emptySet())` sets `handled_access_net` with zero port rules to deny all TCP cleanly. Literal `allowedFsExecutePaths` grants `LANDLOCK_ACCESS_FS_EXECUTE`, and parent-directory write promotion on non-existent `/` children is refused.
- **Process-wide vs thread-local**: Linux < 6.18 / Landlock ABI < 8 restricts only the calling thread (`landlock_restrict_self`); ABI 8+ adds `TSYNC` across JVM threads (required by isolated Portal workers). `ContainmentStateRegistry` synchronizes process-wide installs (`writeLock`) against concurrent unfiltered subprocess spawns (`readLock`) using a bounded `ReentrantReadWriteLock`.
- **Process Write-Allowlist Lockdown (`ProcessLockdown.installWriteAllowlist`)**: Separate from worker read+write sandboxes (`ContainedExecutors`, which reject `enforceFilesystemLandlock` on process builders), `ProcessLockdown.installWriteAllowlist` enforces an irreversible write/exec/bind-only ruleset synchronized under `ContainmentStateRegistry.withProcessWriteLock`. Because `READ_FILE` and `READ_DIR` remain outside `handled_access_fs`, arbitrary reads stay unrestricted while writes are limited to canonicalized directory/file grants (`fileWriteMask` strips directory-only bits for `/dev/null` and regular files; unresolvable stdio pipes are skipped) with `LANDLOCK_RESTRICT_SELF_TSYNC` gated on ABI v8+.

## FD Token Ownership

`FileDescriptor<Role, State, Ownership>` (`dev.mazewall.platform.fd`) prevents double-close races, FD reuse hazards, and invented descriptor leaks:

1. **Phantom type state**: File descriptors track `FileDescriptorRole` (`OPath`, `UnixSocket`, `SeccompNotif`, `Granted`, etc.), `FdState` (`Open`, `Closed`), and `FdOwnership` (`Owned`, `Borrowed`).
2. **No invented FDs**: An owned closeable token is constructed only from an actual verified kernel FD (`openat2`, `socketpair`, `seccomp`, `recvmsg` `SCM_RIGHTS`).
3. **Epoch retirement on `close(2)`**: `FileDescriptor.claimForClose()` atomically retires `(fdValue, generation)` in `FdEpoch` **before** dispatching native `close(fd)`. Because Linux `close(2)` returning `EINTR` still closes the integer descriptor, callers **never retry `close(2)`** after native dispatch — doing so risks closing an unrelated descriptor newly allocated to that integer by another thread.
4. **Native failure preservation**: Native `close` errors (`EINTR`, `EIO`) and `NativeArena` close failures are recorded fatal-first so cleanup masks neither kernel failures nor incomplete retirement.

## Prepared Resources & Verified Origins

`ManagedRuntime` and `PreparedOperationResources` bind code artifacts and filesystem grants during trusted platform-thread bootstrap before contained `Callable` dispatch:

- **`O_PATH` pinning limits**: Opening ruleset targets via `O_PATH` pins kernel inode objects so post-install path/symlink switches cannot widen access. However, `O_PATH` **does not freeze mutable file contents**; hashes validate observed state at resolution and pre-dispatch, assuming trusted immutable deployment artifacts without post-load bytecode redefinition.
- **Supported deployment origins**:
  - **Ordinary JAR**: Up to 256 MiB loaded by unmodified JDK `AppClassLoader` or unsubclassed `URLClassLoader`.
  - **Exploded directory roots**: Requires an explicitly reviewed directory grant (max 4,096 descendants, depth 64, 256 MiB aggregate; rejects descendant symlinks and special files).
  - **Spring Boot 4.1.1 executable JARs**: Verified `LaunchedClassLoader -> JarUrlClassLoader -> URLClassLoader`, pinned loader bytecode SHA-256, bounded ZIP32 central/local header consistency checks (rejects ZIP64/encrypted/aliased entries), and whole outer-JAR SHA-256.
- **Owned worker retirement**: Physical I/O capture, native cancellation, and validator threads are tracked by explicit ownership handles; `close()` waits under budget or remains retryable (`Unknown`/`Pending`), never claiming closure before thread join.
- **Unified slot retirement & JPMS encapsulation**: `PreparedOperationResources.resolve(...)` backs every pinned `O_PATH` descriptor (explicit grants, strict read-only paths, and automatic runtime paths) with a single flat `List<PreparedPath.TrackedOPathSlot>` guarded by a `ReentrantReadWriteLock` (`validate()` acquires the read lock; `claim()` and `retire()`/`close()` acquire the write lock). Each slot tracks `NotOpened / Open / Dispatched / Complete / Unknown` state so a close failure with unknown outcome is never replayed while remaining independent `O_PATH` descriptors still close instead of leaking. `PreparedLandlock` owns only its `Ruleset` FD (preserving `excludedPaths` for Live Corridor helper-only Landlock isolation), `ManagedRuntime.prepareDefinition` uses linear `ResourceRetirement.runWithRollback` directly on `ManagedRuntime.manager`, and `SocketHelperPool` separates `LegacySocketHelperPool` from `ConfinedHelperLease`. Internal execution machinery resides in unexported `dev.mazewall.enforcer.internal.execution` and authenticates cross-boundary calls with typed identity-keyed capability tokens (`RuntimeOperationsPermit`, `LiveCancellationPermit`, `ScopingObservationToken`). `ManagedRuntimeAcquisitionOwner` owns a single HotSpot process baseline and its `ManagedRuntime`, backing `ProtectedLiveOwner` (`LiveCorridorBootstrap.kt`), Spring `DomainLifecycle`, and `PreparedOperation`. It serializes helper-daemon spawn state (`helperSpawnInFlight` / `helperStopped`) with `retire()` so concurrent retirement during startup cannot mark `physicalComplete = true` or orphan a newly spawned `SupervisorDaemonManager`.

## Execution Diagnostics

`ManagedRuntime`, `PreparedOperationResources`, and `PortalRuntime` expose immutable passive execution diagnostics (`InvocationHandle`, stage timing, outcome state) separated from containment policy:

- Diagnostics observe bounded call admission, setup/dispatch latencies, and terminal retirement states without adding management endpoints or relaxing single absolute call deadlines.
- Failed setup or interrupted cleanup records exact `Throwable` histories fatal-first; synthetic metrics or spring stop callbacks never substitute for actual thread/FD retirement.

## Network Namespace (`CLONE_NEWNET`) Caveats

Experimental `CLONE_NEWNET` support (`network-namespace-design.md`) requires unprivileged user namespaces (`CLONE_NEWUSER`) or `CAP_SYS_ADMIN`, which increases kernel attack surface (`CLONE_NEWUSER` unlocks privileged-looking netfilter/xattrs paths inside containers) and cannot isolate abstract Unix domain sockets shared outside the namespace without Landlock ABI v6+ scoping. Default Tier 1/2 profiles rely on Landlock + Seccomp rather than `CLONE_NEWUSER`.

## Rule-Mask & Path-Type Invariants

- `LandlockAbiProfile(abi)` (`dev.mazewall.landlock`) is the single source of truth for ABI constants (`ABI_MIN`..`ABI_TSYNC`), `landlock_ruleset_attr` sizing, and least-privilege access masks across all Landlock appliers (`Landlock`/`LandlockSession`, `LandlockWriteAllowlist`, `SubprocessLandlockComposer`, `DaemonSecurityAttestation`, `ConfinedHelperConfinement`, `SocketHelperMain`, `ProfilerPreparationMain`). `LandlockApplier` centralizes `landlock_create_ruleset` marshalling and rollback-safe `ResourceRetirement` enforcement.
- `LandlockAbiProfile.writeRights(directory)` and `LandlockWriteAllowlist` default dir/file grants exclude special-file creation (`MAKE_CHAR`, `MAKE_BLOCK`, `MAKE_SOCK`, `MAKE_FIFO`, `MAKE_SYM`) and `IOCTL_DEV` while keeping those rights in `handledWriteFsMask` so they are denied unless explicitly granted. `LandlockWriteAllowlist.install` records its installed policy marker in `ContainmentStateRegistry`.
- `Landlock.calculateFinalAccess`, `statOpenedPathOrThrow`, and `fstatFileType` classify the opened `O_PATH` descriptor strictly via `fstat(pathFd)` (`st_mode and S_IFMT`) and fail closed on any `fstat` error (including `ENOSYS`) with zero string `Path.of` fallback.
- `SubprocessLandlockComposer` and `LandlockRules` fail closed on missing, symlink, or dangling-symlink single-file read-write grants (`LinkOption.NOFOLLOW_LINKS` / `O_NOFOLLOW`) instead of escalating to parent-directory read/write/delete/symlink rights. `Landlock.addJvmClasspathRules` filters blank entries (`String::isNotBlank`).
- `DaemonSecurityAttestation.lockAndInstall` fails closed when `installReadOnlyLandlock = true` on kernels lacking Landlock ABI v1+ or `LANDLOCK_RESTRICT_SELF_TSYNC` (ABI v8+).
- `LandlockSession.tryApplyRuleset` records `LandlockState.Failed`, closes any active ruleset FD, and rethrows fatal `Error` instances; `closeActiveRuleset` merges close failures with `CleanupFailures.merge` so a fatal close `Error` is never demoted into a suppressed exception.
- `CanonicalPolicyJson.decodeObject` invokes `PolicyDefinition.applyIoUringRules(...)` so decoded Landlock/TCP JSON artifacts block `io_uring_*` syscalls consistently with builder-constructed policies, bounds diagnostic regex count/pattern length and duplicate `RegexOption`s, and rejects missing `"kind"` fields with `IllegalArgumentException`. `ReviewedOperationArtifact.load` verifies raw UTF-8 SHA-256 before JSON parsing or regex compilation.
- `ImmutablePathVerifier` parses and enforces `CapEff`, `CapPrm`, and `CapAmb` across the full dangerous capability mask (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_KILL`, `CAP_SETUID`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`, `CAP_MKNOD`), and `SealedSpawnerArgValidator.resolveScopedPathKernel` resolves `slot.root` from `/` via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` to reject symlinked root ancestors.

## `PreExecLandlockLaunchRequest` Inherited FD 3 & Chained Executables

`PreExecLandlockLaunchRequest` (`dev.mazewall.enforcer.api`, `@MazewallInternal`) supports two additional containment-preserving options for `:portals:*` without exporting `dev.mazewall.enforcer.subprocess`:

- **`inheritedFd3`**: Optional owned `AF_UNIX` socket transferred to `PreExecLandlockLauncher.start`, normalized to a safe slot (`>= 4`), duplicated onto child FD 3 without `FD_CLOEXEC`, and closed in the parent on both success and validation/spawn failure (via `ResourceRetirement.runWithRollback`). `SubprocessLauncher.startLandlockOnly` selects `CloseFrom(4)` or `CloseRangeUnshare(4)` and rejects `PreConnectedProxy` when `inheritedFd3` is set.
- **`extraExecutables`**: Optional set of additional executable paths granted `LANDLOCK_ACCESS_FS_EXECUTE` alongside `command.first()` for multi-step pre-exec launchers (such as `setpriv` → `unshare` → `java`).
