---
document_type: execution_plan
title: "Mazewall EGM Post-Audit Multi-Agent Module Delegation Plan"
status: active
date: 2026-12-25
scope: multi-agent-remediation
---

# Mazewall EGM Multi-Agent Module Delegation & Architecture Plan

This versioned playbook captures the complete output of **two consecutive 5-agent EGM Goldfish review swarms** (`master` at `edfd043fa`) across all non-frozen modules, together with the **51 active hot backlog issues** in `docs/internals/backlog/`, settled architectural investigations (`D1`–`D7`), exact target Java 25 and Kotlin 2.4 public APIs, self-enforcing K2 Detekt / symbolic verification algorithms, and **conflict-free per-module agent assignments**.

---

## 1. Global Invariants for Every Module Agent

1. **Frozen Directories (NEVER edit):**
   - `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`
   - `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`
   - *(Unfrozen for Keep & Connect track per [ADR-008](../decisions/ADR-008-observational-seeding-of-live-corridor-plans.md)):* `profiler-jvmti-ebpf/` (formerly `profiler-tier-e/`), `enforcer/native/`, and `profiler-jvmti-ebpf/native/` (split from `profiler/native/`). Do not edit these outside the Keep & Connect track.
2. **Pre-Release Breaking-API Authorization (`D1`):**
   - Mazewall has zero external users and has not been formally released. Delete backward-compatibility shims, duplicate types, trap setters, and `public data class` ABI traps outright rather than maintaining deprecated wrappers.
   - Exception for frozen friend compilation: `:profiler-jvmti-ebpf` uses `grantFriendAccess(":platform", ":enforcer", ":profiler")`; narrow legacy symbols referenced by `profiler-jvmti-ebpf` (such as `io.mazewall.profiler.api.Profiler`) from `public` to `internal` rather than deleting them so `-PincludeJvmtiEbpfProfiler=true` compiles with zero edits to `profiler-jvmti-ebpf/`.
3. **Git, Worktree & Backlog Discipline:**
   - Never push directly to `master`; use scoped PRs per module wave.
   - Do not create Git worktrees unless explicitly instructed by the operator; preserve any pre-existing uncommitted user files untouched.
   - Follow **Consult → Build → Update** on the owning `docs/architecture/*.md` spec, run `./gradlew updateArchitectureAtlas` when module/composer/applier/machine counts change, and **`git rm` each resolved `docs/internals/backlog/issue-*.md` file in its resolving commit**.

---

## 2. Settled Deep Architectural Investigations (`D2`, `D3`, `D5`, `D6`, `D7`)

### `D2` — Collapse 3-Generation Execution Acquisition (`4,696 LOC -> ~860 LOC`, `-81%`)
- `:enforcer` currently maintains three overlapping generations: `ManagedRuntimeAcquisitionOwner` + `CanonicalAcquisition*` (`1,115 LOC`), `LegacyAcquisition` + `RuntimeLegacyControl` (`1,223 LOC`), and unfinished `DirectResolutionCapture` + `DirectClaimPermit` + `PreparedResolutionOwner` (`~1,690 LOC`), plus 4 `PreparedPath` slot types and 4 `PreparedLandlock` modes.
- **Target Architecture:** Keep **one** `PreparedOperationResources.resolve(...)` backed directly by a flat `List<TrackedOPathSlot>` guarded by a `ReentrantReadWriteLock` (read lock for `validate()`, write lock for one-shot `claim()` and `retire()`). Delete `ManagedRuntimeAcquisitionOwner`, `CanonicalAcquisition*`, `PreparedResolutionOwner`, `DirectResolutionCapture`, `DirectCaptureLedger`, `DirectClaimPermit`, `DirectSlot`/`ManagedSlot`/`HelperSlot`, and `Storage.{Legacy, Direct}`. Simplify `PreparedLandlock` to own only its `Ruleset` FD and replace `LegacyAcquisition` + `RuntimeLegacyControl` with linear `ResourceRetirement.runWithRollback` on `ManagedRuntime.manager`.

### `D3` — Layered `denyChildProcessFork = true` Under `posix_spawn`
- Static cBPF installed pre-`posix_spawn` leaves `clone(CLONE_VM | CLONE_VFORK)` open in the child, permitting recursive `posix_spawn`, multi-thread `CLONE_VFORK` chaining without `execve`, and `setpgid(0, 0)` reaper escapes.
- **Target Architecture ("Both, Layered"):**
  1. **Mandatory Primary Gate — One-Shot Ephemeral `SECCOMP_FILTER_FLAG_NEW_LISTENER` PID-Gated `clone` Filter:**
     - `CLONE_THREAD` stays `SECCOMP_RET_ALLOW` in cBPF (0 runtime overhead on child threads); `FORK`/`VFORK`/other `CLONE` → `EPERM`; `CLONE3` → `ENOSYS`; `clone(CLONE_VM | CLONE_VFORK)` (with `argHi(0) == 0` and `!CLONE_NEW_MASK`) → `SECCOMP_RET_USER_NOTIF`.
     - `SubprocessEpollPoller.shared()` services the listener with **zero tracee memory reads** (zero TOCTOU): sends `SECCOMP_USER_NOTIF_FLAG_CONTINUE` **only** when `notif.pid == spawnerTid && !consumed`, setting `consumed = true` strictly when `SECCOMP_IOCTL_NOTIF_SEND == 0` (preserving `ERESTARTSYS`/`-ENOENT` signal-restart safety), and replies `-EPERM` to any other PID.
     - When `spec.extraExecutables.isEmpty()`, also gate the child's initial `EXECVE`/`EXECVEAT` in the same listener, then **`close(notifFd)` immediately when `posix_spawn` returns** (0 steady-state FDs, ~0 ns in-kernel `-ENOSYS` thereafter, 100% immune to notification-flood DoS).
     - If `seccomp(NEW_LISTENER)` returns `EBUSY` (outer `USER_NOTIF` listener already attached), fail closed with `UnsupportedKernelFeatureException` under `STRICT` and degrade with structured warning only under explicit `BEST_EFFORT_LINUX`.
  2. **Opt-In Companion Ceiling — Delegated cgroup v2 (`pids.max`, `memory.max`, `cgroup.kill`):** Reuses `:portals`'s cgroup v2 controller logic. Mechanism 1 eliminates the post-`posix_spawn` `cgroup.procs` fork race, while `pids.max` caps `CLONE_THREAD` thread-bombs protecting same-UID `RLIMIT_NPROC`.

### `D5` — Strict Upstream `ELASTICSEARCH`/`OPENSEARCH` Parity + Atomic Customizable `ProcessLockdown`
- Keep strict upstream syscall parity on `Preset.ELASTICSEARCH` (`{EXECVE, EXECVEAT, FORK, VFORK}`) and `Preset.OPENSEARCH` (`+ PTRACE, PROCESS_VM_READV, PROCESS_VM_WRITEV, PIDFD_GETFD`) with `isUpstreamCompatibilityOnly = true` and prominent KDoc security warnings.
- Fold `WriteAllowlistSpec` (whose `tsync` dangerously defaulted to `false`!) into an atomic **Landlock-then-Seccomp** `ProcessLockdown.builder(Preset, RuntimeProfile)` defaulting to `LandlockProcessScope.PROCESS_WIDE_TSYNC` (fail-closed requiring ABI 8+, with explicit `CALLING_THREAD_ONLY` opt-in for early single-threaded `main()` on ABI 1–7).

### `D6` — Preserve Tier E Mode B (`FrozenStackScoping.Live`) vs Legacy `StacktraceScopingPolicy`, and Prune Obsolete V1 Workstation Pins
- **Architectural Comparison:** `FrozenStackScoping.Live` is **Tier E Mode B** (`libmazewall_live_stack.so` + `ConfinedHelperRelay` + atomic `SECCOMP_IOCTL_NOTIF_ADDFD`, documented in [tier-e-architecture.md](../architecture/tier-e-architecture.md#L174-L188) and B7 real-kernel qualified on `master` in PR `#742`; `OwnedDomain.kt:210` only rejects *helperless* `liveHelperContext == null` installs by design).
- **Is it better or worse than Legacy `StacktraceScopingPolicy` (`JVMValidationListener`)?**
  - **Security & determinism: Strictly better** than legacy `StacktraceScopingPolicy` (which inspects async `Thread.getStackTrace()` over a socket without binding frame generation or retransformation state, whereas Mode B captures enrolled corridor frames synchronously in a lock-free `LiveStackContext` slot, invalidates on `retransformClasses`, never uses `CONTINUE` on path opens, and consumes `(invocationId, publicationId)` single-use tokens atomically after `ADDFD`).
  - **Operational trade-off:** Requires `-agentpath:.../libmazewall_live_stack.so` + `MAZEWALL-MANIFEST 2` (`libmazewall_manifest_probe.so`), covers `open0`/`openat0` on `x86_64`, and remains an in-JVM confused-deputy boundary (hostile native/FFM code requires `:portals:*`).
- **Actionable Cleanup:** **Keep `FrozenStackScoping.Live`, `LiveStackBootstrap` JNI signatures, and Manifest v2 (`observeCheckedV2`) intact.** Only strip the obsolete **V1** developer-workstation pins (`25.0.5+8-LTS`, `ubuntu:libc6:2.43-2ubuntu2.4`, 8 `.so` SHA-256 hashes, 12 raw ELF GOT hex offsets, stale `classpath.size() != 7`, and `:enforcer/src/test` `OwnedStackScopingPackagedFixture` names) from `ProductionDeploymentVerifier.java`.

### `D7` — Keep `HotSpot*` in `profiler/src/main` (`@MazewallExperimental`); Unpublish Only `StraceWorkloadRunner` Test Harness to `src/tooling`
- **Why `HotSpot*` stays in `profiler/src/main`:** In Gradle/Kotlin, `src/main` cannot depend on `src/tooling` (`src/tooling` depends on `src/main`). Because `MazewallProfiler.observeHotSpot(...)`, `MazewallProfiler.attach(...)`, and `ProfilingResult.structuredEvidence` live on primary public types in `src/main` and implement the documented `HOTSPOT_AGENTLESS` contract (`profiler/HOTSPOT_AGENTLESS.md`, `STABILITY.md`), moving `HotSpot*` to `src/tooling` would break `MazewallProfiler` and `ProfilingResult`. Furthermore, `internal/hotspot/*` adds zero external dependencies. **Resolution:** Keep `HotSpot*` and `StructuredProfile*` in `profiler/src/main` and annotate the 9 public wrapper types/methods `@MazewallExperimental` + `@ApiStatus.Experimental`.
- **Why `StraceWorkloadRunner` moves to `src/tooling`:** `StraceCollector` and `DescendantStrace` are already `internal` (0 lines in `profiler.api`, rejected by `MazewallProfiler.open`, called only from `JvmFloorProfilingTest` and `CollectorHybridTest`), **except** `StraceWorkloadRunner`, which ships an unconfined `public main()` calling `Class.forName(args[0]).getDeclaredConstructor().newInstance()` inside published `profiler.jar`! Moving `StraceWorkloadRunner`, `DescendantStrace`, `StraceCollector`, and `TraceableWorkload` into `profiler/src/tooling` (after fixing `StraceCollector`'s `-e trace=file,network,io_uring_setup,io_uring_enter,io_uring_register` filter) keeps 100% of floor/differential tests running while removing the reflection `main()` gadget from published `profiler.jar`.

---

## 3. Per-Module Agent Ownership & Conflict-Free Delegation Matrix (51 Active Issues)

### Phase A (Immediate Parallel Fan-Out — Disjoint Subtrees) vs Phase B (Cross-Module API Cutover)

- **Phase A (6 module agents can run concurrently right now with zero shared files):**
  1. `Agent-Platform` (`platform/`)
  2. `Agent-Enforcer-Kernel` (`enforcer/.../{seccomp,landlock,subprocess,internal/artifact,internal/supervisor}`)
  3. `Agent-SBOB` (`sbob/{schema,runtime,agent,spring-boot}`)
  4. `Agent-Portals` (`portals/{runtime,worker,codegen}`)
  5. `Agent-Profiler` (`profiler/`)
  6. `Agent-Detekt-Build` (`detekt-rules/`)
- **Phase B (Sequential / Coordinated Public API, Spring Redesign & Repo-Wide Linter Activation):**
  7. `Agent-Enforcer-Runtime-API` (`enforcer/api/` + `enforcer/internal/execution/` — after `Agent-Platform` lands regular `SandboxedPath` & `ThrowingRunnable`)
  8. `Agent-Spring-Docs` (`integrations/spring/` + onboarding `README`s — after `Agent-Enforcer-Runtime-API` lands `InProcessDomain.call`, `ProcessLockdown.builder`, and `ContainmentViolationDetector`)

---

### Track 1 — `Agent-Platform` (`:platform` Owner — 7 Issues)
**Owned Paths:** `platform/src/**`, `platform/api/platform.api`, `platform/build.gradle.kts`

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261225-021605-557](../internals/backlog/issue-20261225-021605-557-filedescriptor-attached-to-a-closed-nativearena-silently.md) | `HIGH` | `FileDescriptor` attached to closed `NativeArena` skips `close(2)` and erases `FdEpoch` leak tracking |
| A | [issue-20261225-021605-508](../internals/backlog/issue-20261225-021605-508-memorywrappers-supervisorresponsesegment-silently-trunca.md) | `HIGH` | `SupervisorResponseSegment` truncation, MT-unsafe `strerror(3)`, `ConfinedSegment` forgery, `ErrnoSegment` re-entrancy |
| A | [issue-20261225-021605-773](../internals/backlog/issue-20261225-021605-773-subprocessspawnhelper-runs-close-range-close-range-unsha.md) | `HIGH` | Run `close_range(CLOSE_RANGE_UNSHARE)` *before* `beforeSpawn` child Seccomp; unify musl `CloseRangeUnshare` |
| A | [issue-20261225-021605-549](../internals/backlog/issue-20261225-021605-549-subprocessepollpoller-permanent-singleton-death-subproce.md) | `HIGH` | `SubprocessEpollPoller` loop safety, `SubprocessReaper` `EPOLLONESHOT`, `SubprocessSocketStreams`, `InheritedFdChildProcess`, `SharedSegment` |
| A | `issue-20261225-021605-156` (resolved) | `HIGH` | Strip obsolete V1 workstation hashes/GOT offsets/`managed_fixture` from `ProductionDeploymentVerifier` (preserve Mode B Manifest v2!) |
| A | [issue-20261225-021607-344](../internals/backlog/issue-20261225-021607-344-linuxnative-syscallresult-success-mutable-data-class-var.md) | `HIGH` | `LinuxNative.SyscallResult.Success` immutable primary ctor, `RealNativeStackContexts` `NativeArena`, `OwnedInvocation` CAS |
| B1 | [issue-20261225-021606-564](../internals/backlog/issue-20261225-021606-564-sandboxedpath-inline-value-class-is-unconstructible-as-b.md) | `HIGH` | Convert `SandboxedPath` to regular immutable class + add `io.mazewall.platform.function.ThrowingRunnable` |
| B1 | [issue-20261225-021607-635](../internals/backlog/issue-20261225-021607-635-unify-nonblockingunixstream-layouts-timespec-platform-si.md) | `MEDIUM` | `NonblockingUnixStream` + `Layouts.TIMESPEC`, sidecar `main()` shells, `PosixSpawnCore`, `ChildStartupTransaction`, `O_APPEND`, FSM prune |

---

### Track 2 — `Agent-Enforcer-Kernel` (`:enforcer` Kernel, Subprocess, Supervisor & JSON Owner — 9 Issues)
**Owned Paths:** `enforcer/src/main/kotlin/io/mazewall/{seccomp,landlock}/**`, `enforcer/src/main/kotlin/io/mazewall/enforcer/{subprocess,internal/seccomp,internal/supervisor,internal/artifact}/**`

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261225-021604-431](../internals/backlog/issue-20261225-021604-431-bpffilter-argcheck-maskequals-emits-vacuous-alu-and-0-by.md) | `HIGH` | `BpfFilter` vacuous `ALU_AND 0` 64-bit `clone` bypass, `CREAT` alias, `AF_UNIX` bypass, `CLONE_NEW*` |
| A | [issue-20261225-021604-799](../internals/backlog/issue-20261225-021604-799-cross-composer-seccomp-drift-unchunked-8-bit-cbpf-jump-b.md) | `HIGH` | Unify all 6 Seccomp composers onto chunked (`<= 100`) `BpfRuleCompiler` + close `argHi`/`PRCTL`/`AllowTcpConnect`/`TIOCSTI`/`SENDTO` drift |
| A | [issue-20261225-021604-778](../internals/backlog/issue-20261225-021604-778-denychildprocessfork-bypassed-via-inherited-clone-clone.md) | `HIGH` | `D3` One-Shot `USER_NOTIF` `spawnerTid` `clone` gate + immediate `close(notifFd)` + optional cgroup v2 `pids.max` |
| A | [issue-20261225-021604-913](../internals/backlog/issue-20261225-021604-913-cross-applier-landlock-fail-open-over-broadening-and-7-a.md) | `HIGH` | Unify 7+ Landlock appliers onto `LandlockAbiProfile` + `LandlockApplier`, delete `LandlockInstall` FSM, close fail-open/escalation bugs |
| A | [issue-20261225-021604-757](../internals/backlog/issue-20261225-021604-757-immutablepathverifier-misses-capprm-capamb-and-cap-fowne.md) | `HIGH` | `ImmutablePathVerifier` `CapEff`/`CapPrm`/`CapAmb` full capability mask & `ScopedPath` symlink-swap TOCTOU |
| A | [issue-20261225-021604-932](../internals/backlog/issue-20261225-021604-932-canonicalpolicyjson-skips-applyiouringrules-plus-stricta.md) | `HIGH` | `CanonicalPolicyJson` `applyIoUringRules`, pre-hash SHA-256 verification, `StrictArtifactJson` caps & `\u0000` rejection |
| A | [issue-20261225-021605-649](../internals/backlog/issue-20261225-021605-649-livelistenerhandler-permanent-supervisorownedfd-leak-on.md) | `HIGH` | `LiveListenerHandler` permanent FD leak, `LandlockState` `Error` rethrow, `ConfinedHelperControl` seal race, `TraceeAuthorityNotificationWork` |
| A | [issue-20261225-021606-193](../internals/backlog/issue-20261225-021606-193-sandboxedprocess-is-not-autocloseable-leaks-3-pipe-fds-i.md) | `HIGH` | `AutoCloseable` `SandboxedProcess` + concurrent-draining `captureOutput(timeout)` |
| A | [issue-20261224-160238-429](../internals/backlog/issue-20261224-160238-429-traceeprocauthority-maps-toctou-and-experimental-user-no.md) | `MEDIUM` | Retire experimental `USER_NOTIF connect()` sibling-thread TOCTOU & harden/retire `TraceeProcAuthority` |

---

### Track 3 — `Agent-Enforcer-Runtime-API` (`:enforcer` Execution, Acquisition & Public API Owner — 9 Issues)
**Owned Paths:** `enforcer/src/main/kotlin/io/mazewall/enforcer/{api,diagnostics,internal/execution}/**`, `enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/BootArtifact.kt`, `enforcer/api/enforcer.api`

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261224-160238-119](../internals/backlog/issue-20261224-160238-119-bootartifact-hardcodes-spring-boot-4-1-1-classloader-byt.md) | `MEDIUM` | Delete `BootArtifact` hardcoded Spring Boot `4.1.1` hashes and merge duplicate ZIP32 validators |
| B2 | [issue-20261225-021604-950](../internals/backlog/issue-20261225-021604-950-fail-open-metadata-only-managedruntime-prepare-reviewedo.md) | `HIGH` | Delete fail-open 2-arg `ManagedRuntime.prepare(ReviewedOperationArtifact, DomainLimits)` |
| B2 | [issue-20261225-021607-171](../internals/backlog/issue-20261225-021607-171-unify-4696-loc-3-generation-acquisition-pile-canonicalac.md) | `MEDIUM` | `D2` Collapse `CanonicalAcquisition` + `LegacyAcquisition` + `DirectResolutionCapture` (`-3,836 LOC`) & split `SocketHelperPool` |
| B2 | [issue-20261225-021605-426](../internals/backlog/issue-20261225-021605-426-processlockdown-writeallowlistspec-tsync-defaults-to-fal.md) | `HIGH` | `D5` Atomic customizable `ProcessLockdown.builder(Preset, RuntimeProfile)` defaulting to `PROCESS_WIDE_TSYNC` |
| B2 | [issue-20261225-021606-526](../internals/backlog/issue-20261225-021606-526-policybuilder-copybasefrom-silently-overrides-runtimepro.md) | `HIGH` | Fail-closed `PolicyBuilder.from(base, runtime)`, safe `toPolicy(runtime)`, merge `WorkerPolicyExtensions` |
| B2 | [issue-20261225-021606-609](../internals/backlog/issue-20261225-021606-609-broken-containment-violation-and-exception-contract-isco.md) | `HIGH` | Immutable `ContainmentViolationDetector` (`isViolation`, `isKernelObservedViolation`), enriched `ContainmentViolationException`, `MazewallException` |
| B2 | [issue-20261225-021607-210](../internals/backlog/issue-20261225-021607-210-clean-slate-enforcer-profiler-sbob-api-minimalism-inproc.md) | `HIGH` | `InProcessDomain.call`, `ManagedRuntime`/`DomainLimits` builders, single `Policy`, `ArgSlot<T>.bind`, zero `public data class`, Java 25 sweep |
| B2 | [issue-20261223-013821-430](../internals/backlog/issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md) | `MEDIUM` | Close `:enforcer:test` & `SubprocessPipeCleaner` leaks and delete `mazewall.leakAudit.*=false` opt-outs |
| B3 | [issue-20261225-021607-677](../internals/backlog/issue-20261225-021607-677-refactor-800-992-loc-monster-test-harnesses-via-clean-pr.md) | `MEDIUM` | Refactor 800–992 LOC monster tests onto `InvocationSettlement`, `HelperFrameTransport`, `LoopbackPortalWireBroker`, `LandlockEnvironment` |

---

### Track 4 — `Agent-SBOB` (`:sbob:{schema,runtime,agent,spring-boot}` Owner — 5 Issues)
**Owned Paths:** `sbob/schema/**`, `sbob/runtime/**`, `sbob/agent/**`, `sbob/spring-boot/**` *(0 overlap with frozen `sbob/{core,graalvm-feature,cli,gradle-plugin}`)*

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261225-021604-810](../internals/backlog/issue-20261225-021604-810-sbob-bytecode-guard-bypass-via-custom-classloader-spoofi.md) | `HIGH` | Pin `LaunchedClassLoader` + archive `ProtectionDomain`, poison unknown `ClassLoader`s, verify `` `$Proxy` `` origin/structure, `canRetransform = true` |
| A | [issue-20261225-021604-579](../internals/backlog/issue-20261225-021604-579-sbob-native-library-guard-bypass-via-reflection-methodha.md) | `HIGH` | Retransform JDK native-load callees, fail-closed `NativeLibraryLoadGuard`, append both agent & runtime JARs to bootstrap |
| A | [issue-20261225-021604-898](../internals/backlog/issue-20261225-021604-898-sbob-stage-k1-and-scoped-enclave-outbound-network-ratche.md) | `HIGH` | Fix Stage K1 & scoped enclave cumulative `CONNECT`/`SENDMSG`/`SENDMMSG` denials + enforce `allowedSocketDomains` |
| A | [issue-20261225-021604-939](../internals/backlog/issue-20261225-021604-939-sbob-stage-k1-ratchet-fails-to-halt-jvm-on-seccomp-insta.md) | `HIGH` | Wrap `installProcessSeccomp`, catch `Throwable` → `halt()` in `SbobStageK1RatchetListener`, atomic `SbobObservationRecorder` |
| A | [issue-20261225-021604-945](../internals/backlog/issue-20261225-021604-945-sbobjvmprofilecodec-fromyaml-fails-open-to-writeprofile.md) | `HIGH` | Strict `SbobJvmProfileCodec` YAML key/schemaVersion/disjointness validation (no fail-open `W2`) & `YamlSupport` leading-dot quoting |

---

### Track 5 — `Agent-Portals` (`:portals:{runtime,worker,codegen}` Owner — 7 Issues)
**Owned Paths:** `portals/runtime/**`, `portals/worker/**`, `portals/codegen/**`

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261225-021605-529](../internals/backlog/issue-20261225-021605-529-portalisolatedlauncherservice-workers-bypass-portalworke.md) | `HIGH` | `PortalIsolatedLauncherService` `PortalWorkerSeccompComposer`, `unshare --ipc`, `CapPrm`/`CapInh`, 4-column UID/GID/Groups & `ESRCH` |
| A | [issue-20261225-021605-178](../internals/backlog/issue-20261225-021605-178-13-byte-bigdecimal-1e-2147483647-worker-reply-bypasses-p.md) | `HIGH` | Bound `PortalCodec.Reader.bigDecimal()` precision and scale (blocks 13-byte `"1E+2147483647"` Host OOM) |
| A | [issue-20261225-021605-994](../internals/backlog/issue-20261225-021605-994-verifiedworkercache-workerbundlematerializer-and-rawport.md) | `HIGH` | Full ancestor `PosixPathTrust` ownership/mode checks, `0700` cache dirs, `NOFOLLOW_LINKS` rollback unlink |
| A | [issue-20261225-021606-204](../internals/backlog/issue-20261225-021606-204-capability-readfd-re-opens-unpinned-rootdir-without-o-no.md) | `HIGH` | Pin `PortalGrantRoot` FDs with `O_NOFOLLOW` + `fstat`, fresh `struct file` per transfer, block worker `FLOCK`/`F_SETLK*`/`F_SETFL` |
| A | [issue-20261225-021606-389](../internals/backlog/issue-20261225-021606-389-portals-codegen-emits-uncompilable-kotlin-for-non-boolea.md) | `HIGH` | Fix non-Boolean `is*` getters, `Locale.ROOT`, `ElementType.TYPE_USE` `@Nullable`, and side-effecting `.services.get()` |
| B2 | [issue-20261225-021606-468](../internals/backlog/issue-20261225-021606-468-portalruntime-open-2-arg-overloads-are-mutually-exclusiv.md) | `HIGH` | `PortalRuntime.builder`, `Duration`-based `PortalRuntimeLimits`, `PortalRuntimeConfig.builder`, `PreparedPortalOperation.call`, prune dead ABI |
| B2 | [issue-20261225-021607-200](../internals/backlog/issue-20261225-021607-200-collapse-portals-proxy-wrapper-duplicate-codegen-stub-co.md) | `MEDIUM` | Single `PortalOperation` kernel (zero reflection `Proxy`, 1x codec), single-pass `VerifiedWorkerClasspath`, `WorkerResourceBundle` (`-2,100+ LOC`) |

---

### Track 6 — `Agent-Profiler` (`:profiler` Owner — 5 Issues)
**Owned Paths:** `profiler/src/**`, `profiler/api/profiler.api`, `profiler/build.gradle.kts` *(0 edits to `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `enforcer/native/`, `profiler-jvmti-ebpf/native/`, `profiler-jvmti-ebpf/`)*

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261225-021606-263](../internals/backlog/issue-20261225-021606-263-scopedprofiler-false-clean-exfiltration-bypasses-via-lis.md) | `HIGH` | Close `ScopedProfiler` `listeningPorts` client-bind bypass, enable `jdk.DatagramChannelWrite`, gate 12-ancestor exclusion on `isKnownTestRunner` |
| A | [issue-20261225-021606-262](../internals/backlog/issue-20261225-021606-262-stracecollector-passes-e-trace-file-network-blinding-io.md) | `HIGH` | Add `io_uring_setup,io_uring_enter,io_uring_register` to `StraceCollector`, case-insensitive `hasUring`, streaming line reader |
| A | [issue-20261225-021606-190](../internals/backlog/issue-20261225-021606-190-subprocessspeccompiler-crashes-on-dangling-symlinks-over.md) | `HIGH` | Fix `SubprocessSpecCompiler` dangling/existing symlinks, `~/.ssh` promotion block, glibc DNS `bind(AF_NETLINK)`, session `SocketCacheEntry` |
| B2 | [issue-20261225-021606-377](../internals/backlog/issue-20261225-021606-377-mazewallprofiler-profile-fails-javac-compilation-due-to.md) | `HIGH` | `@JvmSynthetic` `Function0` overloads, `ThrowingRunnable` + `@Throws(Exception::class)` on `MazewallProfiler` & `ScopedProfiler`, internalize `Profiler` |
| B2 | [issue-20261225-021607-407](../internals/backlog/issue-20261225-021607-407-relocate-maintenance-frozen-hotspot-25-files-and-strace.md) | `MEDIUM` | `D7` Keep `HotSpot*` in `src/main` (`@MazewallExperimental`), move `StraceWorkloadRunner` to `src/tooling`, drop `kotlinx-coroutines-core`, de-god `BillOfBehavior`/`ProfilingCoverage`/`TraceEvent` |

---

### Track 7 — `Agent-Detekt-Build` (`:detekt-rules`, `build-logic`, `config/detekt` Owner — 3 Issues)
**Owned Paths:** `detekt-rules/**`, `build-logic/**`, `config/detekt/**`, `*/module-info.java`

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261225-021607-352](../internals/backlog/issue-20261225-021607-352-add-self-enforcing-k2-detekt-rules-and-symbolic-fault-ve.md) | `MEDIUM` | Build `FatalErrorMustPropagate`, 2-hop sync/CAS rules, `PublicApiBinaryAndJavaSafety`, `PublicVisibilityContractTest`, 64-bit `BpfSymbolicVerifier`, `LifecycleRetirementFaultHarness` |
| A/B | [issue-20261225-021607-820](../internals/backlog/issue-20261225-021607-820-internal-test-seam-abi-leaks-unqualified-jpms-internal-e.md) | `HIGH` | Fix `:profiler` `kotlinx.serialization` leak, `:enforcer` dead exports, `:platform` `platform.fd` qualified export, `:portals:codegen` `api()`, test-seam leaks |
| B3 | [issue-20261225-021608-193](../internals/backlog/issue-20261225-021608-193-clean-up-dead-fixable-suppress-sites-broken-legacy-helpe.md) | `MEDIUM` | Remove 6 dead + ~28 fixable `@Suppress` sites, `SeccompAction.priority`, `isVirtualOrCarrierThread`, `LargeClass: 550`, `UnusedImport`/`WildcardImport`, Gradle/reflection/sleep debt |

---

### Track 8 — `Agent-Spring-Docs` (`:integrations:spring`, Flake Sweep & Onboarding Docs Owner — 5 Issues)
**Owned Paths:** `integrations/spring/**`, `README.md`, `GETTING_STARTED.md`, `STABILITY.md`, `enforcer/README.md`, `profiler/README.md`, `docs/**`

| Phase | Issue File | Severity | Summary |
|---|---|---|---|
| A | [issue-20261225-021607-582](../internals/backlog/issue-20261225-021607-582-ci-local-test-flakes-and-vacuous-assertions-across-porta.md) | `HIGH` | Eliminate all 6 CI/local test flakes and vacuous JFR temp-file assertion |
| B2 | [issue-20261225-021605-544](../internals/backlog/issue-20261225-021605-544-springtransactionguard-admits-non-transactional-supports.md) | `HIGH` | Enforce physical JDBC propagation, `globalRollbackOnParticipationFailure`, and checked kernel denial rollback bridging |
| B2 | [issue-20261225-021605-608](../internals/backlog/issue-20261225-021605-608-spring-integration-duplicate-invocationcontextbridge-byp.md) | `HIGH` | Route `SpringSecurityContextBridge` through `:enforcer` worker quarantine with defensive `SecurityContext` copy & clean worker entry |
| B2 | [issue-20261225-021605-825](../internals/backlog/issue-20261225-021605-825-spring-integration-ownerbounddomaindelegate-shutdown-han.md) | `HIGH` | Delete `OwnerBoundDomainDelegate`/`BoundedFailureLedger`/`SpringRecordResults`; ship fail-closed `MazewallOperationRegistration` auto-proxy |
| B3 | [issue-20261225-021608-410](../internals/backlog/issue-20261225-021608-410-fix-onboarding-contradictions-stale-clang-bpf-and-linux.md) | `MEDIUM` | Rewrite onboarding docs around unified API, purge Clang BPF & Linux 7.0+ Portal myths, add attack-detection table, renumber duplicate `ADR-006` → `ADR-007` |

---

## 4. Authoritative Target Public API Specification (6 Core Workflows)

All module agents changing public signatures in Phase B MUST converge on these exact contracts:

### Workflow 1 — Process Lockdown (`:enforcer`)
```java
var receipt = ProcessLockdown.install(Preset.MAZEWALL, RuntimeProfile.HOTSPOT_JIT);

var esReceipt = ProcessLockdown.builder(Preset.ELASTICSEARCH, RuntimeProfile.HOTSPOT_JIT)
    .blockIoUring()
    .blockMemfd()
    .allowWritesOnlyUnder(Path.of("/var/lib/elasticsearch"), Path.of("/var/log/elasticsearch"))
    .denyTcpBind()
    .install();
```

### Workflow 2 — Contained Worker Domain & Attack Detection (`:enforcer`)
```java
var policy = WorkerPolicyBuilder.allowList(RuntimeProfile.HOTSPOT_JIT)
    .allowJvmClasspath()
    .allowFsRead(Path.of("/srv/templates"))
    .allowTcpConnectPorts(443)
    .build();

try (var runtime = ManagedRuntime.open(Preset.MAZEWALL, RuntimeProfile.HOTSPOT_JIT)) {
    var domain = runtime.prepare(policy, DomainLimits.workers(4).maxInFlight(32));
    var html = domain.call(() -> renderer.render(Path.of("/srv/templates/invoice.hbs")));
} catch (ContainmentViolationException e) {
    // ContainmentViolationDetector.isViolation(e) == true for BOTH KERNEL_OBSERVED and JDK_PERMISSION_DENIAL
    log.error("Blocked attack: evidence={} syscall={} errno={}", e.getEvidence(), e.getSyscall(), e.getErrnoName());
}
```

### Workflow 3 — Confined Subprocess & `SealedProcessSpawner` (`:enforcer`)
```java
var repoSlot = ArgSlot.scopedPath("repo", Path.of("/srv/repos"), false);
var gitStatus = SealedCommandTemplate.builder(Path.of("/usr/bin/git"))
    .arg("-C").arg(repoSlot).args("status", "--porcelain")
    .allowReadOnly(Path.of("/srv/repos"))
    .denyChildProcessFork(true)
    .maxDuration(Duration.ofSeconds(10))
    .build();

try (var spawner = SealedProcessSpawner.builder().register("git-status", gitStatus).open()) {
    ProcessLockdown.install(Preset.MAZEWALL, RuntimeProfile.HOTSPOT_JIT);
    try (var proc = spawner.spawn("git-status", repoSlot.bind(Path.of("/srv/repos/tenant-a")))) {
        var out = proc.captureOutput(Duration.ofSeconds(5));
    }
}
```

### Workflow 4 — Process Portal Isolation (`:portals:runtime`)
```java
var roots = PortalGrantRoots.of(new PortalGrantRoot(new PortalGrantRootId("uploads"), Path.of("/var/uploads")));
var config = PortalRuntimeConfig.builder().loadBaseline().grantRoots(roots).build();

try (var portals = PortalRuntime.builder(config)
        .capacityBudget(new PortalCapacityBudget(4, 512L * 1024 * 1024))
        .restartBudget(new PortalRestartBudget(3, Duration.ofMinutes(1)))
        .open();
     var pdfFd = portals.openReadOnly(new PortalServiceId("pdf-extractor"), new PortalGrantRootId("uploads"), "inv-42.pdf")) {
    var summary = portals.get(PdfExtractor.class).extractText(pdfFd);
}
```

### Workflow 5 — Workload Discovery & Scoped TCP Verification (`:profiler`)
```java
var sbob = ScopedProfiler.capture("place-order-tx", () -> checkoutService.placeOrder(cart));
sbob.assertOnlyTcpTo("127.0.0.1", dbPort).assertMaxActiveSockets(dbPort, 1);

try (var profiler = MazewallProfiler.open(ProfileOptions.builder().captureStacks(true).build())) {
    var result = profiler.profile(() -> Files.readString(Path.of("/srv/config/app.json")));
    result.writeRuntimeProfileYaml(Path.of("build/profiles/config-loader.sbob.yaml"), "config-loader");
    var candidate = result.toPolicy(RuntimeProfile.HOTSPOT_JIT);
}
```

### Workflow 6 — Declarative Spring Boot Operation Containment (`:integrations:spring`)
```java
@Bean
MazewallOperationRegistration parseInvoiceDomain(ManagedRuntime runtime) {
    return MazewallOperationRegistration.forOperation("parse-invoice")
        .beanType(InvoiceService.class)
        .runtime(runtime)
        .policy(WorkerPolicyBuilder.allowList(RuntimeProfile.HOTSPOT_JIT).allowJvmClasspath().build())
        .limits(DomainLimits.workers(4).maxInFlight(32))
        .jdbcTransactionManager("transactionManager")
        .build();
}
```

---

## 5. Six Self-Enforcing Compile-Time & Symbolic Gates (`Agent-Detekt-Build`)

1. **`mazewall.FatalErrorMustPropagate` (`:detekt-rules`, listed in `ForbiddenSuppress`):** Every `catch` matching `java.lang.Error` or `Throwable` must have K2 `catchBody.expressionType?.isNothingType == true` or call `Runtime.halt` on all exits.
2. **2-Hop Transitive `NoBlockingOrNestedSynchronized` & `NoSideEffectInAtomicUpdate`:** Walk 2 intra-module `KaSession` callee hops to flag `@Synchronized` / blocking waits under monitors and outer-scope / `Throwable.addSuppressed` mutations inside CAS retry lambdas.
3. **`PublicApiBinaryAndJavaSafety` (in `PublicApiJavaInterop.kt`):** Ban `public data class` in supported public APIs and ban `@JvmInline value class` inside generic type arguments (`Set<V>`, `List<V>`, `Map<K, V>`) or `@JvmName` methods lacking `@JvmExposeBoxed`.
4. **`PublicVisibilityContractTest` (`tests/repository`, JDK 25 `ClassFile`):** Assert every `ACC_PUBLIC` top-level `.class` across all 15 published JARs is either in `api/<module>.api` + unqualified-exported in `module-info.java`, Kotlin `internal`, or `@MazewallInternal`.
5. **`BpfSymbolicVerifier` 64-Bit `ULONG64` / `INT32` Truncation / Vacuous-Mask Gate:** Reject `ALU_AND 0` and dead conditional branches; require every `ALLOW` path constraining `argLo(i)` on `ULONG64` parameters (`clone`, `mmap`, `unshare`, `fcntl(F_SETFL)`) to constrain `argHi(i)`; assert `(hi << 32) | c` never receives a more permissive verdict than `c` on `INT32` `SYSCALL_DEFINE` parameters.
6. **`LifecycleRetirementFaultHarness` (`test-support`):** Auto-discover $N$ teardown steps on multi-resource owners and assert non-short-circuiting cleanup, `Error` precedence over earlier `IOException`, and retry idempotence without double-close.

---

## 6. Completion Checkpoint & Final Fresh 5-Agent EGM Verification Swarm

Once all 51 issues in `docs/internals/backlog/` are resolved and deleted via `git rm`:
1. Run `./gradlew build kernelCheck consumerCheck verifyGradleReproducibility`, Docker `CONFINED`, `jdeps --multi-release 25` (`0` third-party runtime deps in `:platform` and `:enforcer`; `0` coroutines in `:profiler`), and `./scripts/adkw backlog` (`0` open issues).
2. Run a **fresh 5-agent EGM Goldfish verification swarm** (`egm-design`, `egm-zoom-out`, `egm-inventive-catalyst`, `egm-codebase-details`, `egm-comprehension`) with clean context against `HEAD` to verify zero `CRITICAL`/`HIGH` defects remain and confirm the 15-minute Staff Engineer adoption verdict.
