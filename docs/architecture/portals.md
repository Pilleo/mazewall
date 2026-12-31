---
status: experimental
owner_packages: ["dev.mazewall.portal", "dev.mazewall.portal.wire", "dev.mazewall.portal.spi", "dev.mazewall.portal.worker", "dev.mazewall.portal.codegen", "dev.mazewall.portal.processor", "dev.mazewall.portal.testing"]
last_verified: 2026-12-30
---

# Process Portals (`:portals:*`)

Process Portals isolate untrusted first-party JVM components in separate worker OS processes while
preserving typed Java/Kotlin call ergonomics across an `AF_UNIX` IPC boundary.

## Module Topology

- **`:portals:runtime` (`dev.mazewall:portals-runtime`)** — Five JPMS packages:
  - `dev.mazewall.portal`: public API (`PortalRuntime`, `Portals.isolate`/`IsolatedPortal`/
    `PortalIsolateConfig`, `RawPortal`/`RawPortalHandler`, `PortalBlob`, `Capability.ReadFd`,
    `@PortalCallback`/`PortalCallbackContext`/`PortalCallbackLimits`, `@PortalHandle`/`PortalHandles`,
    `PortalIdempotentTransaction`, `PortalClasspath`, `PortalContainmentPolicy`, `PortalNativeImageSpec`,
    `PortalNativeLibrarySpec`, `PortalTypeAdapter`, `PortalWorkerLogSink`, `PortalDeathEvent`, health/denial types).
  - `dev.mazewall.portal.wire`: unqualified `@MazewallInternal` stub ABI (`PortalWireBroker`,
    `PortalMethod`, `PortalCodec`, `PortalRequestWriter`, `PortalReplyBudget`, `ReplyBudgetProfile`,
    `PortalDeclaredExceptionMapper`, `PortalCallbackScope`/`Wire`/`Dispatcher`/`Outcome`/`Spec`,
    `PortalWorkerCallbackSink`, `PortalHandleProxy`/`StubFactory`/`TableScope`, `WorkerHandleTable`,
    `@PortalGeneratedContract`).
  - `dev.mazewall.portal.spi` (`to :portals:worker, :portals:codegen, :portals:testing`) and
    `dev.mazewall.portal.spi.schema` (`to :portals:worker, :portals:codegen, :portals:processor,
    :portals:testing`): `@MazewallInternal` transport/launch SPI (`PortalChannel`, `PortalIo`,
    `JdkUnixDomainPortalChannel`, `WorkerBundleMaterializer`) plus pure-JDK `BoundaryTypeName`,
    `BoundaryTypes`, `PortalWireSchema`, `RuntimePortalSynthesizer`, and `java.lang.classfile` synthesis.
  - `dev.mazewall.portal.internal` (unexported): `ProcessBroker`, `PortalBrokerTransport`, cgroup v2,
    `PortalIsolatedLauncherMain`, `PortalAuditSession`, `PortalCachePaths`, and broker state machines.
- **`:portals:worker` (`dev.mazewall:portals-worker`)** — Child entrypoints (`PortalWorkerMain`,
  `PortalNativeWorker.run` / `PortalNativeWorker.methodId` / `PortalNativeDispatcher` Path A SPI, plus
  bundled `META-INF/mazewall/native/portal_native_pthread_entry.c`), permanent pre-exec Landlock +
  `TSYNC` Seccomp containment (`PortalWorkerSeccompComposer`), `PortalBrokerWatchdog` (20 ms disconnect
  poll halting via `stopPollerForHalt()` + `Runtime.getRuntime().halt(1)`), `RawPortalWorkerBootstrap`,
  `RuntimePortalWorkerBootstrap` (binding guest `URLClassLoader` as TCCL around construction/dispatch),
  `PortalWorkerLogBridge`, and `PortalDispatcherTable` (`CALLBACK_METHOD_IDS`, 5-arg `handle` with
  `PortalWorkerCallbackSink`, and `WorkerHandleTable` / `HANDLE_RELEASE` dispatch). Guest code never
  loads inside the broker JVM.
- **`:portals:codegen`** — Gradle + KotlinPoet plugin validating service contracts via `BoundaryTypes`,
  computing structural schema fingerprints, and generating host stubs (`PortalHandleStubGenerator`,
  `PortalCallbackCodegenEmitter`), worker dispatchers, manifests, and digest-addressed
  `portalWorkerBundle` ZIPs with wire/fingerprint parity for `@PortalHandle` and `@PortalCallback`
  (`PortalOperationGenerator` excludes handle/callback methods; Path A `PortalNativeModelAdapter`
  rejects both fail-closed). Does not support `PortalTypeAdapter` (use `Portals.isolate` instead).
- **`:portals:processor` (`dev.mazewall:portals-processor`)** — Pure-Java zero-dep build-agnostic JSR-269
  annotation processor for Maven, Gradle, Bazel, and `javac`: `@PortalContract` / `PortalContractProcessor`
  validates contracts (including `default` methods, all 8 nullable annotations, `@PortalHandle` via
  `PortalHandleContractValidator`, and `@PortalCallback` via `PortalCallbackValidator` with cross-feature
  rejection parity), while `@PortalNativeEntrypoint` / `PortalNativeEntrypointProcessor` emits
  zero-reflection Path A `PortalNativeDispatcher` + `main(String[])` entrypoints via shared
  `JavaModelContractAnalyzer` and `PortalNativeDispatcherEmitter` (rejecting handles/callbacks fail-closed).
- **`:portals:testing` (`dev.mazewall:portals-testing`)** — Test-only in-memory loopback harness
  (`PortalLoopbackHarness`, `PortalLoopbackOptions`, `PortalLoopbackFault`) running real
  runtime-synthesized stubs, `PortalCodec`, `PortalReplyBudget`, `PortalDeclaredExceptionMapper`,
  `PortalProtocolViolationContext`, `@PortalCallback` wire exchanges + `PortalCallbackScope`,
  `@PortalHandle` sessions (`activeHandleCount`, `maxHandlesPerWorker`), `Capability.ReadFd`, and
  `PortalBlob` over an in-memory frame queue to an isolated child `URLClassLoader` (zero OS process
  startup; never depended upon by `:portals:runtime` or exposed as a `PortalContainmentPolicy`).

## Worker Launch, Containment & Transport

### Containment Policies (`PortalContainmentPolicy`)

- **`LinuxKernelStrict`** (default, `osContainmentActive = true`): fail-closed Linux 5.13+ (Landlock
  ABI v1+) pre-exec Landlock (`flags = 0`, `ProcAccess.NONE`) + post-boot `TSYNC` Seccomp.
- **`LinuxContainerSeccompOnly`** (`osContainmentActive = true`): retains Linux FFM `PortalChannel`,
  `SO_PEERCRED`, and `TSYNC` Seccomp while passing `--seccomp-only` to skip Landlock rules for
  restricted container kernels. Rejects Landlock-dependent features (`PortalNativeImageSpec`,
  `PortalNativeLibrarySpec`, `PortalDenialObservation`, `PortalScratchPolicy.EphemeralDir`,
  `PortalLaunchProfile.isolated`, `PortalSealedSpawner`).
- **`CrossPlatformDevOnly`** (`osContainmentActive = false`): opt-in local development mode wired
  end-to-end across `PortalRuntimeConfig`, `PortalIsolateConfig`, `RawPortal`, and `ProcessBroker`
  via sealed `PortalBrokerTransport.JdkUnixDev` + `JdkUnixDomainPortalChannel` (`Selector`-backed
  deadlines, `--dev-uncontained-socket` in a `0700` temp dir, zero Linux FFM syscalls). Canonicalizes
  symlinked cache/classpath/snapshot paths (`toRealPath()`) and tolerates `0775` owner ancestors for
  macOS (`/var -> /private/var`), Nix, Bazel, and Ubuntu UPG dev checkouts. Provides process/heap
  separation ONLY (no Seccomp, Landlock, or cgroups) and fails closed on kernel-only features
  (validating policy before cgroup-root availability). Re-asserted at both broker `start()` and worker
  `main()`; hard-refused with `PortalIsolationException` when `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`.

### Direct Pre-Exec Launch & Permanent Baseline

1. Broker verifies archive SHA-256 and extracted `lib/*.jar` entries in one pass
   (`VerifiedBundleReceipt` bracketing read with `(st_dev, st_ino)` under `NOFOLLOW_LINKS`).
2. `PortalLaunchProfile()` defaults to `PortalLaunchProfile.strict()` (empty child environment,
   strict startup descriptors; supports validated `-D` flags via `strict(..., jvmArgs)` /
   `withJvmArgs(...)`; opt into ambient env via `inheritedEnvironment()`). `PortalWorkerModulePath`
   places the 5 trusted named runtime modules (`dev.mazewall.platform`, `dev.mazewall.enforcer`,
   `dev.mazewall.portal.runtime`, `dev.mazewall.portal.worker`, `kotlin.stdlib`) on `--module-path`
   (`--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer`) and optional allowlisted
   non-network JDK modules (`PortalIsolateConfig.additionalJdkModules`, 8-module closed allowlist;
   caller raw `--add-modules` remains rejected) via broker-owned `--add-modules`, while guest/bundle
   JARs travel via `--guest-classpath` for post-Seccomp `URLClassLoader` loading.
3. Broker spawns `PortalWorkerMain` via `PreExecLandlockLauncher` (`-XX:-UsePerfData`,
   `-XX:-UseContainerSupport`, `-XX:+DisableAttachMechanism`, `-XX:-EnableDynamicAgentLoading`,
   `-XX:ActiveProcessorCount=<N>`, `--pre-exec-landlock`, `--landlock-canary`, plus
   `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` on ABI v7+ when `PortalDenialObservation` is active),
   attaches optional delegated cgroup v2 limits, and lowers `RLIMIT_NOFILE`.
4. Broker verifies `SO_PEERCRED`, broker-observed `/proc/<pid>/fd` inventory (when
   `requiresStrictDescriptors` is true), cgroup membership, and worker-side `getrlimit` before
   sending session/PID authorization.
5. `PortalWorkerMain` proves pre-exec Landlock via kernel probes (`PR_GET_NO_NEW_PRIVS == 1`, `EACCES`
   on `/`, `/proc/self/status`, `/proc/self/comm`, and canary), locks `PR_SET_DUMPABLE = 0`
   (verified via `PR_GET_DUMPABLE == 0`), installs `PortalWorkerSeccompComposer` via
   `SECCOMP_FILTER_FLAG_TSYNC` (with optional `SECCOMP_FILTER_FLAG_LOG` via
   `SeccompInstallMode.ProcessWideTsyncWithLog`, never `NEW_LISTENER`; `selfPid`-only `kill`/`tgkill`,
   `EPERM` on `tkill`/`pidfd_send_signal`/`rt_sigqueueinfo`/`rt_tgsigqueueinfo`, `SENDMSG`,
   `VMSPLICE`/`SPLICE`/`TEE`, `fork`/`vfork`/non-thread `clone`, FS mutation, network, and `ptrace`),
   starts `PortalBrokerWatchdog`, freezes `PortalDispatcherTable`, and emits a verified `READY` frame.
6. Optional `PortalSealedSpawner` opens an unprivileged `-Xint` FD-3 `SOCK_SEQPACKET` helper before
   host `ProcessLockdown.install(...)` to replenish workers post-lockdown. Optional root daemon
   `PortalIsolatedLauncherService` isolates workers into reserved UID/GID pairs and PID/IPC/net/mount
   namespaces (`unshare`, post-exec Landlock ABI v8+ `TSYNC`, identical `PortalWorkerSeccompComposer`).

### Hot-Path IPC (`portal-codec-3`, `PortalIo` & Multiplexing)

- **Coalesced framing & binary scalars:** 0-FD frames (including all worker replies, since `SENDMSG`
  is `EPERM` on workers) coalesce the 24-byte header + payload into one `writev(2)` call. Broker
  frames carrying descriptors coalesce header + payload + batched `SCM_RIGHTS` (`<= 8` FDs) into one
  `sendmsg(2)`. `UUID` (16 B), `Instant` (12 B), and `Enum` (alphabetical varint ordinal) encode
  compactly.
- **Zero-allocation `PortalIo` staging & 1-read buffered replies:** Each `PortalIo` lazily allocates
  one `NativeArena.ofShared()` (closed strictly inside `PortalChannel.retire()` AFTER setting
  `socketRetired = true` under canonical lock order `sendLock -> receiveLock -> socketPollLock`)
  holding the write header, 2-slot `iovec`, 64 KiB write staging buffer (`sendLock`), 64 KiB read
  staging buffer (`receiveLock`), and three `PollFdSegment`s (`writePollFd`, `readPollFd`,
  `disconnectPollFd`). Payloads `> 64 KiB` fall back to a temporary confined arena.
  `SubprocessEpollPoller` reuses a poller-owned `EpollEventSegment` under `epollLock`, and
  `NonblockingUnixStream.awaitReady` reuses the channel-owned `PollFdSegment`.
- **Buffered-read `SCM_RIGHTS` invariant:** Broker reply reads (`receiveReply` and
  `receiveReplyOrCallbackYield`, where `fdLimit == 0` and workers can never send `SCM_RIGHTS`) read
  through a 64 KiB `BufferedReaderState` under `receiveLock` so coalesced `writev` replies finish in
  1 `read(2)` syscall instead of 2. `receive(...)` and `receiveControl(...)` NEVER buffer read-ahead
  (even when `capabilityLimit == 0`, e.g., before `receiveDescriptor`) because Linux `AF_UNIX`
  `SOCK_STREAM` `read(2)` does not stop before a queued `SCM_RIGHTS` skb and silently closes its
  descriptors when `msg_control == NULL`; buffered-to-unbuffered transitions drain any already-buffered
  0-FD bytes cleanly before invoking `recvmsg(2)`.
- **Multiplexing (`PortalWorkerProfile.maxConcurrencyPerWorker`):** Default `1` uses the synchronous
  path; `> 1` splits `sendLock` / `receiveLock` via `ProcessBrokerMultiplexer` +
  `ProcessBrokerMuxCallbacks` and non-blocking bounded on-demand daemon platform-thread dispatch
  (`BoundedPlatformDispatcher` per ADR-003: `<= maxConcurrency` active threads + `<= maxConcurrency`
  queued, fail-closed on overflow, zero `CallbackReply` reader deadlock) correlating concurrent RPCs
  and `@PortalCallback` hops by `(requestId, callbackSeq)` (forbidden with `STATEFUL_SINGLETON`,
  non-`Reuse`, or elastic pools).

### Opt-In Typed Host Callbacks (`@PortalCallback`)

- **Public API & placement:** `@PortalCallback` marks a `public` top-level or `static` nested,
  non-generic, non-`sealed`, non-`AutoCloseable`, non-`@PortalHandle` interface (`1..64` abstract
  non-generic non-`suspend` methods; params `Kind.Value`, return `Kind.Value`/`Unit`). Allowed ONLY
  as direct non-null outer parameters (`1..8` per method; rejected in returns, DTOs, collections,
  `Optional`, `sealed`, nullable, nested callbacks, `@PortalHandle` methods, or `nativeImage != null`;
  zero-diff fingerprint for non-callback contracts). Non-callback methods pass `callbackSpec = null`
  (`maxCallbackHops = 0`) and `callbackSink = null`; unsolicited `CallbackYield` -> `PROTOCOL_VIOLATION`.
- **Confused-deputy, reentrancy & monotonic deadlines:** `PortalCallbackContext`
  (`isInsideWorkerCallback()`, `currentCallbackDepth()`) delegates to `PortalCallbackScope`
  (`ScopedValue`). Every call enforces: (1) unconditional acyclic group rejection (`NOT_STARTED`);
  (2) dual-consent `PortalCallbackLimits.maxCallbackDepth` (default `1` blocks ALL cross-portal
  calls; `2..8` requires outer & target consent); and (3) monotonic outer deadline clamp
  (`min(ambient, callTimeoutMs)` in `Portals`, `PortalRuntime`, `PortalLoopbackHarness`).
  `PortalSuspendBridge.submit` captures and rebinds `PortalCallbackScope`, `PortalCallDeadline`,
  and `PortalTenantContext` across its virtual-thread boundary.
- **Per-hop budget, wire framing & zero-secret `HOST_ABORT`:** `CallbackYield` (`[callbackSeq]
  [slotIndex][methodIndex][args...]`) and `CallbackReply` (`[callbackSeq][status][body]`) enforce
  `fdCount == 0`, strict `callbackSeq == hop`, `PortalCallbackLimits` (optional key-prefixed suffix
  in `PortalParentAuthorization`), and `PortalKind.Error <= 64 KiB`. Host `executeCallbackYield`
  binds per-hop `PortalReplyBudget.Meter` during untrusted decode + `requireExhausted()` and
  **retires the `Reservation` BEFORE invoking user code** (zero O(N) accumulation or reader starvation).
  `STATUS_DECLARED_ERROR` strips ISO control chars `<= 256` chars (no stack); undeclared exceptions
  and response overflow send 0-byte `STATUS_HOST_ABORT` (honest worker survives; outbound `PortalBlob`
  closes `masterFd`; forged `Response` in `AwaitingCallbackAbortAck` -> `PROTOCOL_VIOLATION` + kill
  with host exception suppressed). `PortalWorkerCallbackSession.closeIfIdle()` invalidates escaped proxies.

### Stateful Remote Handles (`@PortalHandle`) & `PortalIdempotentTransaction`

- **Contract & synthesis:** `@PortalHandle` marks a `public` non-generic, non-`sealed` `AutoCloseable`
  interface (`1..64` business methods; `close()` maps to internal `HANDLE_RELEASE`). Allowed ONLY as
  direct non-null root return (`Kind.HandleT`); rejected in params/DTOs/nullables/sub-handles, on
  methods with `@PortalCallback`, and with `nativeImage` or `OneShot`. Zero-diff stateless fingerprint;
  `RuntimeHandleClassGenerator` and `:portals:codegen`'s `PortalHandleStubGenerator` emit matching
  handle stubs (`PortalHandleProxy`, routed via `ScopedWireBroker`) and worker dispatchers.
- **Pinning & H-1..H-5:** Workers return positive 4-byte `slotId > 0`; broker binds `(workerEpoch, slotId)`
  in `BrokerHandleRegistry` (`PortalHandles.isLive`/`workerEpoch`/`onDeath`), killing workers with
  `PROTOCOL_VIOLATION` on zero/duplicate/overflow (`maxHandlesPerWorker`, default `1,024`).
  `WorkerHandleTable` validates `handleTypeId`, closes outside locks (including capacity exhaustion),
  never reuses slots; `liveHandles` removes a slot strictly after `HANDLE_RELEASE` returns (before
  `ReleaseWorker`). Callback-thread `close()` enqueues on a coalesced deferred drainer (H-1), cancelled
  by `retireAllEpochs` on shutdown (H-3). Pinned slots never recycle/scale-in/tenant-evict (deferred
  `MaxCalls`/`MaxUptime` fires on unpin); `@PortalGrantFrom` is verified on handle methods in `Portals`
  and `PortalRuntime` (H-4/H-5); GC `Cleaner` warns and reclaims leaked handles.
- **`PortalIdempotentTransaction`:** Opt-in retry coordinator (Kotlin + Java `Supplier`/`Function`,
  `maxRetries` `0..16`, single non-resetting monotonic `totalDeadline`, guaranteed per-attempt `close()`,
  `retryOnUnknownCompletion = false`). Retries `PortalStateLostException`, transient startup failures,
  and typed `retryableNotStarted`; never retries `COMPLETED`, remote/malformed/timeout/budget/tenant/
  grant/closed-handle failures, or `Error`.

### One-Way `Capability.ReadFd` & Dual-Mode `PortalBlob`

- **`Capability.ReadFd`:** Broker resolves `openReadOnly` under immutable `grantRoots` via `openat2` +
  `RESOLVE_BENEATH` (regular files only) and transfers descriptors one-way via `SCM_RIGHTS`. Workers
  never pass FDs back. Workers read via `sizeBytes()`, `asInputStream()`, `asSeekableByteChannel()`
  (`pread64`), or read-only `mmap` `asReadOnlyByteBuffer()`.
- **Inbound & outbound `PortalBlob` (`Kind.Blob`):** `Kind.Blob` is supported as both a direct
  non-null inbound parameter and a direct non-null outbound return (nested blobs inside DTOs,
  collections, maps, or `Optional` remain rejected; `OUTBOUND_BLOB` hashes into schema fingerprints).
  - *Inbound (`BigBuffer`):* 1-byte wire mode tag (`0` = `BLOB_MODE_INLINE` inside `writev` when
    `<= 256 KiB` or `auxBudget == 0`; `1` = `BLOB_MODE_MEMFD` sealed `memfd` verified via
    `F_GET_SEALS` + `fstat`, materialized lazily on `LinuxFfm` dispatch so `PortalBlob.fromBytes`
    never calls Linux FFM under `--illegal-native-access=deny`; `2` = `BLOB_MODE_DEV_FILE` broker-owned
    `0600` temp file strictly inside `CrossPlatformDevOnly` for `> 256 KiB` / `> 8 MiB` parity,
    cleaned up deterministically in `finally`). Mandatory `Kind.Blob` slots reserve auxiliary FDs
    before opportunistic `> 64 KiB` `@PortalInputSnapshotAdapter` upgrades (`total FDs <= 8`).
  - *Outbound (`PortalWireBroker.invokeOutboundBlob`):* On `LinuxFfm`, the broker mints a writable
    sealable `memfd`, sends a dup inbound (`total FDs <= 8`), receives the 8-byte `bytesWritten`
    reply (`fdCount == 0`), applies `F_SEAL_WRITE` before reading/mapping any byte (`EBUSY` retires
    the worker with `PortalMalformedPayloadException`), and verifies post-seal `fstat.size == bytesWritten`.
    Under `CrossPlatformDevOnly`, `invokeOutboundBlob` transfers `<= 256 KiB` inline (`BLOB_MODE_INLINE`)
    and `> 256 KiB` (up to `maxBulkOutputBytes`, including `> 8 MiB`) via `0600` temp files inside the
    active `CrossPlatformDevEndpoint` directory (`BLOB_MODE_DEV_FILE`), atomically moved to a
    caller-owned `OwnedTempFile` and deleted on `close()`. `memfd` pages charge against cgroup `memory.max`.

## Receiver-Side Trust Contract

Treat every reply byte, frame length, enum ordinal, and remote error from a worker as **untrusted**:

| Property | Broker Host Responsibility |
|---|---|
| Transport correlation | Match request ID, method ID, and kind; worker replies must declare `fdCount == 0`. |
| Canonical decode | Require `0`/`1` booleans, varint sealed tags (`0..N-1`), strict UTF-8, unique map/set keys. |
| Schema & bounds | Check fingerprint, `requireExhausted()`, and bounds before DTO init; fail -> retire worker. |
| Business authorization | Re-validate decoded values on host; a `STATELESS` pool is one confidentiality domain. |

- **Accepted boundary types (`BoundaryTypes`):**
  - `Kind.Value`: primitives, `String`, primitive arrays (`byte[]`/`int[]`/`long[]`/`float[]`/`double[]`),
    `UUID`, `java.time.*` (`Instant`, `LocalDate`, `LocalTime`, `LocalDateTime`, `OffsetDateTime`,
    `ZonedDateTime`, `Duration`, `Period`), `URI`, `BigDecimal`, bounded `BigInteger` (`<= 4,096 B`),
    enums, `List`/`Set`/`Optional`/`Map` (scalar or enum keys), validated records/POJOs with nullable
    components (`NullableT`), empty `data object`s, closed `sealed` hierarchies, and `Kind.AdaptedT`
    (`PortalTypeAdapter` in `Portals.isolate`).
  - `Kind.Parameter`: `Kind.Value` plus `Capability.ReadFd`, direct non-null `PortalBlob`,
    `@PortalInputSnapshotAdapter` `InputStream`, or direct non-null `@PortalCallback` (`Kind.CallbackT`).
  - `Kind.Result`: `Kind.Value` plus `Unit`, direct non-null `PortalBlob`, and direct non-null
    `@PortalHandle` (`Kind.HandleT`).
  - Rejected: `non-sealed` subtypes, nullable generic type arguments, `java.io.Serializable`, nested
    resources/blobs inside DTOs or collections, and unannotated streams.

## Memory Model and Aggregate Capacity

`PortalRuntime.open(config, options)` and `PortalIsolateConfig.options` (`PortalRuntimeOptions`:
`restartBudget`, `submissionLimits`, `capacityBudget`, `observation`, `replyGroupBytes`,
`replyRuntimeBytes`, `logSink`) bound both worker and host memory:

- **Worker limits (`PortalWorkerProfile`):** `maxHeapBytes` (independent of cgroups when
  `memoryMaxBytes == null`), `memoryMaxBytes` (requires `maxHeapBytes` + `>= 32 MiB` headroom),
  `cpuLimit`, `maxTasks`, and `PortalWorkerResourceLimits` (`maxOpenFiles`, `blockIo`). Missing
  cgroup delegation fails startup closed.
- **Host reply accounting (`ReplyBudgetProfile`):** Post-header, before reading reply bytes, the
  broker reserves capacity against `replyGroupBytes` (**256 MiB** default) and `replyRuntimeBytes`
  (**512 MiB** default) using an exhaustive `ReplyBudgetProfile` supplied by synthesized/generated
  stubs (`UNKNOWN_COMPLETION` on reply-wait exhaustion; `NOT_STARTED` pre-dispatch):
  - `RAW` (`RawPortal`, raw bytes): `1× payloadLen` total (`1×` decode).
  - `FLAT_SCALAR` (primitives, `Unit`, `byte[]` / primitive arrays, `UUID`, `Instant`, enums, empty
    objects): `2× payloadLen + 4 KiB` total (`1× + 4 KiB` decode — an 8 MiB `byte[]` reserves
    `~16 MiB` instead of `96.25 MiB`).
  - `STRUCTURED` (DTOs, `String`, `BigDecimal`/`BigInteger`, collections, maps, sealed hierarchies,
    adapted types): `12× payloadLen + 256 KiB` total (`4×` wire + `8× + 256 KiB` decode).
  - Default schema bounds: `8 MiB` payloads, `16,384` collection elements, `32` nesting depth, and
    `4,096` decimal bytes with quadratic cost metering. Reply-budget exhaustion surfaces actual
    payload/required bytes plus `replyGroupBytes` / `replyRuntimeBytes` limits and recycles a live
    worker without logging a crash warning or consuming crash restart budget.

## Entrypoints: `Portals.isolate`, `RawPortal`, Native Workers & Leyden AOT

- **Zero-plugin `Portals.isolate`:** Compiles pure-JDK schemas (`RuntimeSchemaCompiler` + Class-File
  nullability) and synthesizes zero-reflection stubs/dispatchers via `java.lang.classfile` (hidden
  classes same-module; isolated child `ClassLoader` cross-module; zero `--add-opens`/`Unsafe`).
  Supports `suspend fun` (`PortalSuspendBridge`, zero `kotlinx-coroutines`), allow-listed declared
  exceptions (`declaredIndex`), `STATEFUL_SINGLETON` + `resetStatefulGroup()`, `openReadOnly(Path)`,
  `PortalRuntimeOptions`, and `PortalTypeAdapter` (`--runtime-type-adapter`, `fromWire` metered in reply budget).
- **Zero-plumbing `PortalClasspath` & `PortalCachePaths`:** Unifies default cache resolution across
  `PortalRuntimeConfig`, `PortalClasspath`, and `PortalNativeLibraryBundle`. Pre-Landlock, packs
  exploded Gradle/Maven/IntelliJ outputs, locates `implementationClassName` via filesystem/ZIP probes
  (zero host classloading/`<clinit>`), applies fail-closed `guestJarAllowlist` + `META-INF/mazewall/worker-deps.txt`
  filtering to regular and Spring Boot (`BOOT-INF/{classes,lib}/`, 512 MiB cap, duplicate-entry check)
  classpaths into content-addressed `0400` `VerifiedWorkerCache` snapshots (`0700` non-UPG dirs, atomic
  `createLink`, `(st_dev, st_ino)` pins). Shadow/Shade uber-JARs (including trusted `module-info.class`
  + foreign packages) fail fast with artifact-exclusion remediation.
- **Codegen-free `RawPortal`:** `(toolId, ByteArray, List<Capability.ReadFd>) -> ByteArray` over
  `--raw-classpath` (`RawPortalClasspathValidation`: ZIP magic, symlink-free paths, ACL-clean write
  checks) with `warmUp()`, `health()`, `diagnostics()`, and timeout `invoke(...)`.
- **Ephemeral scratch (`PortalScratchPolicy.EphemeralDir`):** Default `Disabled` denies FS writes.
  `EphemeralDir` creates a broker-owned `0700` dir as sole Landlock `readWritePaths` target
  (`-Djava.io.tmpdir=<dir>`), allowing only the 14 temp-file syscalls (`TRUNCATE`, `FTRUNCATE`,
  `RENAME*`, `UNLINK*`, `MKDIR*`, `RMDIR`, `CREAT`, `UTIME*`, `UTIMENSAT`), cleaned via iterative
  `NoFollowTreeDelete` (`SecureDirectoryStream`, 64-FD cap, `renameat` hoisting, `0700` restoration).
- **Native backends (Path A & Path B):**
  - *Path A (`PortalNativeImageSpec`, `PortalNativeWorker` & `@PortalNativeEntrypoint`):* 2-arg
    `Portals.isolate(contract, config)` launches an attested static GraalVM 25 ELF (`UserPrivateGroupTrust`
    `0775` alignment, `PortalNativeImageElfCheck` `PT_DYNAMIC`/`PT_INTERP`/baseline + opt-in
    `allowedDependencies`) over FD-3 `AF_UNIX` with `ProcAccess.NONE` pre-exec Landlock and W^X `TSYNC`
    Seccomp (`allowMmapExec = false`). `fromDigestFile(binaryPath[, digestFile])` (`<= 4 KiB`, strict
    basename match) + `toBuilder()`. `@PortalNativeEntrypoint` emits zero-reflection dispatchers (static
    enum switches, compile-time `*_METHOD_ID`/`SCHEMA_FINGERPRINT`, deferred DTOs, `PortalAuxiliaryCodec`,
    `PortalDeclaredExceptionMapper`). Broker passes `--expected-schema-fingerprint`; 3-arg `PortalNativeWorker.run`
    fails closed on drift and rejects `typeAdapters`, `@PortalHandle`, `@PortalCallback`, `isolatePerCall`.
  - *Path B (`PortalNativeLibrarySpec`):* Hardened HotSpot `.so` bundle (copy-first -> seal `0500` `.so`/
    `0400` non-open JPMS adapter JARs + `additionalAdapterModules` -> verify SHA-256 + ELF64 `DT_NEEDED` +
    Multi-Release `module-info.class`; `LANDLOCK_ACCESS_FS_EXECUTE` on `0500` dir only; broker-owned
    `LD_LIBRARY_PATH` after stripping injection vars; `--enable-native-access` scoped to adapters). With
    `EphemeralDir`, enforces `fstatvfs(2)` `ST_NOEXEC` (removing scratch dir on failure).
- **JDK 25 Leyden Tier A (`-XX:AOTCache`):** `PortalAotCacheAttestation` pins `0400` `worker.aot` +
  `.attest` sidecars (`nlink == 1`, `(bundleSha256, javaVmVersion, dev, ino)`, `PathPin.Pinned` `fstat(2)`).

## Resilience, Observability & Deferred Internal Surface

- **Recycle, elasticity & restart budgets:** `PortalRecyclePolicy` (`Reuse`, `OneShot`, `MaxCalls`,
  `MaxUptime`, `TenantLease` via `PortalTenantContext` Java/Kotlin overloads) retires workers cleanly
  (`SlotRetirementReason.SHUTDOWN`) without consuming crash `PortalRestartBudget`. Optional
  `standbyWorkers` replenish asynchronously; `PortalElasticScaler` scales `minWorkers..workers`
  (including scale-to-zero). `RestartBudgetWindow` provides exponential backoff + jitter, `HalfOpen`
  single-probe recovery, separate `maxBootRestarts` vs `maxCallRestarts`, and LRU-capped (`1,024`)
  per-tenant circuit isolation.
- **Quarantine, crash reports, logs & telemetry:** `PortalProtocolViolation.report(...)` runs inside
  a broker-owned `ScopedValue` frame across reply validation, `invokeReconstructed`, and
  `@PortalCallback` decode/execution strictly before `ReleaseWorker` -> `PROTOCOL_VIOLATION`.
  `SlotDestroyer` (`process.onExit` -> `onProcessExited`) samples cgroup stats, exit/signal, and
  output before `deathNotified` CAS so `PortalWorkerCrashReport` populates `PortalDeathEvent`
  (`workerEpoch`) via `registerDeathListener`. `PortalWorkerOutput` keeps a bounded 64-line head+tail
  view (pinning 32 lines from `# A fatal error` headers) and strips startup markers before
  `PortalWorkerLogSink` drains rate-limited (`64` lines/s, `64 KiB`/s) JSON logs (`PortalWorkerLogBridge`).
  Timeouts throw `PortalTimeoutException(UNKNOWN_COMPLETION)`; startup failures hoist diagnostics in
  `PortalWorkerStartupException`; `PortalWorkerFailureEncoder` marshals containment-triggered
  `ExceptionInInitializerError` (`IOException`/`SecurityException` causes) as `COMPLETED` failures
  while VM `Error`s stay fatal. `PortalDenialObservation` streams Landlock/Seccomp audit denials;
  optional `requires static jdk.jfr` emits `WorkerSpawn`, `WorkerRetire`, and `Rpc` events.
- **Deferred internal building blocks:** `pipe2` helpers remain `@MazewallInternal`.
