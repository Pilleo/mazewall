# Process Portals Comparative Review: Google SAPI, Peers, and EGM Reality Audit

* **Scope:** `:portals:*` audited on `feat/portals-v3-phase3-demo-maven-observability` (PR #902; read-only audit). Paths introduced on that branch (`demos/portal-document-parser/*`, `tests/consumers/portal-maven/*`) are referenced in backticks rather than relative links until merged.
* **Date:** 2026-12-26
* **Method:** Codebase reality audit paired with external comparative research across Google SAPI/Sandbox2, browser/OS IPC (Chromium Mojo, Mozilla IPDL, RLBox, Android Binder, Fuchsia FIDL), and systems/application IPC (HashiCorp `go-plugin`, Erlang/OTP, FreeBSD Capsicum/`libcasper`, OpenBSD `privsep`/`imsg`, Rust IPC/WIT, JVM packaging), followed by EGM cross-examination against [AGENTS.md](../../AGENTS.md) security invariants.

---

## 1. Executive Critique: What Blocks Adoption Today

Before borrowing external IPC abstractions, `:portals:*` has five verified gaps on `feat/portals-v3-phase3-demo-maven-observability`. Public surface [portals/runtime/api/runtime.api](../../portals/runtime/api/runtime.api) is already **1,259 lines** on that branch (`1,238` lines on `master`); adding new concepts while leaving existing config ceremony, doc-vs-code drift, and an unenforced disk quota in place will make adoption worse.

### 1.1 Java Config Ceremony and Unwired "Island" Features

* **Positional-argument wall in Java:** Isolating a single method (`DocumentParser.parseImage(PortalBlob)`) in `demos/portal-document-parser/src/main/java/demo/portal/parser/DocumentParserServer.java:70-86` requires:
  * `new PortalRuntimeLimits(2, 16, 2_000L, 30_000L, 5_000L, 256 * 1024, 256 * 1024, 8).withRecyclePolicy(...).withStandbyWorkers(1)` — 8 positional primitives ([PortalRuntimeLimits.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/PortalRuntimeLimits.kt):35-44), with fluent `.with*` methods only for Wave 4 fields.
  * `new PortalIsolateConfig(workerClasspath, new PortalWorkerProfile(64L * 1024 * 1024, null, null), PortalLaunchProfile.strict(), PortalGrantRoots.empty(), limits, options, null, new PortalScratchPolicy.EphemeralDir(8L * 1024 * 1024))` — no builders on `PortalIsolateConfig`, `PortalWorkerProfile`, or `PortalRuntimeOptions`, forcing callers to pass raw `null`s to reach arg #8 (`scratch`, [PortalIsolateConfig.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/PortalIsolateConfig.kt):15-24).
* **Untyped timeout failures:** `DocumentParserServer.java:197-212` walks 16 cause levels matching strings (`simpleName.contains("timeout") || msg.contains("timed out")`) to return HTTP 504 because `PortalCallException` ([PortalCallException.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/PortalCallException.kt):14-35) exposes only `evidence` and `workerCrash`, with no `PortalTimeoutException` or failure-reason enum.
* **Documented features unwired from `Portals.isolate` and contract schemas:** [docs/guides/portal-service-isolation.md](../guides/portal-service-isolation.md):37-65 describes the following as user-facing, but source inspection shows they are disconnected from real entrypoints:
  * `PortalContainmentPolicy.CrossPlatformDevOnly` and `JdkUnixDomainPortalChannel` are never accepted by `PortalIsolateConfig`, `PortalRuntimeConfig`, `PortalLaunchProfile`, `RawPortal.Builder`, or `ProcessBroker` (exercised only in `PortalContainmentPolicyTest.kt`). macOS/Windows developers cannot opt in.
  * [BoundaryTypes.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/schema/BoundaryTypes.kt):451,509 rejects outbound `PortalBlob` (`"PortalBlob is supported only as a direct inbound parameter"`). `callWithOutboundMemfd` and `callWithOutboundPipe` ([PortalOutboundBulkSupport.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalOutboundBulkSupport.kt):54,136) are `internal` test-only helpers.
  * `@PortalHandle`, `PortalHandles.createProxy`, and `PortalCallbacks` are absent from [BoundaryTypes.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/schema/BoundaryTypes.kt), [RuntimeSchemaCompiler.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/schema/RuntimeSchemaCompiler.kt), and `:portals:codegen` (tests hand-wire dynamic proxies).
  * `PortalTypeAdapter` is supported by `RuntimeSchemaCompiler.compile(service, typeAdapters)` ([RuntimeSchemaCompiler.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/schema/RuntimeSchemaCompiler.kt):51), but `Portals.isolate` ([Portals.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/Portals.kt):87) passes `emptyList()` and `PortalIsolateConfig` has no `typeAdapters` field. `Portals.isolate` also hardcodes `STATELESS` ([Portals.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/Portals.kt):117) and rejects `PortalLaunchProfile.isolated(...)` and scoped `PortalGrantRoots` ([PortalIsolateConfig.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/PortalIsolateConfig.kt):27-32).
  * [PortalNativeWorkerMain.kt](../../portals/worker/src/main/kotlin/dev/mazewall/portal/worker/PortalNativeWorkerMain.kt) is not wired into [ProcessBroker.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/ProcessBroker.kt) or `Portals.isolate`; the benchmark entry ([docs/guides/portal-service-isolation.md](../guides/portal-service-isolation.md):813) sends raw `PortalMethod.Echo` over `PortalChannel`, bypassing broker and stubs.

### 1.2 Manual Worker Classpath Choreography and Packaging Friction

* Both `demos/portal-document-parser/build.gradle.kts:25-85` (55 lines of custom `worker` sourceSet, `workerJar`, `portalWorkerClasspath`, `CommandLineArgumentProvider` -> `-Ddemo.portal.workerClasspath`) and `tests/consumers/portal-maven/src/main/java/consumer/portal/PortalMavenConsumer.java:20-31` (`-Dportal.maven.workerClasspath`) force callers to manually package a separate worker JAR, pass `List<Path>` at runtime, and add `--enable-native-access=ALL-UNNAMED` to the host JVM.
* `Portals.resolveClasspaths` ([Portals.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/Portals.kt):183-299) finds only the 5 trusted Mazewall runtime JARs when they sit as individual, non-symlinked, regular `.jar` files with real `module-info.class` descriptors (`!descriptor.isAutomatic`) on `jdk.module.path`/`java.class.path`. It does not discover guest implementation JARs or transitive dependencies.
* [RawPortalClasspathValidation.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/RawPortalClasspathValidation.kt):41-55 rejects exploded class directories (IDE runs, `mvn test`), symlinked ancestor chains (Bazel runfiles, Nix store, symlinked container mounts), and nested fat-JARs (Spring Boot `BOOT-INF/lib/*.jar`, Shadow/Shade uber-JARs). `Portals.codeSourcePathOrNull` returns `null` on `jar:nested:` URIs.

### 1.3 Unmodified Third-Party Java and Native (`JNI`/`FFM`) Libraries Are Locked Out

* [PortalWorkerLaunchSecurity.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/PortalWorkerLaunchSecurity.kt):15-92 unconditionally bans `--enable-native-access`, `--illegal-native-access`, `-Djava.library.path=`, `-Dsun.boot.library.path=`, and `LD_LIBRARY_PATH`. [PortalPreExecLauncher.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalPreExecLauncher.kt):122 forbids `ALL-UNNAMED`, and `PortalWorkerModulePath` grants `--enable-native-access` only to `dev.mazewall.platform,dev.mazewall.enforcer` while guest JARs load in an unnamed `URLClassLoader` ([RuntimePortalWorkerBootstrap.kt](../../portals/worker/src/main/kotlin/dev/mazewall/portal/worker/RuntimePortalWorkerBootstrap.kt):107).
* Self-extracting JNI libraries (SQLite-JDBC, Zstd-JNI, RocksDB, Snappy, Netty native, JNA, Tesseract/FFmpeg wrappers) unpack a `.so` into `java.io.tmpdir` and call `System.load()`. That fails because `SubprocessLandlockComposer.addReadWriteGrants` ([SubprocessLandlockComposer.kt](../../enforcer/src/main/kotlin/dev/mazewall/landlock/SubprocessLandlockComposer.kt):444-462) omits `LANDLOCK_ACCESS_FS_EXECUTE` on `readWritePaths` (`EphemeralDir`), and no API exists to allowlist immutable read-only+execute native library paths.
* `--add-opens`, `--add-exports`, `--add-reads`, and `--add-modules` are banned ([PortalWorkerLaunchSecurity.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/PortalWorkerLaunchSecurity.kt):57-60). [RuntimePortalWorkerBootstrap.kt](../../portals/worker/src/main/kotlin/dev/mazewall/portal/worker/RuntimePortalWorkerBootstrap.kt):189 requires a `public` concrete implementation with a public no-arg constructor behind a `public` interface whose DTOs satisfy strict `BoundaryTypes` rules.

### 1.4 Worker Logging, Debugging, and Seccomp Denial Attribution Are a Black Box

* [PortalPreExecLauncher.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalPreExecLauncher.kt):162 sets `redirectErrorStream = true` and [PortalWorkerOutput.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalWorkerOutput.kt):7-66 drains merged stdout+stderr into a **64-line x 1,024-char ring buffer**. Healthy worker logs never reach the host logger; output surfaces only when the worker crashes ([PortalSlotCrashReporter.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalSlotCrashReporter.kt):51-68).
* [PortalWorkerLaunchSecurity.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/PortalWorkerLaunchSecurity.kt):35-85 bans `-agentlib:` (JDWP), `-agentpath:`, `-javaagent:`, `-Xlog:`, `-XX:StartFlightRecording=`, `-XX:+HeapDumpOnOutOfMemoryError`, and `-XX:-DisableAttachMechanism`. Combined with `PR_SET_DUMPABLE = 0` and `ProcAccess.NONE`, developers cannot attach an IDE debugger, `jstack`, `jcmd`, or JFR to a worker.
* [PortalWorkerSeccompComposer.kt](../../enforcer/src/main/kotlin/dev/mazewall/seccomp/PortalWorkerSeccompComposer.kt) returns `EPERM` (not `SIGSYS`), so blocked syscalls inside third-party code surface only as generic library failures (`IOException`/`LinkageError`, see `DocumentParserWorker.java:70-82`). Observing Landlock denials (`PortalDenialObservation`) requires operating a separate Linux Audit collector daemon over a Unix socket ([docs/guides/portal-service-isolation.md](../guides/portal-service-isolation.md):938-980); `PortalDenialSource` covers `LANDLOCK` only.

### 1.5 Phantom Scratch Quota, Default Resource Gaps, and JVM Physics

* **Unenforced `PortalScratchPolicy.EphemeralDir(maxBytes)`:** [PortalScratchPolicy.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/PortalScratchPolicy.kt):24-31 requires `maxBytes: Long` as its sole mandatory parameter (e.g., `8 MiB` in `DocumentParserServer.java:85`), yet `maxBytes` is never read or enforced ([PortalScratchDirectory.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalScratchDirectory.kt):18-45 calls `Files.createTempDirectory` on the host filesystem). A worker can fill host `/tmp` while the caller assumes a cap is active.
* **Default resource ceilings:** `PortalIsolateConfig` defaults `cgroupRoot = null`, and `maxHeapBytes` no longer requires cgroups ([docs/architecture/portals.md](../architecture/portals.md):43), so `DocumentParserServer` runs without OS memory/CPU/PID/IO ceilings. Host reply reservations charge `12x payloadLen + 256 KiB` (`4x` wire + `8x + 256 KiB` decode, [docs/architecture/portals.md](../architecture/portals.md):44). Callers can also pass untrusted strings (`remote.getRemoteMessage()`, `remote.getRemoteType()`, `parsed.format()`) straight into responses (`DocumentParserServer.java:129-146`).
* **Measured runtime numbers ([docs/guides/portal-service-isolation.md](../guides/portal-service-isolation.md):794-836):**
  * HotSpot workers cost **114–173 MiB marginal RSS** and **1,064 ms p50 cold start** (`993 ms` cold `OneShot`).
  * Leyden `tier_a_aot` is **slower than baseline** (`1,111.43 ms` vs `1,063.57 ms` p50) due to `jdk.internal.vm.ci` mismatch ([docs/guides/portal-service-isolation.md](../guides/portal-service-isolation.md):815); guest-JAR Tier B AOT is unbuilt.
  * GraalVM `native_worker` measures **13.3 ms cold start, 17.4 MiB RSS, 39 us p50**, but is not wired into `ProcessBroker`.
  * Warm `portal_isolate_blob` at 64 KiB (`1,677 us` p50) is **1.7x slower** than `portal_isolate_copy` (`985 us` p50) because every call pays `memfd_create` + `ftruncate` + page faults + `F_ADD_SEALS` + `SCM_RIGHTS` + `mmap`/`munmap` + `close`, crossing over only near 1 MiB (`2,710 us` vs `2,818 us`). Warm `copy` sits at `361–518 us` p50 / `2.5–3.2 ms` p99.

---

## 2. Deep Dive: Google Sandboxed API (SAPI) and Sandbox2

### 2.1 Reusable / Adaptable Mechanisms

1. **Opt-in Native `.so` Sandboxing (`sapi_library` / `contrib/` + `PolicyBuilder::AddLibrariesForBinary`):**
   * SAPI parses C headers via `sandboxed_api/tools/clang_generator` and isolates C libraries (`zlib`, `libxml2`, `ffmpeg`, `contrib/{zstd,turbojpeg,libzip,hunspell,uriparser,c-blosc}`) in Sandbox2 processes, discovering ELF `DT_NEEDED` shared libs via `AddLibrariesForBinary`. Complex libraries still use narrow curated wrapper shims rather than raw pointer-heavy headers.
   * **Mazewall adaptation:** Pair JDK 25 `jextract` with a coarse-grained Portal contract (`PortalBlob`/`Capability.ReadFd` in -> `PortalBlob`/DTO out) on either:
     * **GraalVM Native Image worker (`PortalNativeWorkerMain`, preferred):** **Statically link** the C library via `@CFunction` (post-Seccomp `dlopen` is blocked because [PortalWorkerSeccompComposer.kt](../../enforcer/src/main/kotlin/dev/mazewall/seccomp/PortalWorkerSeccompComposer.kt):112 sets `allowMmapExec = false` / `allowDynamicSharedLibs = false`), keeping ~13.3 ms cold start, ~17.4 MiB RSS, and optional `OneShot`/`--isolate-per-call`.
     * **Hardened HotSpot worker (`PortalNativeLibrarySpec`):** Broker verifies SHA-256 + build-time `DT_NEEDED` closure, pins immutable `.so` files in a broker-owned `0500` directory with `PathPin.Pinned(dev, ino)`, injects `-Djava.library.path=` after `validateWorkerJvmArgs`, and scopes `--enable-native-access=<guest.adapter.module>` to a thin named module only (never `ALL-UNNAMED`, never executable `EphemeralDir`).
2. **Seccomp Violation Telemetry (`Sandbox2 Monitor` / `Result::VIOLATION`):**
   * Add **`SECCOMP_FILTER_FLAG_LOG`** (Linux 4.14+, missing from [NativeConstants.kt](../../platform/src/main/kotlin/dev/mazewall/ffi/NativeConstants.kt) which currently defines only `SECCOMP_RET_LOG`) when `PortalDenialObservation` is active, and extend `PortalDenialSource` with `SECCOMP` in the existing external audit collector to parse `AUDIT_SECCOMP` records (`syscall`, `arch`, `code`, `ip`) alongside Landlock denials. Compatible with `TSYNC` and `PR_SET_DUMPABLE = 0` at minimal overhead.
3. **Explicit Idempotent Session Runner (`sapi::Transaction` / `BasicTransaction` — deferred):**
   * SAPI's `RunTransactionLoop` (`kDefaultRetryCount = 1`, `kDefaultTimeLimit = 60s`) catches crashes/violations/timeouts, restarts, re-runs `Init()`, and replays `Main()`.
   * **Mazewall adaptation (deferred until `@PortalHandle`/stateful wire into `Portals.isolate`):** Small opt-in host-side combinator (`PortalIdempotentTransaction`) taking `init`, `action`, `maxRetries`, single non-resetting `totalDeadline`, and explicit `retryOnUnknownCompletion: Boolean = false`. Never retries `COMPLETED` (`PortalRemoteCallException`) or `PortalMalformedPayloadException`.

### 2.2 Already Covered by Mazewall (Equal or Stronger Than SAPI/Sandbox2)

* **Contract wrapping:** `Portals.isolate` (JDK 25 `java.lang.classfile` stubs/dispatchers), `@PortalContract` JSR-269 processor, and `RawPortal` avoid `libffi` entirely.
* **Opaque handles (`sapi::v::RemotePtr`):** `@PortalHandle` (`PortalHandleToken(workerEpoch, slotId)` + bounded `PortalHandleTable`) never exposes raw remote addresses.
* **FD delegation (`sapi::v::Fd`):** One-way `Capability.ReadFd` (`openat2` + `RESOLVE_BENEATH`, `SCM_RIGHTS` max 8 FDs/frame; worker `sendmsg` is `EPERM`).
* **Pre-lockdown spawner (`GlobalForkClient`):** `PortalSealedSpawner` (FD-3 `SOCK_SEQPACKET` + `pidfd_open` parent-death watch) + `standbyWorkers` (`30.6 ms` p50 `OneShot` with standby vs `992.9 ms` cold).
* **Bulk transfer:** Outbound `PortalBlob` seals `F_SEAL_WRITE` before the broker reads or maps any byte.
* **Crash & denial plumbing:** `PortalWorkerCrashReport` (exit code, signal, cgroup `oom_kill`/`memory.peak`, output tail), `PortalServiceHealth`, JFR events, and Landlock audit cursor stream.

### 2.3 SAPI / Sandbox2 Mechanisms to Reject

* **HotSpot `fork()` zygote (`ForkServer`):** HotSpot spawns ~10+ native threads during `JNI_CreateJavaVM`. POSIX `fork()` leaves other threads' mutexes, malloc arenas, and HotSpot locks permanently held, causing deadlocks/corruption. Pre-loading guest JARs before containment would also break the post-`TSYNC` `<clinit>` invariant.
* **C-level Zygote `ForkServer` for GraalVM Native Workers:** Siblings forked from one zygote share ASLR base addresses and stack canaries; `standbyWorkers` already hides the 13.3 ms spawn cost without weakening ASLR, and `PortalNativeWorkerMain` is not yet wired into `ProcessBroker`.
* **Persistent mutable shmem slabs (`sandbox2::Buffer`):** Reintroduces cross-tenant residue, permanent per-slot RSS, and `maxConcurrencyPerWorker == 1` constraints. Strictly inferior to dual-mode `BigBuffer` `PortalBlob` (Section 3.2).
* **`sapi::v::Var`/`Array` with `SyncType` and `process_vm_readv`/`writev`:** Incompatible with a moving GC heap, `PR_SET_DUMPABLE = 0`, distinct worker UIDs under `PortalIsolatedLauncherService`, and value-copy trust boundaries.
* **`MonitorPtrace` + sandboxed `libunwind` (`sandbox2/stack_trace.cc`):** Conflicts with `PR_SET_DUMPABLE = 0` and Yama `ptrace_scope >= 1`, and cannot unwind HotSpot JIT-compiled Java frames in CodeCache.
* **In-process `SIGSYS` `connect()` trapping (`NetworkProxyClient`):** Breaks async-signal-safety inside HotSpot threads and clashes with `libjsig` and safepoints.
* **Arbitrary `libffi` symbol dispatch (`HandleCallMsg`) & raw caller syscall predicates (`PolicyBuilder::AddPolicyOnSyscall`):** Widens worker dispatch and undermines the audited fixed JVM syscall floor (`PortalWorkerSeccompComposer`).
* **`USER_NOTIF` diagnostic mode on Portal workers:** Conflicts with `TSYNC` + `NEW_LISTENER` prohibition/simplicity and drags `SeccompNotifLoop` deadlock surface ([docs/architecture/usernotif-liveness.md](../architecture/usernotif-liveness.md)) into `:portals:*`. Use `SECCOMP_FILTER_FLAG_LOG` instead.
* **Implicit retry on `UNKNOWN_COMPLETION`:** Unsafe default for calls with side-effecting `CallbackYield` callbacks; turns deterministic poison-pill inputs into 2x latency and 2x `PortalRestartBudget` burn.

---

## 3. Deep Dive: Peer Cross-Process Frameworks

### 3.1 HashiCorp `go-plugin`

* **Adopt — Live rate-limited structured log forwarding (`hclog` pattern):** Keep `PortalWorkerOutput` off the IPC path on its existing drainer thread; add an opt-in `PortalWorkerLogSink` (defaulting to `System.Logger` / SLF4J adapter or bounded callback) and a zero-dependency worker JUL/`System.LoggerFinder` bridge emitting closed flat JSON (`{"lvl":"WARN","log":"...","msg":"..."}`). Preserve control-char stripping, parse zero reflection/polymorphism, apply a per-worker token-bucket cap (e.g., 64 lines/s, 64 KiB/s, aggregated `dropped=N`), and broker-stamp `(group, workerPid, generation)` so workers cannot spoof host logs.
* **Adapt — Dev-only inverted Reattach debugging (`ReattachConfig` / `TF_REATTACH_PROVIDERS`):** Add `PortalWorkerMain --dev-reattach-socket <path>` run directly under IntelliJ's normal "Debug" button, printing `MAZEWALL_PORTAL_DEV_REATTACH=<socket>:<nonce>`. Gate strictly to `PortalContainmentPolicy.CrossPlatformDevOnly` (hard-refused when `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`); disables/extends `callTimeoutMs` and `idleTimeoutMs` while attached. `PortalWorkerLaunchSecurity` never has to allow `-agentlib:`.
* **Reject — `AutoMTLS` / TCP loopback fallback:** Pre-connected FD-3 `socketpair` / `AF_UNIX` + kernel `SO_PEERCRED` + `PortalWorkerGeneration` is strictly stronger, zero-CPU, and avoids allowing `SOCKET`/`CONNECT` in Seccomp.

### 3.2 Chromium Mojo & Mozilla IPDL

* **Adopt — `BigBuffer` dual-mode `PortalBlob`:** Match `@PortalInputSnapshotAdapter` with a 1-byte wire mode tag on `Kind.Blob` (`0` = inline bytes `<= 256 KiB` or under `CrossPlatformDevOnly`, `1` = sealed `memfd` via `SCM_RIGHTS` above threshold). Eliminates the 64 KiB 1.7x regression (`1,677 us` vs `985 us`) and restores `CrossPlatformDevOnly` parity for `PortalBlob`.
* **Adapt — Semantic bad-message quarantine (`mojo::ReportBadMessage` / IPDL `IPC_FAIL`):** Add `PortalProtocolViolation.report(reason)` backed by `ScopedValue` carrying `(slot, workerEpoch)` to retire a compromised worker with `SlotRetirementReason.PROTOCOL_VIOLATION` and increment `protocolViolationCount` (still counted against `PortalRestartBudget`). **Critical constraint caught in EGM cross-examination:** quarantine MUST run *inside* a broker-owned decode/validation hook or active `CallbackYield` frame **before** `ReleaseWorker` ([PortalBrokerCallMachine.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalBrokerCallMachine.kt):125), otherwise the next `STATELESS` caller can race to grab the compromised worker.
* **Defer — Handle pipelining, per-handle FIFO lanes, managed scopes:** Broker-minted client slot IDs and per-handle FIFO dispatch lanes in `PortalWorkerDriver` are blocked until `@PortalHandle` wires into `BoundaryTypes`/`RuntimeSchemaCompiler`/`:portals:codegen`.
* **Reject:** Historical IPDL declarative protocol state machines (abandoned by Mozilla itself), mutable shared-memory ring-buffer `DataPipe` (reintroduces TOCTOU/double-fetch/`SIGBUS`), and default version-tolerant wire evolution (FIDL `table`/`flexible union`, Mojo `[MinVersion]` — weakens strict `PortalWireSchema` fingerprint parity on atomically upgraded local bundles).

### 3.3 RLBox

* **Adopt — Separate `:portals:testing` loopback harness (`rlbox_noop_sandbox` adapted safely):** Publish a test-only artifact (never inside `:portals:runtime` or `PortalContainmentPolicy`) running real generated stub + `PortalCodec` + `PortalReplyBudget` + `PortalDeclaredExceptionMapper` + `PortalHandlePin` over an in-memory frame queue to an isolated child `URLClassLoader`, with fault injection (`UNKNOWN_COMPLETION`, crash, `PortalMalformedPayloadException`, `STATE_LOST`, callback re-entrancy). Sub-millisecond unit tests on macOS/Windows/Linux CI.
* **Defer — Opt-in `Untrusted<T>` taint wrapper:** Because `PortalCodec` already copies bytes out of IPC (eliminating RLBox's shared-memory double-fetch TOCTOU), `Untrusted<T>` is a discipline aid, not a memory-safety barrier, and returning `Untrusted<T>` on a shared Java interface forces worker code to import Mazewall.
* **Reject — Fine-grained primitive taint propagation (`tainted<int>`):** Built for C++ shared linear memory with operator overloading; causes boxing/allocation overhead and ergonomic damage on JVM without closing a real TOCTOU vector.

### 3.4 Erlang/OTP

* **Adopt — Hardened `PortalReplacementMachine`:** Add bounded exponential backoff with jitter (`initialBackoff`, `maxBackoff`) on consecutive failures, a `HalfOpen` single-probe state after cooldown before restoring full pool spawning, and separation of startup boot crashes from post-`READY` per-call / per-tenant crashes so one tenant's poison-pill input cannot exhaust cooldown for healthy tenants on a `STATELESS` pool.
* **Reject — Multi-service `one_for_all` / `rest_for_one` supervision trees:** Portals are independent leaf containment boundaries; cascading restarts across unrelated groups turn one parser fault into collateral downtime.

### 3.5 Android Binder & Fuchsia FIDL

* **Adapt — Push death listeners (`IBinder.linkToDeath`):** Add `AutoCloseable registerDeathListener(Consumer<PortalDeathEvent>)` on `PortalRuntime`, `IsolatedPortal`, and `PortalHandles.onDeath`, fed from the broker reader-thread EOF / `SlotDestroyer` path on a bounded notification executor (never on `PortalIo`). **Drop `PortalKind.Epitaph`:** workers are untrusted and can spoof epitaphs; `SlotRetirementReason`, exit code, signal, and cgroup `oom_kill` are already broker-authoritative.
* **Defer — Callback ambient-context guard (Binder `clearCallingIdentity` inverted):** Expose `PortalCallbackContext.isInsideWorkerCallback()` (and opt-in scrubber) once callbacks wire into contract schemas.
* **Defer — Resource-bearing request DTOs (FIDL `resource` types) and bounded `@PortalOneway` / coalesced `close()`:** Keep `total FDs <= 8`, forbid resources in `Kind.Result`, and require credit windows + `PortalSubmissionLimits` on any opt-in `@PortalOneway`.
* **Reject:** Unbounded one-way / worker-initiated push, bidirectional FD passing (violates `Syscall.SENDMSG = EPERM` and `fdCount == 0` on worker->broker frames), and Binder UID-impersonation kernel semantics.

### 3.6 FreeBSD Capsicum/`libcasper`, OpenBSD `privsep`/`imsg`, Rust IPC/WIT & JVM Packaging

* **Adopt — Automatic `PortalClasspath` resolver (using [VerifiedWorkerCache.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/spi/VerifiedWorkerCache.kt)):**
  1. Snapshot exploded IDE/Maven/Gradle dirs (`build/classes`, `target/classes`) into deterministic, content-hashed `0400` JARs inside `0700` `VerifiedWorkerCache` before Landlock setup.
  2. Detect Spring Boot `jar:nested:` / `BOOT-INF/lib/` and extract **only** the 5 trusted Mazewall module JARs + an explicitly declared guest-JAR allowlist (or build-emitted `META-INF/mazewall/worker-deps.txt`) — never dumping the full host `BOOT-INF/lib`.
  3. Fail fast with an explicit diagnostic on merged uber-JARs explaining that shading destroys the JPMS native-access trust split.
* **Defer — Composable host-side capability brokers (`libcasper` / `privsep`):** Optional recipes module (outside `:portals:runtime`, blocked until callbacks wire into schemas) for `HttpEgressBroker`, `CryptoSignBroker`, and `ScopedReadBroker`.
* **Defer — WIT-style `PortalHandles.withHandle` and `Cleaner` leak warning:** Wait for `@PortalHandle` contract wiring.
* **Reject:** Replacing `portal-codec-3` with `rkyv`/Cap'n Proto zero-copy structs (leaks `FooReader` wrappers into DTOs and still requires full untrusted validation), full Cap'n Proto promise pipelining & three-party handoff (violates `SOCKET`/`CONNECT = EPERM`), Servo `ipc-channel` per-channel FD passing (exhausts low `RLIMIT_NOFILE`), and in-process GraalVM Polyglot `Context` as an OS-process replacement.

---

## 4. EGM Cross-Examination Findings (Bugs & Invariant Violations Caught)

Cross-examining all three comparative research streams against `feat/portals-v3-phase3-demo-maven-observability` and [AGENTS.md](../../AGENTS.md) caught 8 concrete issues:

1. **`--enable-native-access=ALL-UNNAMED` (systems/JVM packaging proposal) violates [PortalPreExecLauncher.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalPreExecLauncher.kt):122:** Guest JARs load in an unnamed `URLClassLoader`, so `ALL-UNNAMED` gives every transitive untrusted JAR unrestricted JNI/FFM access. Use `--enable-native-access=<named-guest-adapter-module>` or static Native Image linking instead.
2. **`dlopen` inside GraalVM Native Image (SAPI proposal) conflicts with W^X:** [PortalWorkerSeccompComposer.kt](../../enforcer/src/main/kotlin/dev/mazewall/seccomp/PortalWorkerSeccompComposer.kt):112 sets `allowMmapExec = false` (`allowDynamicSharedLibs = false`). C libraries in Native Image workers must be statically linked (or loaded before `TSYNC` Seccomp).
3. **`USER_NOTIF` diagnostic mode on workers (SAPI/Sandbox2 proposal) violates [AGENTS.md](../../AGENTS.md) simplicity/liveness invariants:** `AGENTS.md` bans `TSYNC` + `NEW_LISTENER`; even two-step `TSYNC` drags `SeccompNotifLoop` deadlock surface into `:portals:*`. Use `SECCOMP_FILTER_FLAG_LOG`.
4. **Post-decode `PortalProtocolViolation.report` (Mojo/IPDL proposal) has a pool-release race:** [PortalBrokerCallMachine.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalBrokerCallMachine.kt):125 (`ReplyValidated -> ReleaseWorker`) and `ProcessBrokerMultiplexer` ([docs/architecture/portals.md](../architecture/portals.md):76) release the worker slot *before* returning to the caller. Quarantine must run inside a broker-owned decode hook or active `CallbackYield` frame before `ReleaseWorker`.
5. **`Untrusted<T>` (RLBox proposal) breaks zero-rewrite shared interfaces:** Forces worker implementations to import Mazewall and wrap return values while adding no memory-safety guarantee beyond `PortalCodec`'s existing copy-out.
6. **Pre-`SIGKILL` `SIGQUIT` thread dump (systems IPC proposal) hits 3 codebase constraints:** (a) [PortalWorkerOutput.kt](../../portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalWorkerOutput.kt):55-64 caps retention at `MAX_LINES = 64`, while a HotSpot `SIGQUIT` dump is 80–150+ lines (evicting pre-timeout logs and truncating the dump); (b) under `PortalIsolatedLauncherService` (distinct UID), `kill(workerPid, SIGQUIT)` fails with `EPERM`; (c) 50 ms grace breaks single monotonic deadline accounting unless carved out of retirement time.
7. **`PortalKind.Epitaph` (FIDL proposal) adds spoofable wire surface:** Workers are untrusted; broker-authoritative `SlotRetirementReason`, exit code, signal, and cgroup `oom_kill` already cover death causes.
8. **Duplicates consolidated:** Native `.so` sandboxing, 64 KiB `PortalBlob` latency (`BigBuffer` beats `sandbox2::Buffer`), worker diagnostics (log sink + `SECCOMP_FILTER_FLAG_LOG` + Reattach), and handle lifecycle.

---

## 5. TRIZ / Inventive Catalyst Contradictions

1. **Packaging Simplicity vs. Classpath Trust Isolation:**
   * *Contradiction:* Auto-discovering IDE dirs or `BOOT-INF/lib` removes `-D...workerClasspath`, but exposing host classpaths or mutable directories breaks `--module-path` vs `--guest-classpath` separation and Landlock pinning.
   * *Transform (Preliminary Action + Separation in Time/Space):* **Content-Addressed Snapshot Materialization (`PortalClasspath` -> `VerifiedWorkerCache`).** Before Landlock install, pack declared exploded dirs or allowlisted `BOOT-INF/lib` entries (plus the 5 trusted Mazewall modules) into immutable `0400` content-hashed JARs inside `0700` `VerifiedWorkerCache`.
2. **Containing Memory-Unsafe Native C/JNI Code vs. Preserving W^X & Scoped Native Access:**
   * *Contradiction:* Sandboxing C libraries is the top reason to use OS-process workers, yet allowing `-Djava.library.path`, `ALL-UNNAMED`, or executable `EphemeralDir` breaks W^X and grants arbitrary guest code native escape.
   * *Transform (Preliminary Action + Separation in Space):* **Broker-Pinned `0500` Native Bundle + Named Adapter Module (or Static Native Image Link).** Never grant `EXECUTE` on writable `EphemeralDir`. Either statically link into `PortalNativeWorkerMain` (`allowMmapExec = false`), or pin broker-verified `.so` files in `0500` with `PathPin.Pinned(dev, ino)` and scope `--enable-native-access=<guest.adapter.module>`.
3. **Small-Payload Latency vs. Large-Payload Zero-Copy (Without Shmem TOCTOU):**
   * *Contradiction:* Per-call sealed `memfd` `PortalBlob` regresses 1.7x at 64 KiB and fails on `CrossPlatformDevOnly`; persistent `sandbox2::Buffer` slabs add permanent RSS, cross-tenant residue, and `maxConcurrencyPerWorker == 1` limits.
   * *Transform (Dynamism / Scale-Threshold Mode Switching):* **Dual-Mode `BigBuffer` `PortalBlob`.** One contract type with a 1-byte wire mode tag (`0` = inline bytes inside coalesced `writev` below ~256 KiB or under `CrossPlatformDevOnly`; `1` = sealed `memfd` above). Zero persistent shmem, zero TOCTOU.
4. **Airtight Production Containment vs. Developer Debuggability & Log Visibility:**
   * *Contradiction:* Production workers block `-agentlib:`, attach listeners, sockets, `/proc`, and unbounded disk I/O; developers need live logs, breakpoints, and denial reasons.
   * *Transform (Inversion + Environmental Separation):* Production gets rate-limited, ANSI-stripped, broker-stamped `PortalWorkerLogSink` + `SECCOMP_FILTER_FLAG_LOG` (zero containment relaxation). Local dev inverts launch via `go-plugin` Reattach strictly inside `CrossPlatformDevOnly` (hard-refused by `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`).

---

## 6. Master Adopt / Adapt / Defer / Reject Matrix

| Idea & Source Project | Real Gap in `:portals:*` | Security / Invariant Risk | Effort | Verdict | Why |
|---|---|---|---:|---|---|
| **Java builders + typed `PortalTimeoutException`** | 8-arg positional ctors (`PortalIsolateConfig`, `PortalRuntimeLimits`) + 16-deep string-matched timeout (`DocumentParserServer.java:70-86,197-212`) | None (strictly additive) | S | **Fix Existing** | Biggest immediate DX papercut for Java callers; tiny additive surface. |
| **Fix phantom `EphemeralDir(maxBytes)` quota** | Mandatory `maxBytes` never enforced (`PortalScratchDirectory.kt`) | **High** (false disk-cap belief; host `/tmp` exhaustion) | S | **Fix Existing** | Enforce `RLIMIT_FSIZE` / sized `tmpfs` (under isolated launcher) and document exact scope, or drop misleading `maxBytes`. |
| **Wire/prune unwired islands (`CrossPlatformDevOnly`, `typeAdapters`, `PortalNativeWorkerMain`, Leyden AOT, docs)** | Docs advertise features unwired from `Portals.isolate`/`ProcessBroker` or regressing (`tier_a_aot` slower than baseline) | Low (preserve `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true` hard refusal) | M | **Fix Existing** | Stop doc-vs-code drift; unlock macOS/Windows dev and 13 ms / 17 MiB Native Image backend first. |
| **Automatic classpath & packaging resolver** (JVM / Spring Boot) | Manual `-D...workerClasspath` + 55-line build plumbing; IDE dirs and `BOOT-INF/lib` rejected | Medium (never dump full host classpath; pin `0400` snapshots in `0700` `VerifiedWorkerCache`) | M | **Adopt** | Removes #1 day-1 adoption blocker across Gradle, Maven, IntelliJ, and Spring Boot without relaxing Landlock. |
| **Live rate-limited structured log forwarding (`PortalWorkerLogSink`)** (`go-plugin`/`hclog`) | `PortalWorkerOutput` silently drops healthy worker logs (64-line crash-only ring buffer) | Medium (mitigate via token-bucket cap, ANSI strip, flat JSON, broker-stamped PID/group) | S | **Adopt** | Essential production operability; reuses existing drainer thread, zero new dependencies. |
| **`BigBuffer` dual-mode `PortalBlob`** (Chromium Mojo) | 64 KiB `PortalBlob` is 1.7x slower than `byte[]` (`1,677 us` vs `985 us`) and broken on `CrossPlatformDevOnly` | None (matches `@PortalInputSnapshotAdapter` 1-byte mode tag) | S | **Adopt** | Fixes measured perf regression and cross-platform dev parity in one change. |
| **Hardened `PortalReplacementMachine` (backoff, `HalfOpen`, startup-vs-call/tenant split)** (Erlang/OTP) | 0 ms crash-loop retries, no half-open probe, one poison tenant trips cooldown for whole pool | Low (improves DoS resilience; keeps fail-closed budget) | S | **Adopt** | Pure state-machine change preventing restart storms and cross-tenant DoS. |
| **Separate `:portals:testing` loopback harness + fault injection** (RLBox `noop`) | Unit tests skip codec/boundary checks or pay ~1 s child JVM startup | Low (strictly separate test artifact, never in `:portals:runtime`) | M | **Adopt** | Fast macOS/Windows/CI testing of `BoundaryTypes`, `PortalReplyBudget`, and failure paths. |
| **Dev-only Reattach debugging** (`go-plugin` `ReattachConfig`) | Zero IDE debugging (`-agentlib:`, attach, sockets blocked) | Medium (unreachable outside `CrossPlatformDevOnly`; hard-refused under `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`) | S | **Adapt** | Inverted launch keeps `PortalWorkerLaunchSecurity` strict. |
| **Seccomp denial telemetry via `SECCOMP_FILTER_FLAG_LOG`** (Sandbox2 `Monitor`) | `PortalDenialSource` covers `LANDLOCK` only; Seccomp `EPERM`s invisible | Low (`AUDIT_SECCOMP`; compatible with `TSYNC` + `PR_SET_DUMPABLE = 0`) | S | **Adapt** | Smallest clean Seccomp denial path; rejects `USER_NOTIF` alternative. |
| **Semantic bad-message quarantine (`PortalProtocolViolation.report`)** (Mojo `ReportBadMessage` / IPDL `IPC_FAIL`) | Host validation failure leaves compromised `STATELESS` worker alive in pool | Low (must execute *before* `ReleaseWorker`; counts against `PortalRestartBudget`) | S | **Adapt** | Closes post-decode / callback worker-poisoning gap with zero wire change. |
| **Native `.so` (`JNI`/`FFM`) isolation** (SAPI `sapi_library` + Erlang Ports) | Memory-unsafe C libs (`ffmpeg`, `libvips`, `sqlite`, `zstd-jni`) cannot run inside workers | High if sloppy (reject `ALL-UNNAMED` and executable scratch; require `PathPin.Pinned` + SHA-256 + build-time `DT_NEEDED` + named module or static Native Image link) | M–L | **Adapt** | Unlocks high-value native-code JVM isolation workloads while preserving W^X. |
| **Push death listeners (`registerDeathListener`)** (Binder `linkToDeath`) | `health()` is poll-only; idle crashes/OOMs unseen until next call | Low (bounded async notifier off `PortalIo` thread; drop untrusted `PortalKind.Epitaph`) | S | **Adapt** | Useful for stateful/long-lived pools without spoofable wire frames. |
| **Opt-in `Untrusted<T>` + `isInsideWorkerCallback()`** (RLBox / Binder) | Receiver-Side Trust Contract is prose-only; callbacks inherit host `ScopedValue`s | Low (`Untrusted<T>` breaks zero-rewrite shared interfaces) | S–M | **Defer** | Add callback guard when callbacks wire in; defer `Untrusted<T>` unless demanded. |
| **Host-side capability brokers (`HttpEgressBroker`, `CryptoSignBroker`, `ScopedReadBroker`)** (`libcasper` / `privsep`) | No prebuilt egress/signing recipes | High (adds SSRF/DNS/HTTP TCB to host; keep outside `:portals:runtime`) | M | **Defer** | Blocked on callback schema wiring; optional recipes module later. |
| **Opt-in `PortalIdempotentTransaction` runner** (`sapi::Transaction`) | Manual rebuild/retry boilerplate for `STATE_LOST` / stale handles | Medium (never default-retry `UNKNOWN_COMPLETION`) | S | **Defer** | Blocked on stateful / `@PortalHandle` wiring into `Portals.isolate`. |
| **Resource-bearing request DTOs (FIDL `resource` records)** | `ReadFd`/`PortalBlob` top-level params only | Low (keep `total FDs <= 8`, forbid in results) | M | **Defer** | Schema polish; not blocking adoption. |
| **Handle pipelining, per-handle FIFO, managed scopes, coalesced close, `Cleaner` leak guard, `@PortalOneway`** (Mojo/FIDL/Binder/WIT) | `@PortalHandle` not wired into contracts yet; local RTT is ~40–500 us | Medium (`@PortalOneway` forfeits completion evidence; needs credit windows) | M–L | **Defer** | Wire `@PortalHandle` first, then take `withHandle` + coalesced `close()`. |
| **Pre-`SIGKILL` `SIGQUIT` thread dump on timeout** | Stuck worker Java stacks lost on timeout | Low, but breaks on 64-line `PortalWorkerOutput` truncation & cross-UID `EPERM` | S | **Defer** | Needs dedicated dump buffer; same-UID direct workers only. |
| **Per-slot reusable shmem slabs (`sandbox2::Buffer`)** | 64 KiB `PortalBlob` overhead | Medium (cross-tenant residue, fixed RSS, `maxConcurrencyPerWorker == 1`) | M | **Reject** | Strictly inferior to `BigBuffer` dual-mode `PortalBlob`. |
| **C-level Zygote `ForkServer` for Native Workers** (Sandbox2) | 13.3 ms native cold start vs 1–3 ms fork | High (shared ASLR/stack canaries across untrusted siblings) | L | **Reject** | `standbyWorkers` already hides 13.3 ms; Native Image isn't wired into `ProcessBroker` yet. |
| **`USER_NOTIF` diagnostic mode on Portal workers** (Sandbox2) | Seccomp syscall attribution without Auditd | High (violates `TSYNC`+`NEW_LISTENER` simplicity; adds notif-loop deadlock surface) | M | **Reject** | Use `SECCOMP_FILTER_FLAG_LOG` instead. |
| **15 confirmed rejects:** HotSpot `fork()` zygote, `process_vm_readv` sync, `ptrace`/`libunwind`, `SIGSYS` `NetworkProxy`, `libffi` dispatch, `rkyv`/Cap'n Proto wire replacement, Cap'n Proto 3-party handoff, `go-plugin` `AutoMTLS`/TCP, per-channel FD passing, mutable shmem `DataPipe`, default wire evolution, IPDL declarative FSMs, OTP `one_for_all`, in-process Polyglot replacement, implicit retry on `UNKNOWN_COMPLETION` | None (incompatible with HotSpot/Linux invariants or degrades fail-closed guarantees) | Critical–High | — | **Reject** | Verified incompatible with [AGENTS.md](../../AGENTS.md) and `:portals:*` architecture. |

---

## 7. Top 5 Sequenced Recommendations

Ordered strictly by `(User Adoption Impact x Security Payoff) / Maintenance Complexity`, with zero framework coupling and zero new runtime dependencies:

1. **Stabilize and close the existing surface (`Fix Existing`, S–M):**
   * Add fluent Java/Kotlin builders (`PortalIsolateConfig.builder()`, `PortalRuntimeLimits.builder()`, `PortalWorkerProfile.builder()`, `PortalRuntimeOptions.builder()`) and typed `PortalTimeoutException`.
   * Fix the phantom `PortalScratchPolicy.EphemeralDir(maxBytes)` quota (enforce `RLIMIT_FSIZE` / sized `tmpfs` under isolated launcher and document exact guarantees, or drop the misleading `maxBytes` argument).
   * Wire `PortalContainmentPolicy` (`CrossPlatformDevOnly` + `JdkUnixDomainPortalChannel`, gated by `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`) and `typeAdapters` into `PortalIsolateConfig`/`ProcessBroker`; fix or guard the GraalVM 25 Leyden `tier_a_aot` regression; reconcile [docs/guides/portal-service-isolation.md](../guides/portal-service-isolation.md) with what is wired vs. internal-only.
   * Tracked in hot backlog issue `issue-20261226-231433-957-stabilize-portals-surface-scratch-maxbytes-quota-java-bu`.
2. **Zero-plumbing worker classpath and packaging (`Adopt`, M):**
   * Implement `PortalClasspath` using `VerifiedWorkerCache` (`0700`/`0400` pinning): content-hashed JAR snapshotting for exploded IDE/Maven/Gradle dirs, allowlisted extraction of the 5 trusted modules + manifest-declared guest JARs from Spring Boot `BOOT-INF/lib`, and clear fail-fast diagnostics on merged uber-JARs. Eliminates `-Ddemo.portal.workerClasspath` and 55-line build plumbing while preserving Landlock JAR pinning.
   * Tracked in hot backlog issue `issue-20261226-231433-802-add-zero-plumbing-portalclasspath-resolver-via-verifiedw`.
3. **Production observability and dev debuggability (`Adopt`/`Adapt`, S–M):**
   * Add opt-in, rate-limited, broker-stamped `PortalWorkerLogSink` on `PortalWorkerOutput` + zero-dependency worker JUL/`System.Logger` flat-JSON bridge.
   * Add `SECCOMP_FILTER_FLAG_LOG` + `PortalDenialSource.SECCOMP` for zero-`ptrace` Seccomp denial visibility.
   * Add `go-plugin`-style `PortalDevReattach` (`PortalWorkerMain --dev-reattach-socket`) strictly gated to `CrossPlatformDevOnly` (hard-refused by `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`).
   * Tracked in hot backlog issue `issue-20261226-231433-147-add-portals-live-portalworkerlogsink-seccomp-filter-flag`.
4. **Transport perf, restart resilience, pre-release quarantine, death listeners, and loopback testing (`Adopt`/`Adapt`, S–M):**
   * Upgrade `PortalBlob` (`Kind.Blob`) to `BigBuffer` dual-mode (`mode = 0` inline `<= 256 KiB` or `CrossPlatformDevOnly`, `mode = 1` sealed `memfd` above).
   * Harden `PortalReplacementMachine` with exponential backoff, `HalfOpen` probe, and startup-vs-call / per-tenant budget separation.
   * Add broker-scoped semantic quarantine (`PortalProtocolViolation.report`) executing *before* `ReleaseWorker` during decode verification / callbacks, plus push death listeners (`registerDeathListener`) and the separate `:portals:testing` loopback harness.
   * Tracked in hot backlog issue `issue-20261226-231433-670-add-bigbuffer-portalblob-hardened-portalreplacementmachi`.
5. **First-class native library (`JNI`/`FFM`) and Native Image worker isolation (`Adapt`, M–L):**
   * Wire `PortalNativeWorkerMain` (13.3 ms start, 17.4 MiB RSS, `allowMmapExec = false`) as a `ProcessBroker` backend for statically linked C libraries (`@CFunction`).
   * Add opt-in `PortalNativeLibrarySpec` for HotSpot workers: broker verifies SHA-256 + build-time `DT_NEEDED` closure, pins immutable `.so` files in a broker-owned `0500` dir (`PathPin.Pinned(dev, ino)`), injects `-Djava.library.path=` post-validation, and grants `--enable-native-access=<named-guest-adapter-module>` (never `ALL-UNNAMED`, never executable `EphemeralDir`).
   * Tracked in hot backlog issue `issue-20261226-231433-957-add-native-so-jni-ffm-isolation-via-static-native-image`.

Deferred and explicitly rejected cross-process patterns are recorded in [IDEAS.md](IDEAS.md#process-portals-deferred--rejected-cross-process-patterns-2026-12-26).
