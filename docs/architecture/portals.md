---
status: experimental
owner_packages: ["io.mazewall.portal", "io.mazewall.portal.wire", "io.mazewall.portal.spi", "io.mazewall.portal.worker", "io.mazewall.portal.codegen"]
last_verified: 2026-12-18
---

# Process Portals (`:portals:*`)

Process Portals isolate untrusted first-party JVM components in separate worker JVM processes while preserving typed Java/Kotlin call ergonomics across an `AF_UNIX` IPC boundary.

## Architecture

- **Modules**:
  - `:portals:runtime`: Split into 4 JPMS packages: `io.mazewall.portal` (user API: `PortalRuntime`, `RawPortal`, `RawPortalHandler`, `Capability.ReadFd`, config/health/denial types), `io.mazewall.portal.wire` (unqualified export, `@MazewallInternal` generated-stub ABI: `PortalWireBroker`, `PortalMethod`, `PortalCodec`, `PortalRequestWriter`, `PortalDeclaredExceptionMapper`, `@PortalGeneratedContract`), `io.mazewall.portal.spi` (qualified export `to io.mazewall.portal.worker, io.mazewall.portal.codegen`, `@MazewallInternal` frame/channel/manifest/bundle/launch SPI), and unexported `io.mazewall.portal.internal` (`PortalIsolatedLauncherMain`, broker lifecycle, cgroup v2, audit, state machines). `ProcessBroker` remains `@MazewallInternal` implementing `PortalWireBroker`.
  - `:portals:worker`: Child entrypoint (`PortalWorkerMain`), permanent pre-exec Landlock (Linux 5.13+ / ABI v1+) + `TSYNC` Seccomp baseline (`hotspot-jit-pre-exec-landlock-signal-scope-v4` on ABI v6+, `hotspot-jit-pre-exec-landlock-seccomp-signal-v4` on ABI v1–v5; post-exec ABI 8+ `...-v3` retained for `PortalIsolatedLauncherService`), `RawPortalWorkerBootstrap`, and strict `PortalDispatcherTable`. Worker and `RawPortal` handler classes never load inside the broker JVM.
  - `:portals:codegen`: Gradle + KotlinPoet plugin validating service contracts (`BoundaryTypes`), computing structural schema fingerprints, generating host stubs, worker dispatchers, and digest-addressed `portalWorkerBundle` ZIPs.
- **Worker Launch & Permanent Baseline**:
  1. Broker verifies archive SHA-256 and exact sorted `lib/*.jar` cache entries (`NOFOLLOW_LINKS`, real directories only).
  2. For direct workers, broker spawns `PortalWorkerMain` via `PreExecLandlockLauncher` (`flags = 0`, `ProcAccess.NONE`, `-XX:-UsePerfData`, `-XX:-UseContainerSupport`, `-XX:ActiveProcessorCount=<N>`, `--pre-exec-landlock`, `--landlock-canary`, plus `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON` on ABI v7+ when `PortalDenialObservation` is active), attaches optional delegated cgroup v2 (`memory.max`, `cpu.max`, `pids.max`, `io.max`), and lowers `RLIMIT_NOFILE`.
  3. Broker checks `SO_PEERCRED` (`pid` matches child PID and UID/GID match broker), broker-observed `/proc/<pid>/fd` descriptor inventory (`PortalStartupDescriptors.checkBrokerObserved`), cgroup membership, and `RLIMIT_NOFILE` (`getrlimit` on worker side) before sending session/PID authorization.
  4. `PortalWorkerMain` proves pre-exec Landlock via kernel probes (`PR_GET_NO_NEW_PRIVS == 1`, `EACCES` on `/`, `/proc/self/status`, `/proc/self/comm`, and canary — never trusting CLI flags alone), installs `PortalWorkerSeccompComposer` via `SECCOMP_FILTER_FLAG_TSYNC` (closing ABI v1–v5 `kill`/`tgkill`, `fcntl(F_SETOWN*)`, signal/async `ioctl`, `prlimit64`, `fork`/`vfork`/non-thread `clone`, FS mutation, network, and inspection gaps), freezes `PortalDispatcherTable`, and emits a format-2/3 `READY` record with the negotiated `v4` policy baseline (stdout alone is never trusted).
  5. The static worker baseline lasts the physical OS process lifetime. Optional isolated-UID/PID/mount daemon mode (`PortalIsolatedLauncherService`, still post-exec ABI 8+ `TSYNC`) is documented in [portal-service-isolation.md](../guides/portal-service-isolation.md).
- **One-way `Capability.ReadFd` Delegation**: Broker resolves `openReadOnly(rootId, relative)` under immutable `grantRoots` using `openat2` + `RESOLVE_BENEATH` (regular files only), then passes descriptors one at a time via `SCM_RIGHTS`. Workers can never pass FDs back to the broker.
- **Service Modes & Single Deadline**: `STATEFUL_SINGLETON` permits one worker and one admitted call at a time (unknown completion/failure terminates the group without replay). Every broker call enforces one non-resetting monotonic deadline across queue admission, socket framing, `SCM_RIGHTS`, and reply read; timeouts retire the worker OS process.

## Receiver-Side Trust Contract

Treat every reply byte, frame length, enum string, and remote error from a worker as **untrusted**:

| Property | Broker Host Responsibility |
|---|---|
| Transport correlation | Match request ID, service method ID, and message kind on the owned `PortalChannel`; response/error headers must declare zero FDs. |
| Canonical decode & bounds | Require `0`/`1` booleans, strict UTF-8, duplicate-free maps, valid scalars (`UUID`, `Instant`, `BigDecimal`, contract enums), `requireExhausted()`, and schema fingerprint parity before DTO construction. Malformed payloads raise `PortalMalformedPayloadException` and retire the worker. |
| Boundary types (`BoundaryTypes`) | Allow `Kind.Value` (primitives, `String`, `ByteArray`, `UUID`, `Instant`, `BigDecimal`, enums, `List`/`Map`, non-nullable validated records/static concrete POJOs), `Kind.Parameter` (+ `ReadFd` or bounded `@PortalInputSnapshotAdapter` `InputStream`), and `Kind.Result` (+ `Unit`). Reject `java.io.Serializable` and unannotated streams. |
| Business authorization | Re-validate decoded values in host security context; never assume a shared `STATELESS` worker pool provides confidentiality between unrelated callers. |

## Memory Model and Aggregate Capacity

`PortalRuntime.open(config, budget)` bounds worker resource consumption and protects the host JVM from oversized worker replies:

- **Worker-side limits**: `PortalWorkerResourceLimits` requires at least 32 MiB cgroup headroom above `-Xmx` when memory-limited and enforces explicit heap, CPU, task (`pids.max`), block I/O, and `RLIMIT_NOFILE` bounds. Missing cgroup delegation or unsupported controllers fail startup closed.
- **Host reply accounting**: Before worker checkout, the broker reserves `4 * maxResponseBytes` (receive buffers) + `8 * maxResponseBytes + 32 MiB` (decode/materialization) against a **256 MiB per-group ceiling** and **512 MiB shared runtime ceiling** (`NOT_STARTED` on exhaustion). Schema limits default to `8 MiB` payloads, `16_384` collection elements (`PortalCodec.MAX_COLLECTION_ELEMENTS`), `32` nested edges, and `4,096` decimal bytes with quadratic parsing cost metering.
- **Planned DX (`portal-developer-experience`)**: Future additive helpers (`PortalRuntime.bind(operation)`, `warmUp()`, `awaitResult()`, `awaitExecutionEnd()`) will reuse `ProcessBroker` and `InvocationHandle` without introducing separate thread pools or relaxing receiver bounds.

## Codegen-Free `RawPortal`

`RawPortal` + `RawPortalHandler` expose a Gradle/KotlinPoet-free `(toolId, ByteArray, List<Capability.ReadFd>) -> ByteArray` entrypoint backed by `ProcessBroker` and `PortalLaunchProfile.strict()`:

- **Classpath trust split & pre-exec Landlock:** Trusted `workerRuntimeClasspath` travels on `-cp`, while untrusted `handlerClasspath` travels separately via `--raw-classpath`. Host validation requires non-empty regular `.jar` files with symlink-free ancestor chains (`NOFOLLOW_LINKS`) and no group/world write permissions. Pre-exec Landlock grants read-only access to those handler JARs while `PortalStartupDescriptors.checkBrokerObserved` verifies none are opened before `TSYNC` Seccomp.
- **Generation attestation & launcher hardening:** `PortalWorkerGeneration.captureRaw` domain-separates and hashes both `workerRuntimeClasspath` and `handlerClasspath`, hashes `"raw-handler-v1\nclass=<handlerClassName>\n"` without calling `readManifests`, and asserts zero generated `PortalServiceManifest` entries on the worker runtime classpath. `PortalPreExecLauncher` rejects unsafe JVM arguments (`-cp`/`--class-path`, `-XX:+EnableJVMCI`, `@` argfiles, and unapproved `-Dio.mazewall.*` properties), strips `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS`, and asserts the launch preparation does not mutate the command vector.
- **Post-Seccomp loading & wire framing:** Strictly after `TSYNC` Seccomp installs, `RawPortalWorkerBootstrap` creates a parent-first `URLClassLoader` for `handlerClasspath`, loads `handlerClassName` via `Class.forName(fqcn, false, loader)` (preventing `<clinit>` execution on non-`RawPortalHandler` gadgets), verifies a public concrete top-level or static-nested `RawPortalHandler` with a public no-arg constructor loaded directly from `handlerClasspath`, and serves only `PortalInternalMethods.RAW_INVOKE` (`Int.MIN_VALUE + 4`). Requests validate `toolId` (`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`) and reserve exact wire bytes; `PortalGrantTransfer.forRawPortal` requires matching non-null `RawPortal` grant provenance, and `ReadFd` handles duplicate before worker checkout (`NOT_STARTED` on closed/cross-portal grants).
- **Operational caveats:** Like `PortalRuntime`, a shared `STATELESS` `RawPortal` pool does not isolate distinct tenants across calls on the same worker, and CPU/memory/PID DoS bounds require a delegated `cgroupRoot`.
- **Launcher teardown & credential retirement:** `PortalIsolatedLauncherService.close()` awaits accept-loop exit and executor shutdown before closing the server FD, unlinking `socketPath`, and releasing `serviceLock`; `io.mazewall.portal.internal.PortalIsolatedLauncherMain.main` wraps `service` in `.use {}`. `WorkerLifetime.retire()` no longer branches on untrusted guest stdout/stderr (preventing permanent UID/GID credential leaks and fatal `Error` demotion).
