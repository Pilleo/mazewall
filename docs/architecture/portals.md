---
status: experimental
owner_packages: ["io.mazewall.portal", "io.mazewall.portal.worker", "io.mazewall.portal.codegen"]
last_verified: 2026-12-15
---

# Process Portals (`:portals:*`)

Process Portals isolate untrusted first-party JVM components in separate worker JVM processes while preserving typed Java/Kotlin call ergonomics across an `AF_UNIX` IPC boundary.

## Architecture

- **Modules**:
  - `:portals:runtime`: `PortalRuntime`, `ProcessBroker`, `PortalChannel`, framed binary RPC, `Capability.ReadFd` (`SCM_RIGHTS`), delegated cgroup v2 enforcement, host reply accounting.
  - `:portals:worker`: Child entrypoint (`PortalWorkerMain`), permanent ABI 8+ baseline install (`hotspot-jit-filesystem-no-process-no-network-signal-scope-v3`), strict `PortalDispatcherTable`. Worker classes never load inside the broker JVM.
  - `:portals:codegen`: Gradle + KotlinPoet plugin validating service contracts (`BoundaryTypes`), computing structural schema fingerprints, generating host stubs, worker dispatchers, and digest-addressed `portalWorkerBundle` ZIPs.
- **Worker Launch & Permanent Baseline**:
  1. Broker verifies archive SHA-256 and exact sorted `lib/*.jar` cache entries (`NOFOLLOW_LINKS`, real directories only).
  2. Broker optionally configures delegated cgroup v2 (`memory.max`, `cpu.max`, `pids.max`, `io.max`), attaches child PID, verifies `pids.current <= pids.max`, lowers `RLIMIT_NOFILE`, and sends session/PID authorization.
  3. `PortalWorkerMain` validates bundle/manifest/classloader generation, installs Landlock (ABI 8+ `TSYNC` with signal scope) **before** Seccomp-BPF (`NO_EXEC`, no network, no `ptrace`/cross-process inspection), freezes `PortalDispatcherTable`, and emits a format-2/3 `READY` record over the socket (stdout alone is never trusted).
  4. The static worker baseline lasts the physical OS process lifetime. Optional isolated-UID/PID/mount daemon mode (`PortalIsolatedLauncherService`) is documented in [portal-service-isolation.md](../guides/portal-service-isolation.md).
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
