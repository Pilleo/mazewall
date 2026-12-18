---
document_type: strategy_roadmap
title: "Mazewall Master Strategy & OpenSpec Roadmap"
status: active
date: 2026-12-18
scope: strategy
---

# Mazewall Master Strategy & OpenSpec Roadmap

> [!NOTE]
> **2026-12-18 Revision:** Foundation hardening Phases 1–4 (`:profiler-tier-e` extraction, JUnit 6.1.3 upgrade, Detekt cognitive-complexity enforcement across all modules with `0`-warning inventories, Zone 0 / `ManagedRuntime` / `OwnedDomain` / `ProcessBroker` decompositions), CI/TestKit/pre-commit stabilization (through PR `#672`), standard SBOB v0.4.0 `RuntimeProfile` YAML interop with retirement of legacy private `sbob.schema.json` / `BillOfBehavior` JSON (PRs 4A–4C: `#660`, `#669`, `#670`, `#671`), all Track 2 deliverables (`PreConnectedProxy`, Pre-Exec Landlock `RawPortal`, `SealedProcessSpawner` `#706`, `MAZEWALL_STRICT` `CLONE_THREAD` enforcement `#708`, and Spring virtual-thread dispatch hardening + composable `InvocationContextBridge.andThen(...)` `#709`), and **SBoB Waves 1–3** (`:sbob:annotations`, `:sbob:schema`, `:sbob:core`, `:sbob:graalvm-feature`, `:sbob:cli`, `:sbob:gradle-plugin`, `:sbob:runtime`, `:sbob:agent`, `:sbob:spring-boot`, `:demos:sbob-demo`, live GraalVM 25 native-image test, live Linux kernel `:sbob:agent:kernelCheck`, `SbobEnclaveRunner`/`SbobEnclaveDispatcher`, `SbobNativeBootstrap.engageFromSelfExecutable`, `sbob-*` Maven coordinates, and compiled JPMS descriptors for core SBoB modules) are shipped on `master` / `HEAD`, leaving `0` open backlog issues. Releases and standalone benchmarks remain held while finalizing Maven Central publication readiness; **JDK 25+ (`--release 25`)** is the explicit runtime floor, and AI-framework adapters remain deferred behind real external demand. See [ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md) for the OWASP Agentic (2026) / LLM (2025) and competitive analysis.

This roadmap consolidates Mazewall's active tracks grounded in the actual repository state (`io.mazewall.*`, **JDK 25+ / `--release 25` / `-Xjdk-release=25`**, Linux `x86_64` qualified today with `aarch64` tracked under `issue-768`, `:platform` owning all FFM code, `explicitApi()`, `checkKotlinAbi`, `verifySupportedApiSurface`, and `verifyPackageTopology`).

---

## Sequencing Overview

Ship in **focused order** so external users can resolve `:enforcer` from Maven Central and run `MazewallProcess` before expanding into AI-framework integrations or adjacent products:

| Track | Primary Focus | Target Release / Gate | Why This Order |
| --- | --- | --- | --- |
| **Track 0** | **GitHub Packages preview hardening**, JPMS & front-door doc-drift cleanup, verified `jdeps` closure audit, CI/Gradle speedup | `0.2.0-SNAPSHOT` (GitHub Packages) → hold Maven Central until core APIs/architecture stabilize | Stabilizes package structure, JPMS metadata, and developer preview consumption on GitHub Packages before locking immutable Maven Central coordinates. |
| **Track 1** | **`MazewallProcess` enforcement core (Phases 1–4 only)** + zero-profiling presets + honest README/OWASP/K8s proof | `0.2.0-alpha.1` (Preview) | Delivers immediate sub-ms, `CLONE_NEWUSER`-free OS confinement for CLI binaries and offline `stdio` MCP tools without framework churn or profiler bloat. |
| **Track 2 (Demand-Gated)** | **High-leverage kernel upgrades & lean AI wedge** (`SealedProcessSpawner`, Pre-Exec Landlock `RawPortal`, Subprocess Substrate Profiling) — adapters only if pulled by users | `0.2.0-beta.1` → `0.2.0` | Avoids repeating `:integrations:koog` churn while fixing the real structural gaps (`NO_EXEC` coexistence, Linux 7.0+ Portal gate, static substrate discovery). |
| **Track 3 (Shipped — Preview)** | Deterministic Static Spring Boot Fat-JAR Capability-Ceiling SBoB + Stage K0/K1 Runtime & Enclaves | `0.3.0-alpha.1` (Preview) | Static 5-stage analysis, sealing, `-javaagent` bytecode/native-load guard, Spring Stage K1 ratchet, `SbobEnclaveRunner` / `SbobEnclaveDispatcher`, and live-kernel `:sbob:agent:kernelCheck` are implemented and verified. |
| **Track 4 (Partial — Native Shipped, eBPF/Kubescape Deferred)** | GraalVM Native Image static SBoB (Path A/B + self-verifying bootstrap — shipped) + Rootless `RuntimeProfile` YAML (shipped); Kubescape `base.yaml` & `hotspot-agentless` deferred | `0.3.x` / `0.4.x` | Native Image Path A/B, ELF64 `.note.sbob` / `.sbob-seal`, and `SbobNativeBootstrap.engageFromSelfExecutable` shipped alongside `:sbob:graalvm-feature`; cluster eBPF/Kubescape fragments wait for adoption. |

---

## Track 0: Core Stabilization, Cleanup, Release Tiers & CI Speedup

### 0.1 Hold Maven Central Until Core APIs Stabilize

* **Hold Maven Central publication until `:platform`, `:enforcer`, and `MazewallProcess` APIs are stable:** Keep `0.2.0-SNAPSHOT` and `-alpha` developer preview publishing on GitHub Packages in the meantime, while completing `SECURITY.md` disclosure routing and tracking Sonatype Central namespace readiness (`issue-20261120-122430-554` / `IDEAS.md`) for when core packages freeze.
* **Reconcile already-completed `:lockdown` and `:integrations:koog` removals (Done):** `:lockdown` and `:integrations:koog` are removed from [settings.gradle.kts](../../settings.gradle.kts), [.github/workflows/ci.yml](../../.github/workflows/ci.yml), and the working tree; `ProcessLockdown` lives in [ProcessLockdown.kt](../../enforcer/src/main/kotlin/io/mazewall/enforcer/api/ProcessLockdown.kt); `Publish Verified Packages` targets `:platform`, `:enforcer`, and `:profiler`; and `README.md` / `GETTING_STARTED.md` / tooling docs are aligned on `:enforcer` and existing demos.
* **Quarantine experimental features and fix doc drift (Done):**
  * Experimental **Stacktrace-Enforced Scoping** is quarantined out of the `README.md` front door.
  * `ProcessPolicies.denyProcessCreation`, `README.md`, and [security-model.md](../architecture/security-model.md) document `execve`, `execveat`, `memfd_create`, `io_uring_setup`, and `io_uring_enter`.
  * Legacy private `enforcer/src/main/resources/sbob.schema.json` has been retired in PR `#671` in favor of standard SBOB v0.4.0 `RuntimeProfile` YAML/JSON via `:sbob:schema` (see [proposal-sbob-spec-interop.md](../architecture/proposal-sbob-spec-interop.md)).
  * `README.md` and [security-model.md](../architecture/security-model.md) document the **Kubernetes `Localhost` seccomp profile prerequisite** upfront (allowing `seccomp(2)`, `landlock_*`, and `close_range`) and note honestly that managed runtimes forbidding custom node seccomp profiles are unsupported.

### 0.2 Single-Monorepo Release Tiers & JDK 25 Contract

Stay in one monorepo and map the OpenTelemetry-Java tiering pattern onto [STABILITY.md](../../STABILITY.md) and [.github/workflows/ci.yml](../../.github/workflows/ci.yml):

| Tier | Publishing & Versioning | Compatibility & Opt-In Rule |
| --- | --- | --- |
| **Stable** (`:platform`, `:enforcer` core, future stable adapters) | Clean SemVer on **Maven Central** (and GitHub Packages). | Frozen `checkKotlinAbi` dumps, `verifySupportedApiSurface`, and build-logic guard failing if a Stable module exposes an Experimental/Internal module on its `api` classpath. |
| **Experimental / Preview** (`MazewallProcess` Stage 0, future unstable adapters) | `-alpha` / `-beta` versions on Maven Central / GitHub Packages. | Dual opt-in for experimental `:enforcer` APIs: `@MazewallExperimental` (`@RequiresOptIn(ERROR)` for Kotlin) + `@ApiStatus.Experimental` (`compileOnly("org.jetbrains:annotations:...")` `>= 17.0`; `verifySupportedApiSurface` permits `CLASS`-retention JetBrains annotations) — never KDoc-only. |
| **Internal R&D & Demos** (`:demos:*`, `benchmarks/`, research POCs) | Built and verified in CI; zero Maven publication tasks registered. | No ABI stability guarantee; isolated from published artifact closures. |

* **Explicit JDK 25+ (`--release 25`) Floor & Native-Access Ergonomics (JEP 472):** Align all specs and consumer templates to **JDK 25+** (`--release 25` / `-Xjdk-release=25`, matching [AGENTS.md](../../AGENTS.md), [STABILITY.md](../../STABILITY.md), and [enforcer/build.gradle.kts](../../enforcer/build.gradle.kts)) and **Spring Boot 4.x** for incubating Spring integrations. All 5 split packages between `:platform` and `:enforcer` have been eliminated and the runtime modules ship real compiled JPMS `module-info.java` descriptors verified by `:verifyPackageTopology` and `:verifyJpmsModules`, supporting `--enable-native-access=io.mazewall.platform` on `--module-path` alongside `Enable-Native-Access: ALL-UNNAMED` in `MANIFEST.MF` for Fat-JAR apps. Track `aarch64` hardware/CI runtime qualification (`issue-768`) before claiming ARM64/Graviton support (unit-level syscall/layout/BPF metadata is verified on `x86_64`).
* **`jdeps` Dependency Closure Audit (Verified) & Living-Docs Pacing (`ADR-005`):** Audited with `jdeps --multi-release 25`: `io.mazewall.platform` requires only `java.base`, `java.management`, and `kotlin.stdlib`; `io.mazewall.enforcer` requires `io.mazewall.platform`, `io.mazewall.sbob.schema`, `java.base`, `java.logging`, `java.management`, `kotlin.stdlib`, `kotlinx.serialization.core`/`json`, and `snakeyaml-engine` (plus optional `requires static` on `kotlinx.coroutines.core` and `org.jetbrains.annotations`)—with zero `:profiler`, `kotlin-reflect`, Jackson, or Netty runtime coupling. Defer heavy custom dual-language Markdown snippet extraction and full OpenSpec ceremony until Maven Central + `MazewallProcess` enforcement core ship.

### 0.3 Empirical Gradle & CI Build Speedup (Done)

Completed through PR `#672`: `gradle.properties` enables build caching, configuration cache, parallel execution, and memory-bounded workers; `enforcer`, `profiler`, and `portals:runtime` integration suites tune forks via `BuildPolicy`; `:portals:codegen:functionalTest` and `tests/consumers/` stage verified offline Maven repos; Podman/confined caches isolate image-keyed outputs; and `setup-jdk-gradle` isolates `gradle-home-v2` while stripping `mazewall-test-kit` bloat (see [testing-strategy.md](../architecture/testing-strategy.md)). Remaining speculative CI optimizations remain in [IDEAS.md](IDEAS.md#ci--build-performance-deferred-options).

---

## Track 1: `MazewallProcess` Enforcement Core & Launch Wedge (`0.2.0-alpha.1`)

### 1.1 `MazewallProcess` Enforcement Core & Subprocess Profiler (`SUBPROCESS_USER_NOTIF`)

* **`:platform` & `:enforcer` Enforcement Core (Phases 1–4 core — Done in PRs `#628`–`#629`):** Pure-FFM `posix_spawn`, `pidfd_open`/`waitid`, `EPOLLONESHOT`, ELF64 `PT_INTERP`, `MazewallProcess`, `ProcessSandboxSpec`, `SandboxedProcess`, `ProcessNetworkPolicy` (`DenyAll`, `AllowTcpConnect`, `Unrestricted`), `ProcAccess`, `ProcessDegradedPolicy`, `Landlock` char-device/symlink guards, `ReentrantReadWriteLock` migration on `ContainmentStateRegistry`, Seccomp denylist, and kernel regression matrix `T-01`..`T-10`.
* **Standalone Wedge Demo & Consumer / JPMS Verification (Stage 4C):** `:demos:cli-demo:runSubprocessWedgeExample` (`CLONE_NEWUSER`-free native CLI confinement), packaged Java 25 (`ClassFile` experimental annotation check + JPMS `java-jpms`) and Kotlin `2.4.21` (`OPT_IN_USAGE_ERROR` negative check) consumers, and front-door documentation alignment. Standalone spawn-latency microbenchmarks are intentionally deferred while core quality and features lead (steady-state child syscall overhead mirrors containers).
* **Stage 5 — Subprocess `USER_NOTIF` Profiler (`SUBPROCESS_USER_NOTIF` + `T-11`, Done):** Added `@MazewallExperimental` `MazewallProfiler.profileProcess(spec, options)` with `SubprocessIoUringMode` (`DENY` default via `-EPERM` / `ALLOW`), `ProfilingResult.toProcessSandboxSpec` / `ProfileDocument.toProcessSandboxSpec`, `ProcessSandboxCompilation.toDsl()`, pure `SubprocessSpecCompiler` (`/proc` + `/dev/fd` classification, `NOFOLLOW_LINKS` ancestor promotion + Forbidden Promotion Ceiling), `T-11` closed-loop profiling->enforcement integration proof, while keeping `SUBPROCESS_ITERATIVE_LANDLOCK`, `SUBPROCESS_LANDLOCK_AUDIT`, and `SUBPROCESS_EBPF_TIER_E` deferred until demand warrants them.

### 1.2 Explicit v1 Threat Boundaries & Launch Wedge Proof

Keep Track 1 technically honest in `README.md`, `STABILITY.md`, and `GETTING_STARTED.md`:

1. **60-Second Maven Central Quickstart:** One `io.mazewall:enforcer` coordinate + 3-line Java 25 and Kotlin examples for `ProcessLockdown.install(...)` and `MazewallProcess`.
2. **One Killer Standalone Wedge Demo (No Framework Adapter Modules):** Demonstrate `MazewallProcess` confining a real native CLI / local `stdio` MCP binary (`git`, `python3`, or `pdftotext`) inside an unprivileged Linux container with **`CLONE_NEWUSER` disabled** (where `bwrap`, `nsjail`, and rootless Podman fail outright, and plain Java path checks cannot stop native exploits). Do **not** build a `CVE-2026-41863` `Path.resolve` showcase or a DIY L7 HTTP/CONNECT proxy recipe.
3. **Explicit v1 Limitations Table (No Overclaiming):**
   * **Tier 1 `NO_EXEC` mutual exclusion:** `ContainmentChildLaunch.requireUnfiltered` rejects `MazewallProcess` and `:portals` once any Mazewall Seccomp filter is installed on the host JVM.
   * **No `prlimit64` / `setrlimit` resource quotas in v1:** Linux `rlimits` mutate process-wide `signal_struct`, `RLIMIT_NPROC` causes same-UID host JVM self-DoS, and `RLIMIT_AS` breaks V8/Go/JVM runtimes. Fork-bomb and OOM containment require outer container/VM limits or delegated cgroup v2.
   * **No L7 hostname/IP/SSRF filtering in `MazewallProcess`:** `AllowTcpConnect(ports)` filters ports only (ABI v4 / Linux 6.7+) and blocks UDP DNS. Use `DenyAll` + host-mediated fetch, or pair with an external audited egress proxy (Envoy/Squid) + outer `NetworkPolicy`.
   * **OS / glibc / dynamic binary bounds:** Linux-only (`x86_64` qualified); `STRICT` requires `glibc >= 2.34` (`addclosefrom_np`) and outer `close_range`; `#!` shebangs are rejected; `PT_INTERP` pinning is strict only for static binaries (`ld-linux` / `dlopen()` remain confined by the child's Landlock/Seccomp domain).
   * **Honest OWASP Agentic/LLM Matrix:** Link to [ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md) — state plainly that Mazewall enforces OS syscall/VFS blast-radius bounds, not prompt injection, RAG/cache leaks, or authorized L7 API abuse.

---

## Track 2: Demand-Gated Kernel Upgrades & Lean AI Wedge (`0.2.0-beta.1` → `0.2.0`)

Do **not** expand into speculative AI-framework glue before external `MazewallProcess` adoption exists:

* **Explicitly Deferred (Wait for User Pull):**
  * **`:integrations:spring-ai-agent` (`0.8.0`):** Do not chase pre-3.0 experimental churn (mirroring retired `:integrations:koog`).
  * **Published Spring AI `ToolCallback` / MCP `StdioClientTransport` Maven modules:** Keep user-owned glue in docs/examples (`~20` lines calling `MazewallProcess`); before ever publishing an MCP module, check whether upstream MCP Java SDK accepts a `ProcessFactory` / `Supplier<Process>` hook (noting also the enterprise shift to remote Streamable HTTP MCP pods).
  * **Track 2.3 "Agentic Profiler Flavour" (`${session.workspaceDir}` template inference):** Cut fragile heuristic template inference; when profiling is needed, use **Subprocess Substrate Profiling** (`SUBPROCESS_USER_NOTIF` for static binary dependencies only + explicit 2-line code grants for dynamic session directories).

When external `MazewallProcess` usage pulls Track 2 forward, prioritize **high-leverage kernel upgrades** that serve both general JVM workloads and AI agents cleanly:

1. **`SealedProcessSpawner` (Shipped Experimental — Track 2C):** Strictly opt-in pre-lockdown catalog spawner configured before `ProcessLockdown.install(NO_EXEC_HOTSPOT)` (default hard lock preserves `spawnerChannelOpen = false`), spawning one `-Xint` helper over `AF_UNIX` `SOCK_SEQPACKET` with `PR_SET_DUMPABLE = 0`, dual parent-death detection (`SOCK_SEQPACKET` EOF + `pidfd_open`), immutable binary/classpath tree verification, pre-exec Layer 1 Landlock, Layer 1 `TSYNC` W^X Seccomp, dual `(host, helper)` PID/PGID protection, closed algebraic `ArgSlot` validation (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`), `maxConcurrentChildren`/`maxDuration`, per-child exit pipes, and `spawnerChannelOpen` attestation ([proposal-sealed-process-spawner.md](../architecture/proposal-sealed-process-spawner.md), [IDEAS.md](IDEAS.md)). `:portals` worker replenishment and native C/Zig helper swap remain deferred.
2. **Pre-Exec Landlock Inheritance (Shipped) + Codegen-Free `RawPortal` (Shipped Experimental):** Direct `:portals:worker` processes spawn via `:enforcer` pre-exec Landlock (`flags = 0`, `ProcAccess.NONE`, `SO_PEERCRED`, non-`/proc` `getrlimit`, kernel canary probe) + post-boot `TSYNC` `PortalWorkerSeccompComposer`, lifting the direct worker floor to **Linux 5.13+ (ABI v1+)** (`PortalIsolatedLauncherService` stays on ABI v8+ `TSYNC`). Codegen-free `RawPortal` + `RawPortalHandler` (`(toolId, ByteArray, ReadFds) -> ByteArray`) add strict `handlerClasspath` separation, post-Seccomp `URLClassLoader` loading, `RAW_INVOKE` framing, and provenance-bound `ReadFd` isolation ([portals.md](../architecture/portals.md), [IDEAS.md](IDEAS.md)).
3. **Pre-Connected `socketpair` / External UDS Proxy FD (`ProcessNetworkPolicy.PreConnectedProxy` — Shipped Experimental):** Passes one pre-connected blocking `AF_UNIX` `SOCK_STREAM` proxy FD into `MazewallProcess` at child FD `3` (`PreConnectedProxy.SocketPair` exposing Loom-safe half-closeable `SandboxedProcess.proxyChannel`, or `PreConnectedProxy.UnixSocket(path)` connected via `O_PATH | O_NOFOLLOW` + `/proc/self/fd`) while denying `socket()`, `connect()`, `bind()`, `listen()`, `accept*()`, `sendmsg()`, and `sendmmsg()` across all Landlock ABIs v1–v8 and closing `socketpair(SOCK_DGRAM|SOCK_RAW)` and ABI v6–v8 `socket(AF_UNIX)` escapes under `DenyAll` ([IDEAS.md](IDEAS.md)).
4. **Virtual-Thread-Safe Dispatch & Context Propagation (Shipped):** `:integrations:spring:mazewall-spring-boot` (`Spring Boot 4.x`, JDK 25) pairs lock-free `DomainLifecycle.dispatcher()` readiness checks with composable `InvocationContextBridge.andThen(...)` (zero new dependencies; supports allowlisted `micrometer-context-propagation` `ContextSnapshot` composition) on `Thread.ofPlatform()` dispatch boundaries with zero `jdk.VirtualThreadPinned` JFR events across concurrent virtual callers ([README.md](../../integrations/spring/mazewall-spring-boot/README.md), [S3-contract.md](../../integrations/spring/mazewall-spring-boot/S3-contract.md)).

---

## Track 3 (Shipped — Preview): Static Spring Boot Fat-JAR Capability-Ceiling SBoB (`0.3.0-alpha.1`)

Implemented across `:sbob:{annotations,schema,core,runtime,agent,cli,gradle-plugin,spring-boot}` and showcased in `:demos:sbob-demo`:

* Analyzes HotSpot Spring Boot 4 AOT Fat JARs and `EXTRACTED_LAUNCHER` distributions offline using **JDK 25 `java.lang.classfile`**, two-pass RTA with JVMS §5 structural closure, bean-scoped `@Tool`/`@SbobScope`/handler local RTA (`ScopedEntrypoint`), legacy `*-config.json` + unified `reachability-metadata.json`, `audit.boundedLibraryEscapes`, and auto-wired `bootJar` integration to emit SBoB `0.4.0` `RuntimeProfile` YAML + companion `META-INF/sbob/*` allowlists under a fail-closed build & runtime contract — detailed in [proposal-sbob-static-generator.md](../architecture/proposal-sbob-static-generator.md) and the operator guide [sbob-spring-boot.md](../guides/sbob-spring-boot.md).
* Enforces fail-closed escape checks (`Exit Codes 10–25`), `ADR-001` two-stage Landlock-before-Seccomp via `-javaagent` Stage K0 (`NativeLibraryLoadGuard`, `BytecodeGuardEngine`, `SbobAgent`) + Spring Stage K1 ratchet (`SbobStageK1AutoConfiguration`, `SbobStageK1RatchetListener` on `ApplicationReadyEvent` at `Ordered.HIGHEST_PRECEDENCE`), explicit `SbobEnclaveRunner` / `SbobEnclaveDispatcher` ephemeral platform-thread isolation (`ContainedThreadEnclaveExecutor`; `@SbobScope` remains `RetentionPolicy.CLASS` with no Spring AOP auto-interception), offline packaged plugin verification (`tests/consumers/sbob-plugin` via `:sbob:gradle-plugin:functionalTest`), and live Linux kernel verification (`:sbob:agent:kernelCheck` and `:sbob:spring-boot:kernelCheck` covering Spring Boot 4.2 AOT + Tomcat + HikariCP + `sqlite-jdbc`, Jackson 3 DTOs, `ProblemDetail`, and `EXTRACTED_LAUNCHER`). `W2` path-scoped Stage K1 remains locked to **Linux 7.0+ (Landlock ABI v8+ `TSYNC`)**; cryptographic Sigstore certificate-chain/signature verification, offline `--metadata-repo`, and per-task `io_uring` restriction remain deferred.

---

## Track 4 (Partial — Native Image Shipped; Kubescape & eBPF Backlog): `0.3.x`+

* **Rootless CI SBOB export (`RuntimeProfileExporter` in `:profiler`):** Completed (PRs 4A–4C): `:profiler` emits standard SBOB 0.4.0 `RuntimeProfile` YAML manifests from rootless `USER_NOTIF` / `SUBPROCESS_USER_NOTIF` runs without `CAP_SYS_ADMIN` or eBPF (`BillOfBehavior.toRuntimeProfile` / `toRuntimeProfileYaml`), `:enforcer` projects them via `SbobProjector` / `SbobParser.parseToPolicy`, and the legacy private JSON format (`sbob.schema.json` / `BobDeserializer` / `SbobParser.parseJsonToPolicy`) has been retired per [proposal-sbob-spec-interop.md](../architecture/proposal-sbob-spec-interop.md). (Kubescape `k8sstormcenter/bob` `base.yaml` vendor fragments remain future work.)
* **Privileged node-agent HotSpot collector (`profiler/hotspot-agentless` & `profiler/jvm-enricher`):** Keep distinct from rootless SBoB export. Its goal is **Kubescape integration** that incrementally accumulates a full SBoB across cluster lifetime rather than capturing 100% of syscalls in one short run, with future focus on capturing **rarer calls and stacktraces** cleanly over time. The standalone two-container [`profiler/jvm-enricher`](../../profiler/jvm-enricher/README.md) (`mw-jvm-enricher` + unprivileged `mw-kubescape-merge` with live `--kubescape-join`, adaptive ephemeral collapse, `manifest.json` + `export` CLI, and opt-in loopback artifacts server) passes the 65s containerized local soak (`ratio=0.999`, `177.9 MiB` reader RSS) and live MicroK8s `v1.35.6` + Kubescape `1.43.0` verification, with the 3-stage upstreaming order ready once external validation pulls it; `profiler/hotspot-agentless` is maintenance-frozen and excluded from Dependabot (`issue-20261019-071745-155` / `issue-20261003-180846-912` remain deferred on Track 4).
* **GraalVM Native Image static SBoB (Shipped — Preview):** Path A (`ExplodedAotUniverse`), Path B (`Feature.afterAnalysis` points-to oracle in `:sbob:graalvm-feature` with `SvmCFunctionSinkCatalog`, `MazewallForeignAccessFeature`, live `:sbob:graalvm-feature:liveGraalvmTest`), `NativeBinarySealer` (`.note.sbob` / `.sbob-seal`), symlink-aware `SealVerifier` (`/proc/self/exe`), and `SbobNativeBootstrap.engageFromSelfExecutable` / `SbobNativeApplicationContextInitializer` — detailed in [proposal-sbob-graalvm-native.md](../architecture/proposal-sbob-graalvm-native.md).

---

## Verified Repository Baseline Snapshot (2026-12-18)

| Area | Verified On-Disk State | Action Required |
| --- | --- | --- |
| **Publishing & Onboarding** | `:platform`, `:enforcer`, `:profiler`, and `:sbob:*` publish locally/GitHub Packages (`sbob-*` coordinates on new SBoB modules, `:sbob:schema` preserved as `schema`); `SECURITY.md` in place; releases are held while focusing on quality & features. | Revisit remote releases (`issue-20261120-122430-554` / `IDEAS.md`) after Maven Central readiness finalizes. |
| **Retired Modules Cleanup** | `:lockdown` and `:integrations:koog` removed; `ProcessLockdown` lives in `:enforcer`; front-door and tooling docs aligned on `:enforcer`. | Maintain clean module boundaries. |
| **Runtime & Kernel Floor** | `enforcer/build.gradle.kts` and `STABILITY.md` require **JDK 25 (`--release 25`)** and qualify **Linux `x86_64`** only (`aarch64` hardware/CI qualification deferred under `issue-768`); direct `:portals` workers (including `RawPortal`) run on **Linux 5.13+ (ABI v1+)** via pre-exec Landlock while `PortalIsolatedLauncherService` stays on **Linux 7.0+ (ABI v8)** until isolated pre-exec wiring. | Qualify `aarch64` on ARM64 runners when available. |
| **`MazewallProcess`, Hardening & CI** | Phases 1–4 + `T-01`..`T-11` (`SUBPROCESS_USER_NOTIF`), `PreConnectedProxy` (`socketpair`/UDS), pre-exec `:portals` Landlock, `RawPortal`, `SealedProcessSpawner` (`#706`), `MAZEWALL_STRICT` `CLONE_THREAD` (`#708`), Spring virtual-thread dispatch (`#709`), and SBoB Waves 1–4 (`:sbob:runtime`, `:sbob:agent`, `:sbob:spring-boot`, `:demos:sbob-demo`, live `:sbob:agent:kernelCheck` & `:sbob:spring-boot:kernelCheck`) complete; Detekt warning inventories across all modules are `0`; `docs/internals/backlog/` has `0` open issues. | Maintain `0`-warning Detekt ratchets and deliver remaining Track 4 items when demand pulls them. |
| **CI, JPMS & SBoB Schema** | Standard SBOB v0.4.0 `RuntimeProfile` YAML interop shipped and legacy `sbob.schema.json` retired (PRs 4A–4C); compiled JPMS `module-info.java` descriptors and `:verifyJpmsModules` cover `:platform`, `:enforcer`, `:profiler`, `:portals:{runtime,worker}`, and `:sbob:{annotations,schema,core,runtime,agent}`. | Keep `tests/consumers/` offline-hardened and maintain JPMS encapsulation & zero split packages. |
