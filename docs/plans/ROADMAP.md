---
document_type: strategy_roadmap
title: "Mazewall Master Strategy & OpenSpec Roadmap"
status: active
date: 2026-12-14
scope: strategy
---

# Mazewall Master Strategy & OpenSpec Roadmap

> [!NOTE]
> **2026-12-16 Revision:** Releases and standalone benchmarks are intentionally held while focusing on quality, architecture hardening, and core capabilities (Stage 5 `:profiler` `SUBPROCESS_USER_NOTIF` (`T-11`) merged in PR `#640`; offline TestKit Maven repo merged in PR `#641`; keeping `:portals` on Linux 7.0+ ABI v8 for now). Prioritize foundation hardening—Tier E eviction into `:profiler-tier-e`, Detekt burn-down & cognitive-complexity enforcement, test-suite sanity/de-reflection, and CI reliability—before Track 2/4 features. Hold Maven Central publishing until core `:platform`/`:enforcer` APIs stabilize; lock **JDK 25+ (`--release 25`)** as the explicit runtime floor, reconcile completed `:lockdown` / `:integrations:koog` removals, and keep AI-framework adapters deferred behind real external demand. See [ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md) for the OWASP Agentic (2026) / LLM (2025) and competitive analysis.

This roadmap consolidates Mazewall's active tracks grounded in the actual repository state (`io.mazewall.*`, **JDK 25+ / `--release 25` / `-Xjdk-release=25`**, Linux `x86_64` qualified today with `aarch64` tracked under `issue-768`, `:platform` owning all FFM code, `explicitApi()`, `checkKotlinAbi`, `verifySupportedApiSurface`, and `verifyPackageTopology`).

---

## Sequencing Overview

Ship in **focused order** so external users can resolve `:enforcer` from Maven Central and run `MazewallProcess` before expanding into AI-framework integrations or adjacent products:

| Track | Primary Focus | Target Release / Gate | Why This Order |
| --- | --- | --- | --- |
| **Track 0** | **GitHub Packages preview hardening**, leftover `lockdown/` & `integrations/koog/` cleanup, JPMS + `sbob.schema.json` + doc drift fixes, CI/Gradle speedup | `0.2.0-SNAPSHOT` (GitHub Packages) → hold Maven Central until core APIs/architecture stabilize | Stabilizes package structure, JPMS metadata, and developer preview consumption on GitHub Packages before locking immutable Maven Central coordinates. |
| **Track 1** | **`MazewallProcess` enforcement core (Phases 1–4 only)** + zero-profiling presets + honest README/OWASP/K8s proof | `0.2.0-alpha.1` (Preview) | Delivers immediate sub-ms, `CLONE_NEWUSER`-free OS confinement for CLI binaries and offline `stdio` MCP tools without framework churn or profiler bloat. |
| **Track 2 (Demand-Gated)** | **High-leverage kernel upgrades & lean AI wedge** (`SealedProcessSpawner`, Pre-Exec Landlock `RawPortal`, Subprocess Substrate Profiling) — adapters only if pulled by users | `0.2.0-beta.1` → `0.2.0` | Avoids repeating `:integrations:koog` churn while fixing the real structural gaps (`NO_EXEC` coexistence, Linux 7.0+ Portal gate, static substrate discovery). |
| **Track 3 (Frozen)** | Deterministic Static Spring Boot Fat-JAR Capability-Ceiling SBoB | `0.3.0-alpha.1` (Deferred) | Multi-engineer SAST surface; frozen until Maven Central + `MazewallProcess` have real external users. |
| **Track 4 (Frozen)** | Rootless Kubescape `base.yaml` SBoB fragments + `hotspot-agentless` eBPF bridge + GraalVM Native Image | `0.3.x` / `0.4.x` (Deferred) | Frozen until the core JVM wedge has proven external adoption. |

---

## Track 0: Core Stabilization, Cleanup, Release Tiers & CI Speedup

### 0.1 Hold Maven Central Until Core APIs Stabilize

* **Hold Maven Central publication until `:platform`, `:enforcer`, and `MazewallProcess` APIs are stable:** Keep `0.2.0-SNAPSHOT` and `-alpha` developer preview publishing on GitHub Packages in the meantime, while completing `SECURITY.md` disclosure routing and tracking Sonatype Central namespace readiness (`issue-20261120-122430-554` / `IDEAS.md`) for when core packages freeze.
* **Reconcile already-completed `:lockdown` and `:integrations:koog` removals:** Repo inspection confirmed `:lockdown` and `:integrations:koog` are already removed from [settings.gradle.kts](../../settings.gradle.kts) and [.github/workflows/ci.yml](../../.github/workflows/ci.yml), `ProcessLockdown` already lives in [ProcessLockdown.kt](../../enforcer/src/main/kotlin/io/mazewall/enforcer/api/ProcessLockdown.kt), and `Publish Verified Packages` already targets `:platform`, `:enforcer`, and `:profiler`. Clean up the residual untracked/stale `lockdown/build/` and `integrations/koog/build/` directories, remove lingering `:lockdown` / Koog doc references, and pivot `README.md` cleanly to `:enforcer`.
* **Quarantine experimental features and fix doc drift:**
  * Remove experimental **Stacktrace-Enforced Scoping** (`vfork` / `Thread.getStackTrace()` and unimplemented live-stack hooks) from the `README.md` front door so evaluators do not mistake it for a supported boundary.
  * Fix the KDoc/doc omission in `ProcessPolicies.kt`, `README.md`, and [security-model.md](../architecture/security-model.md) where `denyProcessCreation` / `NO_EXEC_HOTSPOT` lists `execve`, `execveat`, and `memfd_create` without mentioning `io_uring_setup` and `io_uring_enter` (which are already blocked).
  * Reconcile and fix `enforcer/src/main/resources/sbob.schema.json` (invalid uppercase Draft-07 types `"OBJECT"`, `"STRING"`, `"ARRAY"`, `"BOOLEAN"` and drift from `ProfileDocument.toJson()`).
  * Document the **Kubernetes `Localhost` seccomp profile prerequisite** upfront (allowing `seccomp(2)` and `close_range` + `allowPrivilegeEscalation: false` via Security Profiles Operator / DaemonSet), and note honestly that managed serverless runtimes that forbid custom node seccomp profiles are unsupported.

### 0.2 Single-Monorepo Release Tiers & JDK 25 Contract

Stay in one monorepo and map the OpenTelemetry-Java tiering pattern onto [STABILITY.md](../../STABILITY.md) and [.github/workflows/ci.yml](../../.github/workflows/ci.yml):

| Tier | Publishing & Versioning | Compatibility & Opt-In Rule |
| --- | --- | --- |
| **Stable** (`:platform`, `:enforcer` core, future stable adapters) | Clean SemVer on **Maven Central** (and GitHub Packages). | Frozen `checkKotlinAbi` dumps, `verifySupportedApiSurface`, and build-logic guard failing if a Stable module exposes an Experimental/Internal module on its `api` classpath. |
| **Experimental / Preview** (`MazewallProcess` Stage 0, future unstable adapters) | `-alpha` / `-beta` versions on Maven Central / GitHub Packages. | Dual opt-in for experimental `:enforcer` APIs: `@MazewallExperimental` (`@RequiresOptIn(ERROR)` for Kotlin) + `@ApiStatus.Experimental` (`compileOnly("org.jetbrains:annotations:...")` `>= 17.0`; `verifySupportedApiSurface` permits `CLASS`-retention JetBrains annotations) — never KDoc-only. |
| **Internal R&D & Demos** (`:demos:*`, `benchmarks/`, research POCs) | Built and verified in CI; zero Maven publication tasks registered. | No ABI stability guarantee; isolated from published artifact closures. |

* **Explicit JDK 25+ (`--release 25`) Floor & Native-Access Ergonomics (JEP 472):** Align all specs and consumer templates to **JDK 25+** (`--release 25` / `-Xjdk-release=25`, matching [AGENTS.md](../../AGENTS.md), [STABILITY.md](../../STABILITY.md), and [enforcer/build.gradle.kts](../../enforcer/build.gradle.kts)) and **Spring Boot 4.x** for incubating Spring integrations. All 5 split packages between `:platform` and `:enforcer` have been eliminated and the 5 runtime modules (`:platform`, `:enforcer`, `:profiler`, `:portals:runtime`, `:portals:worker`) now ship real compiled JPMS `module-info.java` descriptors verified by `:verifyPackageTopology` and `:verifyJpmsModules`, supporting `--enable-native-access=io.mazewall.platform` on `--module-path` alongside `Enable-Native-Access: ALL-UNNAMED` in `MANIFEST.MF` for Fat-JAR apps. Track `aarch64` CI/runtime qualification (`issue-768`) before claiming ARM64/Graviton support.
* **Lightweight living-docs pacing (`ADR-005`):** Keep durable specs in `docs/architecture/*.md` + `proposal-*.md` and actionable tasks in hot-only `docs/internals/backlog/issue-*.md` (enforced by `validateDocRefs` and `validateBacklog`), and run a `jdeps` / `-verbose:class` closure audit before `0.2.0-beta.1` to keep `:enforcer` lean. Defer heavy custom dual-language Markdown snippet extraction and full OpenSpec ceremony until Maven Central + `MazewallProcess` enforcement core ship.

### 0.3 Empirical Gradle & CI Build Speedup

Repo inspection confirmed `gradle.properties` already enables caching, configuration cache, `parallel=true`, and `workers.max=2`, and `enforcer`/`profiler` `integrationTest` already use `forkEvery = 0` (`portals/runtime/build.gradle.kts` remains `forkEvery = 1`). Address the remaining measured bottlenecks in [.github/workflows/ci.yml](../../.github/workflows/ci.yml):

* Run `./gradlew :unitCheck --profile` on host/CI to isolate remaining configuration-cache and build-cache misses.
* Apply the `:portals:codegen`-only Yarn Audit fix (`YARN_PACKAGE_JSON_MISSING`), decouple `buildLogicCheck` from serializing unrelated host `check` tasks (`mustRunAfter(":buildLogicCheck")`), and bridge the host↔container compilation cache (`core-integration-compile-*`) so Podman `:kernelCheck` reuses host compilation outputs.
* Relax `forkEvery = 1` on `portals:runtime` tests that do not mutate process-wide state, keeping `integrationTestFreshJvm` strictly for `TSYNC`/`USER_NOTIF` process-wide tests and PITest in its separate PR lane.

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

1. **`SealedProcessSpawner` (Opt-In Pre-Lockdown Helper):** Strictly opt-in and explicitly configured before `ProcessLockdown.install(NO_EXEC_HOTSPOT)` (default hard lock preserves zero process creation), spawning one minimal helper executable via `posix_spawn` with helper-side Landlock/Seccomp ceilings, immutable argv/env templates, host-VFS overwrite protection, and `spawnerChannelOpen` attestation to close confused-deputy vectors ([IDEAS.md](IDEAS.md)). Restores Tier 1 `NO_EXEC` on host JVMs that spawn `MazewallProcess` or replace `:portals` workers.
2. **Pre-Exec Landlock Inheritance + Codegen-Free `RawPortal` for `:portals`:** Spawn `:portals:worker` via `MazewallProcess`'s `posix_spawn` so Landlock inherits across all worker HotSpot threads on **Linux 5.13+ (ABI v1)** instead of gating every broker mode on **Linux 7.0+ (ABI v8 `TSYNC`)**, and add a raw `(toolId, ByteArray, ReadFds) -> ByteArray` entrypoint requiring zero Gradle KotlinPoet codegen ([IDEAS.md](IDEAS.md)).
3. **Pre-Connected `socketpair` Proxy FD (if L7 egress proxying is pulled):** Pass a pre-connected UDS proxy FD into `MazewallProcess` while keeping `socket(AF_UNIX)` and `AF_INET`/`AF_INET6` denied, avoiding ABI v6–v8 pathname-socket exposure ([IDEAS.md](IDEAS.md)).
4. **Virtual-Thread-Safe Dispatch & Context Propagation:** Keep `:integrations:spring:mazewall-spring-boot` (`Spring Boot 4.x`, JDK 25) aligned with `InvocationContextBridge` / `micrometer-context-propagation` on `Thread.ofPlatform()` dispatch boundaries without pinning Virtual Thread carriers.

---

## Track 3 (Frozen): Static Spring Boot Fat-JAR Capability-Ceiling SBoB (`0.3.0-alpha.1`)

Frozen until Maven Central + `MazewallProcess` have active external users. When thawed:

* Analyze HotSpot Spring Boot Fat JARs offline using `processAot`, **JDK 25 `java.lang.classfile`**, two-pass RTA, and unified `reachability-metadata.json` to emit SBoB `0.4.0` `RuntimeProfile` + companion JVM allowlists under a fail-closed build & runtime contract — detailed in [proposal-sbob-static-generator.md](../architecture/proposal-sbob-static-generator.md).
* Fail CI SBoB generation on unbounded `Class.forName` / FFM `Linker.downcallHandle` / unmodeled `ACC_NATIVE` / unsafe Jackson default typing, and enforce `ADR-001` two-stage Landlock-before-Seccomp (`premain` Stage K0 + `ApplicationReadyEvent` Stage K1 with Servlet/WebFlux traffic & MQ gates).

---

## Track 4 (Frozen): Kubescape `base.yaml`, `hotspot-agentless` & GraalVM Backlog (`0.3.x`+)

Frozen until Tracks 0–1 land external adoption:

* **Rootless CI SBOB export (`RuntimeProfileExporter` in `:profiler`):** Completed (PRs 4A–4C): `:profiler` emits standard SBOB 0.4.0 `RuntimeProfile` YAML manifests from rootless `USER_NOTIF` / `SUBPROCESS_USER_NOTIF` runs without `CAP_SYS_ADMIN` or eBPF (`BillOfBehavior.toRuntimeProfile` / `toRuntimeProfileYaml`), `:enforcer` projects them via `SbobProjector` / `SbobParser.parseToPolicy`, and the legacy private JSON format (`sbob.schema.json` / `BobDeserializer` / `SbobParser.parseJsonToPolicy`) has been retired per [proposal-sbob-spec-interop.md](../architecture/proposal-sbob-spec-interop.md). (Kubescape `k8sstormcenter/bob` `base.yaml` vendor fragments remain future work.)
* **Privileged node-agent HotSpot collector (`profiler/hotspot-agentless` & `profiler/jvm-enricher`):** Keep distinct from rootless SBoB export. Its goal is **Kubescape integration** that incrementally accumulates a full SBoB across cluster lifetime rather than capturing 100% of syscalls in one short run, with future focus on capturing **rarer calls and stacktraces** cleanly over time. The standalone two-container [`profiler/jvm-enricher`](../../profiler/jvm-enricher/README.md) (`mw-jvm-enricher` + unprivileged `mw-kubescape-merge`) implementation and 65s containerized local soak (`ratio=0.999`, `185.2 MiB` reader RSS) are complete on disk with the 3-stage upstreaming order ready once external validation pulls it; `profiler/hotspot-agentless` native bundle qualification and upstream Kubescape acceptance (`issue-20261019-071745-155` / `issue-20261003-180846-912`) remain deferred on Track 4.
* **GraalVM Native Image static SBoB:** Path A (exploded AOT classpath mode via `ExplodedAotUniverse`) + Path B (hosted `Feature.afterAnalysis` points-to oracle, `SvmCFunctionSinkCatalog`, `MazewallForeignAccessFeature`, `W^X` `PROT_EXEC` lockdown) — detailed in [proposal-sbob-graalvm-native.md](../architecture/proposal-sbob-graalvm-native.md).

---

## Verified Repository Baseline Snapshot (2026-12-16)

| Area | Verified On-Disk State | Action Required |
| --- | --- | --- |
| **Publishing & Onboarding** | `:platform`, `:enforcer`, `:profiler` publish locally/GitHub Packages only; `SECURITY.md` in place; evaluators need `git clone`, JDK 25, and Clang BPF. Releases are held while focusing on quality & features. | Revisit remote releases (`issue-20261120-122430-554` / `IDEAS.md`) after core APIs & modular split stabilize. |
| **Retired Modules Cleanup** | `:lockdown` and `:integrations:koog` removed; `ProcessLockdown` lives in `:enforcer`; `README.md` focused on `:enforcer`. | Maintain clean module boundaries as Stage 5 lands. |
| **Runtime & Kernel Floor** | `enforcer/build.gradle.kts` and `STABILITY.md` require **JDK 25 (`--release 25`)** and qualify **Linux `x86_64`** only (`aarch64` deferred under `issue-768`); `:portals` stays on **Linux 7.0+ (ABI v8)** for now. | Align downstream docs; qualify `aarch64`; keep `RawPortal` pre-exec Landlock in backlog (`IDEAS.md`). |
| **`MazewallProcess` & Stage 5** | Phases 1–4 + security regression matrix `T-01`..`T-11` merged through PR `#640`; Stage 4C & Stage 5 (`:profiler` `SUBPROCESS_USER_NOTIF`) complete; `docs/internals/backlog/` has 0 open issues. | Complete foundation hardening (Tier E eviction, Detekt/cognitive complexity, test sanity, CI hardening) before deferred `SealedProcessSpawner` / Track 2 work. |
| **CI, JPMS & SBoB Schema** | Hardening backlog cleared (`8/8` resolved); offline TestKit Maven repo landed in PR `#641`; standard SBOB v0.4.0 `RuntimeProfile` YAML interop shipped and legacy private `sbob.schema.json` / `BillOfBehavior` JSON retired (PRs 4A–4C); all runtime modules ship verified JPMS `module-info.java` descriptors. | Keep `tests/consumers/` offline-hardened, maintain JPMS encapsulation & zero split packages, and isolate frozen Tier E out of `:profiler`. |
