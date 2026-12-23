# Mazewall Future Ideas & Unscheduled Enhancements

Unscheduled enhancements and exploratory R&D ideas live here instead of occupying active slots in [docs/internals/backlog/](../internals/backlog/) (which is hot-only for actionable open/blocked bugs and debt). Historical resolved issues referenced below are preserved in Git history at tag `archive/pre-doc-prune`.

## Core Containment & Architecture (Tracks 1–3)

- **Static AOT reachability assessment for thread-containment eligibility** — Evaluate whether AOT/bytecode reachability analysis can certify when in-process thread containment is sound (`issue-20260807-210802` at `archive/pre-doc-prune`).
- **Live listener proxy + FD-injection design** — Explore combining `SECCOMP_RET_USER_NOTIF` `ADDFD` proxying with verified stacktrace scoping beyond `MazewallProcess` (`issue-068` at `archive/pre-doc-prune`).
- **Owned dedicated-worker contained executor lifecycle** — Allow contained executors to own dedicated worker threads once maintainer threat-vs-maintenance review justifies seccomp-thread lifetime risk (`issue-20260808-032520` at `archive/pre-doc-prune`).
- **Older-kernel policy fallbacks** — Document and support controlled capability negotiation for older Linux kernels below mainline ABI baselines (`issue-20261120-170411-175` at `archive/pre-doc-prune`).
- **Controlled worker spawning (`MazewallProcess` / `clone3`)** — Support finely scoped child-process spawning with bounded privileges inside workers (`issue-20261120-170351-396` at `archive/pre-doc-prune`).
- **Smaller worker authority & stronger identity isolation** — Further shrink ambient worker privileges and isolate worker OS identities (`issue-059`, `issue-619` at `archive/pre-doc-prune`).
- **Additional CPU architectures (`s390x`, `ppc64le`, `riscv64`)** — Expand `Arch` syscall metadata and BPF conformance when CI runners exist (`issue-20260823-172004` at `archive/pre-doc-prune`).
- **Maven Central namespace publication (`issue-20261120-122430-554`)** — Publish `io.mazewall:platform`, `io.mazewall:enforcer`, and `io.mazewall:profiler` once core APIs and `MazewallProcess` architecture stabilize.
- **`SealedProcessSpawner` (Shipped Experimental — Track 2C)** — Strictly opt-in pre-lockdown binary-catalog spawner (`SealedProcessSpawner`, `SealedCommandTemplate`, `ArgSlot`) restoring `MazewallProcess` under Tier 1 `NO_EXEC_HOTSPOT` while preserving `spawnerChannelOpen = false` as the default hard lock and attesting `spawnerChannelOpen = true` on `ProcessLockdown.Installation` when active ([proposal-sealed-process-spawner.md](../architecture/proposal-sealed-process-spawner.md), [ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md)). *Deferred follow-ups:* `:portals` worker replenishment and replacing the `-Xint` pure-JVM helper with a native C/Zig helper over the same internal `SOCK_SEQPACKET` wire protocol.
- **Pre-connected `socketpair` proxy FD for `MazewallProcess` (Shipped Experimental — Track 2A)** — `ProcessNetworkPolicy.PreConnectedProxy` (`SocketPair` via Loom-safe `SubprocessChannel` on `SandboxedProcess.proxyChannel`, and `UnixSocket(path)` via `O_PATH | O_NOFOLLOW` + `/proc/self/fd`) delivers one pre-connected blocking `AF_UNIX` `SOCK_STREAM` FD at child FD `3` while keeping `socket()`, `connect()`, `bind()`, `listen()`, `accept*()`, `sendmsg()`, and `sendmmsg()` denied across all Landlock ABIs ([ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md)).

## Process Portals Post-M1 Roadmap (Track 4+)

- **GraalVM Native Image backend** — Build native-image worker and static capability-ceiling support (`issue-782` at `archive/pre-doc-prune`).
- **Bounded Portal batching** — Support explicit batch contracts over Portal RPC (`issue-291` at `archive/pre-doc-prune`).
- **Portal codec & transport optimization** — Measure and reduce codec/transport latency and evaluate schema-backend alternatives (`issue-201`, `issue-684` at `archive/pre-doc-prune`).
- **Immutable bulk-input transport** — Evaluate read-only shared/bulk input passing for large Portal payloads (`issue-452` at `archive/pre-doc-prune`).
- **Live resource remote handles** — Represent stateful host/worker resources across Portal RPC boundaries (`issue-008` at `archive/pre-doc-prune`).
- **Passive Java record DTO allowlist & constructor equivalence** — Tighten codegen DTO reconstruction guarantees (`issue-274`, `issue-457` at `archive/pre-doc-prune`).
- **Micronaut JSON HTTP pilot & Spring Jackson assessment** — Intercept one finite HTTP JSON body via Micronaut first, then evaluate Spring Jackson (`issue-388`, `issue-106` at `archive/pre-doc-prune`).
- **Pre-exec Landlock inheritance & codegen-free `RawPortal` (Shipped Experimental — Track 2B)** — Direct `:portals:worker` processes spawn via pre-exec Landlock + `TSYNC` Seccomp (Linux 5.13+ / ABI v1+), and `RawPortal` + `RawPortalHandler` provide a codegen-free `(toolId, ByteArray, ReadFds) -> ByteArray` entrypoint with split `--raw-classpath`, post-Seccomp `URLClassLoader`, and provenance-enforced `ReadFd` transfers ([portals.md](../architecture/portals.md)). *Deferred `RawPortal` enhancements:* `diagnostics()`, `denialObservation`, `STATEFUL_SINGLETON` mode, and `PortalIsolatedLauncherService` raw-mode support.

## Profiler, Benchmarking & DX

- **Security-oriented profiling harness** — Automated adversarial workload fuzzing to harden profiler coverage before enforcement (`issue-295` at `archive/pre-doc-prune`).
- **Coroutine/structured-concurrency daemon refactor** — Only revisit if blocking I/O or `io_uring` bottlenecks appear in `:profiler` daemon (`issue-019` at `archive/pre-doc-prune`).
- **Packaged app adoption & containment cost benchmark** — Measure realistic end-to-end containment overhead once Track 1–2 APIs settle (`issue-805` at `archive/pre-doc-prune`).
- **Unfamiliar-developer feature tour rehearsal** — Live DX walkthrough of docs, quickstart, and examples after Track 0–2 stabilization (`issue-256` at `archive/pre-doc-prune`).
- **Subprocess substrate profiling (`SUBPROCESS_USER_NOTIF`)** — Profile static binary dependencies once while passing dynamic session paths explicitly in code, superseding "Agentic Profiler Flavour" path-template inference ([ai-agent-threat-coverage-and-strategy.md](../internals/research/ai-agent-threat-coverage-and-strategy.md)).

## Kotlin API Ergonomics (Long-Term)

- **Algebraic policy composition (`Semigroup`/`Monoid`)** — Explore formalizing policy combination laws (`issue-012` at `archive/pre-doc-prune`).
- **Phantom types for sandboxed thread-pool constraints** — Compile-time separation of thread containment tokens (`issue-028` at `archive/pre-doc-prune`).
- **Context parameters for memory & engine scopes** — Re-evaluate once Kotlin `-Xcontext-parameters` stabilizes without hurting Java 22 interop (`issue-071` at `archive/pre-doc-prune`).
- **Explicit capability/provider DI and pure overloads for singleton registries** — `Platform`, `RealPlatformProvider`, `InstallationAssessor`, and `ContainmentStateRegistry.mergeStates` now expose pure `internal` DI/provider overloads without mutating process-wide singletons; remaining full `LinuxNative` / `ContainmentStateRegistry` instance injection for remaining tests and Lincheck model checking remains deferred until needed.
- **Modular experimental artifacts & JPMS split (3-axis modularity policy settled)** — Keep `@MazewallExperimental` (`@RequiresOptIn(ERROR)`) + `@ApiStatus.Experimental` pre-1.0 for active graduating APIs (`MazewallProcess`, subprocess profiling) inside their target modules without fragmenting core `:enforcer`/`:profiler` coordinates or breaking JPMS packages; extract frozen ballast (`:profiler-tier-e`) out of `:profiler` behind an opt-in build flag; reserve separate published artifacts post-1.0 for optional sidecar capabilities or heavy third-party dependency boundaries (`:portals:*`, `:integrations:*`).

## Deferred Tooling, Static Analysis & Architecture Visualization

*Deferred — do not implement yet; adopt only when an explicit trigger below is hit:*

- **Architecture-as-code diagrams (`LikeC4` / `D2`)** — Revisit if the Mermaid system-boundary diagram in `docs/architecture/overview.md` plus the PlantUML sequence SVGs in `docs/diagrams/` stop scaling across multi-process Portal/sandbox views. Do not reintroduce auto-dumped PlantUML class diagrams.
- **Static analysis & concurrency verification linters:**
  - **JetBrains Qodana (`qodana-jvm-community`)** — Catches deeper IntelliJ K2 semantic/DFA inspections beyond Detekt, fitting best later as a non-blocking weekly/`master`-only advisory job once JDK 25 / Kotlin 2.4.21 image support is verified (avoiding heavy container overhead on PR critical paths). Meanwhile, enforce `CognitiveComplexMethod` on PRs via Detekt.
  - **Semgrep OSS** — Cross-language custom AST rules spanning Kotlin, Java, C, and Go (`FFI` / `seccomp` / `fork` patterns) where `ast-grep` local scans are insufficient.
  - **JetBrains Lincheck** — Covers multithreading/concurrency interleavings only (not a general quality substitute); requires `org.jetbrains.lincheck:lincheck:4.0` (ASM 9.9+ for JDK 25) with JaCoCo disabled on the `concurrencyTest` task, and extracting pure non-singleton FFM-free state tables (`ContainmentStateRegistry`, `FdEpoch`, `ListenerFdSlot`, `SubprocessEpollPoller` queue) before model-checking.
  - **GitHub CodeQL** — Automated multi-language dataflow taint/security scanning for JVM + C/C++ + Go once repository CI stabilizes around Maven Central releases.
- **Structured specification workflow (`OpenSpec`)** — Defer full `openspec/changes/` ceremony until breaking cross-module RFCs or regular external contributors justify the extra process overhead beyond `docs/architecture/proposal-*.md`.

## CI & Build Performance (Deferred Options)

*Deferred — revisit only when an explicit bottleneck trigger below is hit:*

- **Split `baseline-kernel` into 2 parallel CI jobs (`enforcer+platform` vs `profiler+portals`)** — Could shave ~2–3m off the critical path, at the cost of an 8th required lane (`scripts/ci_required_gate.py`, branch rules, docs) and doubled ~2 GB container/Gradle cache restores + duplicate compilation. *Revisit trigger:* warm `baseline-kernel` stays `> 9m` after removing `assemble` and raising `--max-workers=3`.
- **Decouple `build-logic` from root `gradle/libs.versions.toml`** — Keeps monorepo build caches warm on root catalog edits, at the cost of dual Kotlin/plugin version truth and Dependabot complexity. *Revisit trigger:* weekly catalog churn dominates CI runner minutes.
- **Parallelize/batch `:portals:runtime:integrationTest` (`forkEvery = 1, maxParallelForks = 1`)** — Could cut portal integration from ~5m → ~2m, requiring a per-class audit of all 14 portal integration tests for seccomp/cgroup/worker-spawn isolation. *Revisit trigger:* `:portals:runtime:integrationTest` remains the sole tail straggler in `baseline-kernel`.
- **Cross-job JaCoCo `.exec` artifact passing (`core-quality` → `baseline-kernel`) for remaining unit suites** — Phase 2 already eliminated duplicate unit tests in `:kernelCheck` for zero-kernel (`:portals:codegen`) and equal-floor modules (`:enforcer`, `:profiler`, `:platform`, `:portals:worker`); only `:platform:test` (C ABI/unit-seam coverage in `:jacocoPlatformKernelReport`) and `:portals:runtime:test` (`0.70` combined vs `0.60` unit floor) still run in Podman. Passing `.exec` artifacts or replacing `:portals:runtime`'s combined floor with kernel-only class rules remains deferred because `needs: [core-quality]` would serialize the two longest lanes unless backed by a remote Gradle Build Cache. *Revisit trigger:* remote Gradle Build Cache adoption or `:platform:test`/`:portals:runtime:test` becoming a material Podman tail.
- **Raise `BuildPolicy.adaptiveUnitTestForks` on CI from `1` → `2` (or scope 2 forks to `:enforcer:test`)** — Trims per-module unit-test tails, at the risk of JVM/memory oversubscription, JaCoCo `test.exec` lock contention, and `AgentHttpCompatibilityTest` 3000ms timing flakes when combined with 4 Gradle workers. Deferred pending post-Phase-2 `DeploymentOriginBootTest` measurements. *Revisit trigger:* `Core Host Quality` stays `> 6m` after scaling CI `maxWorkerCount = 4` and optimizing `DeploymentOriginBootTest`.
- **Internal FFM wrappers (`DirFd`, `MmapBacking`, typed `FdPair`)** — Replace raw `AT_FDCWD`/fd integers and `mmap` backing args across `:platform` / `:enforcer` once adopted end-to-end in a dedicated refactor so no unused types sit in `:platform`.
- **Public-API `PolicyScope` / `PreparedLandlock` / `SocketHelperPool` split** — Follow-up breaking/major-version cleanup to collapse `PreparedLandlock`'s parallel mutable fields and split `SocketHelperPool` Legacy vs PrestartedConfined state into dedicated classes.
- **Deferred internal FSM collapses & residual leak surfaces (post-Round-2)** — `OwnedDomain`, `SocketHelperPool`, and `LegacyAcquisition` remain deferred from Round 2. Residual native/process surfaces outside `NativeArena`/`NativeMapping`/`FdEpoch`/`SubprocessPipeCleaner` include pre-existing `:enforcer:test` fixture leaks (`issue-20261223-013821-430`), Spring Boot demo/integration `descendants` opt-outs for the JVM-lifetime singleton `ProfilerDaemon`, and future upstream Linux syscalls / per-task `io_uring` restrictions (replacing static deny lists when kernel support lands).
