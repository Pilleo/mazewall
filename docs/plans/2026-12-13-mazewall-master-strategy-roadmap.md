---
document_type: strategy_roadmap
title: "Mazewall Master Strategy & OpenSpec Roadmap"
status: active
date: 2026-12-13
scope: strategy
---

# Mazewall Master Strategy & OpenSpec Roadmap

This roadmap consolidates every active Mazewall track—developer workflow, build velocity, release consolidation, `MazewallProcess`, Spring AI / Agentic profiles, deterministic Fat-JAR SBoBs, and Go/Kubescape alignment—grounded in the actual repository state (`io.mazewall.*`, OpenJDK 22+ runtime floor / JDK 25 toolchain, `:platform` owning all FFM code, `explicitApi()`, `checkKotlinAbi`, `verifySupportedApiSurface`, and `verifyPackageTopology`).

---

## Sequencing Overview

Ship in **five ordered tracks** so we land external users cleanly before expanding into adjacent products:

| Track | Primary Focus | Target Release / Gate | Why This Order |
| --- | --- | --- | --- |
| **Track 0** | OpenSpec bootstrap, CI/Gradle build speedup, `:lockdown` retirement, backlog pruning, drift-proof Java+Kotlin docs | `0.2.0-SNAPSHOT` internal | Serialized CI bottlenecks (~12–15 min jobs), stale backlog noise, and doc drift tax every subsequent feature. |
| **Track 1** | `MazewallProcess` (Option A) + `:enforcer` zero-profiling presets + README proof | `0.2.0-alpha.1` (Preview) | Gives developers an immediate 60-second RCE and CLI-sandboxing win with zero profiling friction. |
| **Track 2** | Spring AI `ToolCallback` (stable) + `spring-ai-agent` (preview/incubator) + Agentic Profiles | `0.2.0-beta.1` → `0.2.0` | Rides active JVM AI-agent security demand to win initial external users and feedback. |
| **Track 3** | Deterministic Static Spring Boot Fat-JAR Capability-Ceiling SBoB | `0.3.0-alpha.1` | Extends adoption to mainstream Spring Boot services once `:enforcer` is stable and trusted. |
| **Track 4** | Rootless Kubescape `base.yaml` SBoB fragments + `hotspot-agentless` eBPF bridge (+ GraalVM Native Image backlog) | `0.3.x` / `0.4.x` | Expands into Kubernetes/Go ecosystems after the JVM wedge is working. |

---

## Track 0: Engineering Velocity, OpenSpec, Release Tiers & Living Docs

### 0.1 Brownfield OpenSpec Workflow

Keep historical specs under `docs/internals/designs/` untouched and route all new changes through **`Fission-AI/OpenSpec`** (`openspec init`).

* **Encode hard invariants once in `openspec/config.yaml` (`schema: spec-driven`):**
  * Pure JDK FFM API only; zero JNI or shipped native binaries.
  * All `java.lang.foreign.*` bindings, struct layouts (verified in `platform/src/test/resources/abi/layout_oracle.c`), and typed `FileDescriptorRole` wrappers live strictly in `:platform`.
  * Public APIs live under `io.mazewall.enforcer.api` and `io.mazewall.profiler.api` passing `explicitApi()`, `checkKotlinAbi`, `verifySupportedApiSurface`, and `verifyPackageTopology`.
  * Never mutate host dumpability (`PR_SET_DUMPABLE`), never enable `TSYNC` on subprocess launchers, and never hold `synchronized` monitors across `LockSupport.park()` or run blocking FFM I/O on Virtual Threads (preventing JDK 22–23 pre-JEP 491 carrier pinning).
* **Operating loop:** `/opsx:explore` → `/opsx:propose` → `openspec validate` → `/opsx:apply` → `/opsx:archive` (merging completed delta specs into `openspec/specs/` as living behavioral documentation).

### 0.2 Empirical Gradle & CI Build Speedup

Repo inspection confirmed that `gradle.properties` **already** enables `org.gradle.caching=true`, `org.gradle.configuration-cache=true`, `org.gradle.parallel=true`, `org.gradle.workers.max=2`, and `enforcer`/`lockdown`/`profiler` `integrationTest` already use `forkEvery = 0` (`portals/runtime/build.gradle.kts` is the remaining `forkEvery = 1` exception). The measured CI bottlenecks in `.github/workflows/ci.yml` come from explicit serialization, duplicate cold JVM invocations, and dead integration lanes:

* **Verified CI Bottlenecks (`Build Logic Validation` ~12m & `Core Quality and Kernel Validation` ~15.5m):**
  1. `Build Logic Validation` runs 24 `buildSrc` TestKit classes plus `consumerBuildLogicTest` (83.7 s local JUnit XML total, led by `CiEfficiencyTest` 53.2 s and `IndependentConsumerCacheTest` 20.1 s) under hard-coded `startParameter.maxWorkerCount = 1`, `isParallelProjectExecutionEnabled = false`, and `--max-workers=1 --no-parallel --no-daemon`, followed by a 3rd cold Gradle invocation (`c_abi_oracle_cache_test.sh`); additionally `build.gradle.kts` sets `allprojects { tasks.configureEach { mustRunAfter(":buildLogicCheck") } }`, serializing `check`.
  2. `Core Quality and Kernel Validation` runs 4 separate `--no-daemon` Gradle invocations: host `:unitCheck :verifyGradleReproducibility`, two `--dry-run --configuration-cache` replays, and containerized `./scripts/run_containerized_tests.sh :kernelCheck assemble` (where unbridged host↔container compilation cache triggers Podman recompilation).
  3. `optional-integrations` still runs dead `:integrations:koog` builds and Podman checks on every PR as a hard prerequisite of `build-test-publish`.
  4. `security-check` suffers chronic false-red failures on `:portals:codegen` Yarn Audit (`YARN_PACKAGE_JSON_MISSING`).
* **Targeted fixes:**
  * Run `./gradlew :unitCheck --profile` on host/CI to rank remaining top tasks and isolate configuration-cache/build-cache misses.
  * Remove dead Koog from `ci.yml` (`optional-integrations` and `build-test-publish`), apply the operator-approved `:portals:codegen`-only Yarn Audit disablement, and decouple `buildLogicCheck` from serializing unrelated host `check` tasks.
  * Bridge the host↔container PR compilation cache (`core-integration-compile-*`) so Podman `:kernelCheck` reuses host compilation outputs instead of recompiling.
  * Relax `forkEvery = 1` on `portals:runtime` where tests do not mutate process-wide state, keeping `integrationTestFreshJvm` strictly for `TSYNC`/`USER_NOTIF` process-wide tests and PITest in its separate PR lane.
  * Ensure FFM/UAPI snapshot tasks and `layout_oracle.c` compilation remain cleanly up-to-date cached on routine edits.

### 0.3 Single-Monorepo Release Tiers & Retiring `:lockdown`

Stay in one monorepo—a second repository for stable releases creates copy-paste drift across `:platform` and kernel tests. Map the OpenTelemetry-Java tiering pattern directly onto `STABILITY.md` and `.github/workflows/ci.yml`:

| Tier | Publishing & Versioning | Compatibility & Opt-In Rule |
| --- | --- | --- |
| **Stable** (`:platform`, `:enforcer` core, future stable adapters) | Clean SemVer on GitHub Packages (`Publish Verified Packages`) → Maven Central once namespace verification (`issue-20261120-122430-554`) + `SECURITY.md` routing are ready. | Frozen `checkKotlinAbi` dumps, `verifySupportedApiSurface`, and build-logic guard failing if a Stable module exposes an Experimental/Internal module on its `api` classpath. |
| **Experimental / Preview** (unstable subsystems like `spring-ai-agent` 0.8.0 adapter, GraalVM static SBoB; plus Stage 0 `MazewallProcess`) | `-alpha` / `-beta` versions via `Publish Developer Preview` (GitHub Packages, `tests/consumers/preview`). Major unstable ecosystems live in separate preview/incubator modules so opt-in is physical for both Java and Kotlin. | Experimental APIs staged inside `:enforcer` carry dual opt-in: `@MazewallExperimental` (`@RequiresOptIn(ERROR)` for Kotlin) + `@ApiStatus.Experimental` (`compileOnly("org.jetbrains:annotations:...")` version `17.0+`, upgrading `:enforcer`'s current transitive `13.0`; `verifySupportedApiSurface` permits `CLASS`-retention JetBrains annotations) — never KDoc-only. |
| **Internal R&D & Demos** (`:demos:*`, `benchmarks/`, research POCs) | Built and verified in CI; zero Maven publication tasks registered. | No ABI stability guarantee; isolated from published artifact closures. |

* **Retiring standalone `:lockdown`:** Repo inspection confirmed no module depends on `:lockdown` (`prepareLockdownCoreSources` in `lockdown/build.gradle.kts` is a one-way source copy from `:platform` and `:enforcer`), while `Publish Verified Packages` (`ci.yml`) currently publishes only `:lockdown` and `Publish Developer Preview` already stages and publishes `:platform`, `:enforcer`, and `:profiler`. Fold process-wide lockdown into `:enforcer`'s zero-profiling presets, repoint `Publish Verified Packages` to `:platform` + `:enforcer` (+ `:profiler`), remove `:lockdown` from `settings.gradle.kts`, `build.gradle.kts`, `ci.yml`, `tests/consumers/lockdown`, and `STABILITY.md` before `0.2.0`, and pivot `README.md` to `:enforcer` as the single front door. Run a `jdeps` / `-verbose:class` closure audit before `0.2.0-beta.1` to keep `:enforcer` free of profiler, serialization, and supervisor dependencies.
* **JDK 22–25 native-access ergonomics (JEP 472):** Currently only `lockdown/src/main/java/module-info.java` exists (`:platform`, `:enforcer`, `:profiler`, and `:portals` have no `module-info.java`). Add JPMS `module-info.java` descriptors (verified under `--release 22`) so modular consumers can grant `--enable-native-access=io.mazewall.platform` instead of `ALL-UNNAMED`, and document `Enable-Native-Access: ALL-UNNAMED` in `MANIFEST.MF` for Fat-JAR classpath apps.

### 0.4 Drift-Proof Documentation (Java 22 + Kotlin)

* **Compiled dual-language snippets (extending `tests/consumers/doc-snippets/`):** Store every `README.md` and guide code example inside runnable JUnit tests under both `src/test/java/docs/` and `src/test/kotlin/docs/` wrapped in region markers (`// --8<-- [start:snippet-id]`). Wire a Gradle verification task into `check` that fails CI if Markdown blocks diverge from the compiled test regions (unlike `kotlinx-knit`, which is Kotlin-only).
* **Automated SBoB & Dokka gates:** Repo inspection found `enforcer/src/main/resources/sbob.schema.json` uses invalid uppercase JSON Schema Draft-07 types (`"OBJECT"`, `"STRING"`, `"ARRAY"`, `"BOOLEAN"`) and diverges from `ProfileDocument.toJson()`. Reconcile and fix `sbob.schema.json` first, then validate every example `.yaml`/`.json` SBoB file in `docs/` against the live parser in a parameterized JUnit test, and enforce Dokka warning/broken-link checks on Stable modules.

---

## Track 1: `MazewallProcess` & The Zero-Profiling Wedge (`0.2.0-alpha.1`)

### 1.1 `MazewallProcess` Specification (`docs/internals/designs/enforcer/sandboxed-process-launcher.md`)

Implement the ADR-locked design ([sandboxed-process-launcher.md](../internals/designs/enforcer/sandboxed-process-launcher.md)): pure-FFM `posix_spawn` (resetting `SIGPIPE` + signal mask via `POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF`) + `pidfd_open`/`waitid` + `EPOLLONESHOT` (`ReentrantLock`, waiter-before-arm, Arch-dependent `epoll_event`, post-`waitFor()` `readAllBytes()` drain) in `:platform`; public API in `io.mazewall.enforcer.api` (`@Throws(IOException::class)` on `start`, `@Throws(InterruptedException::class)` on `waitFor`, `@Throws(TimeoutException::class, InterruptedException::class)` on `runAndWait`, `fcntl(1, F_GETFD)` probe for `Redirect.INHERIT` + `redirectErrorStream`, fail-fast under Tier 1 `NO_EXEC`, `ProcAccess { NONE, BASIC_SYSINFO }`, honest L4 `ProcessNetworkPolicy`); and `SUBPROCESS_USER_NOTIF` (`FD_CLOEXEC`, pre-initialized handoff before `seccomp(NEW_LISTENER)`, relative `openat` + `NOTIF_ID_VALID`) in `:profiler`.

### 1.2 Zero-Profiling Presets & README Trust Polish

Make the first 30 seconds on GitHub deliver immediate value without requiring SBoB theory:

1. **60-Second Quickstart at top of `README.md`:** One Gradle/Maven coordinate (`io.mazewall:enforcer`) + 3-line Java and Kotlin examples covering both a zero-profiling in-process preset (`NO_EXEC`) and a `MazewallProcess` CLI sandbox call.
2. **Visual & Quantitative Proof:** A short terminal recording showing a live RCE / prompt-injected CLI shell-out succeeding without Mazewall and failing with `EACCES`/`EPERM` under Mazewall, plus a latency table generated from `benchmarks/` comparing pre-locked worker thread, `MazewallProcess` (typically ~300–800 µs p50), warm `:portals` worker, and cold container startup (~150–800 ms).
3. **Compatibility & Candid Threat Model Table:** Green CI matrix badges across Linux kernels `5.15` (ABI v1), `6.8` (ABI v4), `6.12+` (ABI v6), and `7.0+` (ABI v8) on `x86_64` and `aarch64` (JDK 22 & 25), alongside a frank table separating In-Process Thread Containment, `MazewallProcess`, and `:portals` (explicitly documenting shared JVM heap boundaries, dynamic-linker `ld-linux` / `dlopen` behavior under Landlock, and Linux-only enforcement).

---

## Track 2: Spring AI Integration, Agentic Profiles & First Users (`0.2.0-beta.1` → `0.2.0`)

### 2.1 Replace Dead Koog With Two-Tier Spring AI Support

Retire `:integrations:koog` completely. Build two clean adapters targeting the mainstream JVM AI ecosystem:

* **Stable core adapter (`:integrations:spring-ai`):** Wraps standard Spring AI `ToolCallback` and MCP tool execution so teams on Spring Boot 3.x and 4.x can adopt Mazewall immediately without depending on experimental milestones.
* **Preview/incubator adapter (`:integrations:spring-ai-agent`, `-alpha`):** Thin `GraphAgent` / `ModelGraphAgent` node and tool interceptor for JetBrains + Spring's `spring-ai-agent` (`0.8.0` experimental, targeting merge into Spring AI 3.0 around May 2027), isolated in a preview artifact so pre-3.0 API churn never breaks stable `:enforcer` releases.

### 2.2 Virtual-Thread-Safe Tool Dispatch & Context Propagation

Because `spring-ai-agent` and modern Spring Boot services run on Virtual Threads—and Linux Seccomp/Landlock attach to the underlying OS carrier thread—route every sandboxed tool invocation through an explicit dispatch boundary that parks the Virtual Thread (zero carrier pinning) and picks one of four execution targets:

| Tool Type | Dispatch Target | Performance & Isolation Trade-off |
| --- | --- | --- |
| **In-JVM tool with static policy** | Pre-locked reusable platform worker pool | Lock Landlock + Seccomp once per worker thread at pool creation; microsecond-scale dispatch overhead across thousands of calls. |
| **In-JVM tool with dynamic per-call paths** (e.g., `${session.workspaceDir}`) | Disposable `Thread.ofPlatform()` | Fresh OS thread applies session-bound Landlock ruleset and exits cleanly; never contaminates shared pools. |
| **External CLI / script tool** (`git`, `python3`, `ripgrep`, `jq`) | `MazewallProcess` | True OS address-space + FD isolation with `PT_INTERP` pinning and scrubbed env. |
| **Untrusted JVM parser / heavy isolation** | `:portals` worker process | Separate JVM heap and address space. |

* **Mandatory context propagation:** Explicitly snapshot and restore `ThreadLocal` / `ScopedValue` context (`SecurityContextHolder`, SLF4J `MDC`, Micrometer / OpenTelemetry trace context via `micrometer-context-propagation`) across the thread hop, and configure thread-scoped Seccomp tool policies to return `SECCOMP_RET_ERRNO(EPERM)` so a blocked tool fails cleanly with an exception rather than terminating the host JVM.

### 2.3 Agentic Profiler Flavour (`:profiler`)

LLM agent control flow is nondeterministic, so taking the union of every tool's syscalls across an entire agent hands a prompt-injected turn full system access.

* **Per-tool capability envelopes:** Profile each tool independently—in-JVM tools via `:profiler`'s thread strategies and CLI tools via `SUBPROCESS_USER_NOTIF`—storing a manifest keyed by tool name with **runtime parameter templates** (for example, `readOnlyPaths: ["${session.workspaceDir}"]`).
* **First-user distribution:** Publish a runnable `:demos:agent-sandbox-demo` sample showing a Spring AI / `spring-ai-agent` coding or document agent blocking prompt-injected secret reads and `/bin/sh` escapes with zero Docker daemon (using deterministic local loopback SSRF fixtures rather than external hosts), and share it in the `#spring-ai-agent` Kotlin Slack channel and relevant Spring AI / MCP threads.

---

## Track 3: Deterministic SBoBs & Static Spring Boot Fat-JAR Lockdown (`0.3.0-alpha.1`)

### 3.1 Zero-Luck Verification Model

Do **not** rely on staging observation windows (such as 7-day `SECCOMP_RET_LOG` traffic watching) to certify safety; unexercised error paths make observation probabilistic luck. Build policy confidence from deterministic primitives:

1. **Explicit code contracts (`MazewallProcess` & scoped presets):** Capability boundaries declared in code fail deterministically in unit tests whenever code changes violate them.
2. **CI coverage + exploit-contrast verification:** For dynamically profiled modules, verify reachable I/O sink coverage in CI and run automated exploit-contrast assertions (`ProcessBuilder("/bin/sh")`, secret file reads, raw sockets) to verify the policy actually blocks attack primitives.
3. **Sound static capability ceilings (Spring Boot Fat JARs):** Compute negative capability guarantees offline directly from the packaged artifact under an explicit **closed-JAR after startup** contract.

### 3.2 Offline Spring Boot Fat-JAR Capability-Ceiling Scanner

Target standard HotSpot Spring Boot Fat JARs before GraalVM Native Image—HotSpot Fat JARs cover the large majority of production Spring Boot services, analyze in seconds rather than multi-minute `native-image` compiles, and avoid `glibc` indirect-jump ELF disassembly pitfalls.

* **Dead-code pruning (avoiding Tomcat `CGIServlet` false positives):** Do not union every `.class` file in `BOOT-INF/lib`. Prune inactive auto-configurations via `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports` and `@ConditionalOnClass` (with optional `./gradlew processAot` input when exact `@ConditionalOnProperty` resolution is needed), then walk reachable bytecode from active Spring roots using JDK 24+ `java.lang.classfile` (or ASM on JDK 22).
* **Scoped fail-closed diagnostics:** Fail CI SBoB generation with exact class and line numbers if **application code (`BOOT-INF/classes`)** invokes unbounded dynamic `Class.forName` / FFM `Linker.downcallHandle` or if unverified native `.so` blobs are embedded inside `BOOT-INF/lib/*.jar`, while explicitly modeling standard Spring/Jackson/Tomcat framework reflection.
* **Two-phase `ApplicationReadyEvent` lockdown with honest kernel boundaries:**
  * **Process execution:** When `ProcessImpl.forkAndExec` / `ProcessBuilder` / `Runtime.exec` is unreachable, block `execve` and `execveat` via `SECCOMP_FILTER_FLAG_TSYNC` at `ApplicationReadyEvent`.
  * **Bind-shell mitigation:** Block **`listen`** (and `accept`/`accept4` on non-server threads) post-startup, **not `bind`**—outbound UDP/QUIC and source-pinned clients legitimately call `bind`.
  * **Kernel LPE surface:** Block syscalls unused by HotSpot (`ptrace`, `bpf`, `mount`, `umount2`, `kexec_load`, `userfaultfd`, `keyctl`, and `io_uring_*` when no `io_uring` transport JAR is present).
  * **Landlock ABI v8 (`TSYNC`, Linux 7.0+) check:** On Linux kernels older than 7.0 (ABI v1–v7), `landlock_restrict_self()` inside `ApplicationReadyEvent` restricts only the startup thread, leaving already-spawned Tomcat/Netty worker threads unrestricted. Probe ABI at runtime: use `LANDLOCK_RESTRICT_SELF_TSYNC` on ABI v8+, and on ABI v1–v7 attach Landlock via worker `ThreadFactory` hooks / pre-pool initialization or fail loudly under `STRICT`.
  * **Honest `dlopen` / `mmap(PROT_EXEC)` threat-model boundary:** Do **not** claim either Landlock `FS_EXECUTE` (which does not hook `security_mmap_file`) or a file-backed `mmap(PROT_EXEC)` Seccomp filter safely blocks post-startup `dlopen` on HotSpot (HotSpot JIT requires `mprotect(PROT_EXEC)` and `glibc`/JRE lazily load `libnss_dns.so` and `$JAVA_HOME/lib/*.so`). Flag embedded `.so` files during static scan, recommend read-only container rootfs for Fat JARs, and direct users who require strict native-library or `W^X` isolation to `MazewallProcess` or `:portals`.

---

## Track 4: Kubescape `base.yaml` SBoBs, `hotspot-agentless` Bridge & GraalVM Backlog (`0.3.x`+)

### 4.1 Separate Rootless CI SBoB Export From Privileged `hotspot-agentless`

Repo inspection clarified that `profiler/hotspot-agentless` (`mw-hotspot-collector`, Go `1.26.11`, Inspektor Gadget + OTel eBPF, opt-in CI `Agentless Go Validation`) is a **privileged Go-written eBPF collector that profiles HotSpot JVM processes**, not a rootless Go-application profiler. Keep the two Kubescape touchpoints distinct:

* **Rootless CI-time SBoB generation (plugging into `k8sstormcenter/bob`):** Add a `BobYamlExporter` in `:profiler` so rootless `USER_NOTIF` / `SUBPROCESS_USER_NOTIF` CI runs emit `k8sstormcenter/bob`-compatible `base.yaml` vendor fragments (passing `bobctl validate`) without requiring `CAP_SYS_ADMIN` or eBPF cluster agents.
* **Privileged node-agent HotSpot enrichment (`profiler/hotspot-agentless`):** SDK `v0.2.0` is published and host unit tests pass, while fresh native bundle qualification and external Kubescape provider acceptance (`issue-20261019-071745-155` / `issue-20261003-180846-912`) remain open (`VirtualThread`, `ARM64`, `Native Image`, and general C2 JIT GC reclamation stay outside scope). Confirm whether target Kubescape deployments use Parca's continuous timer sampler or Parca's eBPF syscall-tracepoint DWARF unwinder before positioning.

### 4.2 GraalVM Native Image Static SBoB (Incubator Backlog)

Defer until `:enforcer`, `MazewallProcess`, and Fat-JAR SBoBs have active users. When picked up in an experimental module, leverage GraalVM's closed-world `Feature.afterAnalysis` call graph plus ELF `syscall`/`svc #0` analysis (highest soundness on `--static --libc=musl` binaries, enabling strict post-startup `W^X` / `PROT_EXEC` lockdown that HotSpot JIT cannot support).

---

## Verified Repository Baseline Snapshot (2026-12-13)

| Area | Verified On-Disk State | Action Required |
| --- | --- | --- |
| **CI & Caching** | `gradle.properties` already sets `caching`, `configuration-cache`, `parallel`; `integrationTest` already uses `forkEvery = 0` except `portals:runtime`; `ci.yml` serializes `buildLogicCheck`, runs 4 cold `--no-daemon` core invocations, runs dead Koog in `optional-integrations`, and trips on `:portals:codegen` Yarn Audit. | Remove Koog from `ci.yml`, fix `:portals:codegen` Yarn Audit, bridge host↔container compile cache, and run `--profile` to trim `buildLogicCheck` / `core-quality`. |
| **Publishing & `:lockdown`** | `Publish Verified Packages` publishes `:lockdown`; `Publish Developer Preview` already stages/publishes `:platform`, `:enforcer`, `:profiler`; `prepareLockdownCoreSources` is one-way (no module depends on `:lockdown`). | Move zero-profiling presets into `:enforcer`, repoint `Publish Verified Packages`, and retire `:lockdown` before `0.2.0`. |
| **JPMS & Annotations** | Only `lockdown/src/main/java/module-info.java` exists; `:enforcer` gets `annotations-13.0.jar` transitively; `verifySupportedApiSurface` accepts `CLASS`-retention JetBrains annotations. | Add `module-info.java` to `:platform`, `:enforcer`, `:profiler`; add `compileOnly("org.jetbrains:annotations:...")` (`>= 17.0`) to `:enforcer`. |
| **SBoB Schema & Snippets** | `enforcer/src/main/resources/sbob.schema.json` uses invalid uppercase Draft-07 types and differs from `ProfileDocument.toJson()`; `tests/consumers/doc-snippets/` already exists; no `base.yaml` exporter yet. | Fix `sbob.schema.json`, extend `tests/consumers/doc-snippets/` for Java+Kotlin snippet checks, and add `BobYamlExporter` in Track 4.1. |
| **HotSpot Go Bridge** | `profiler/hotspot-agentless` (Go `1.26.11`) is a privileged eBPF/Gadget collector for HotSpot JVMs (`Agentless Go Validation` off by default); SDK `v0.2.0` published; native bundle/Kubescape acceptance open. | Keep in Track 4.1 separate from rootless CI SBoB export. |
