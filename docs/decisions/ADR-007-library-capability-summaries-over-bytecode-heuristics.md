# ADR-007: Coordinate-Matched Library Capability Summaries Over Bytecode Heuristics

- **Status:** Accepted
- **Date:** 2026-12-19
- **Area:** `:sbob:core`, `:sbob:schema`, `:sbob:spring-boot`

## Context

When SBoB expanded from minimal synthetic fixtures to real **Spring Boot 4.2 AOT** applications in Wave 6 (`dfa027978`) — including **Spring WebFlux + Reactor Netty 4.2 (Epoll)**, **Spring Security 7.2**, and **Spring Data JPA + Hibernate ORM 7.4 + H2** — offline whole-program bytecode RTA hit two structural failure modes:

1. **Platform and dev-only fallback paths inflate `processEffects.required`:** Third-party libraries ship cold, OS-gated, or CLI-tool code paths reachable through shared utility classes, causing RTA to over-approximate `JVM_EFFECT_PROCESS_EXEC` (and `NET_BIND_LISTEN` on embedded clients):
   - `io.netty:netty-common` (`NetUtil` BSD `sysctl` fallback and `NativeLibraryLoader#tryExec` macOS `chmod`/`codesign`).
   - `io.netty:netty-handler` (`KeytoolSelfSignedCertGenerator` dev-only certificate generation).
   - `org.apache.tomcat.embed:tomcat-embed-core` (`CGIServlet$CGIRunner`).
   - `com.h2database:h2` (bundled CLI tools: `Server`, `Upgrade`, `Profiler`, `SourceCompiler`).
2. **Reactive / event-loop phase-boundary collapse in Pass B (Spring WebFlux + Reactor Netty 4.2):** Pass B separates startup-only effects (`NET_BIND_LISTEN`, `NATIVE_LIB_LOAD`) from steady-state request handling (`NET_ACCEPT`, `NET_CONNECT_TCP`). On Spring WebFlux + Reactor Netty 4.2, `ServerBootstrap`, channel pipelines, and `AbstractChannel` share polymorphic class hierarchies and event-loop dispatch across bootstrap and steady-state I/O. Whole-program Pass B RTA therefore kept startup bind and native-library load effects alive in steady state, leaving `steadyStatePostStartupDrop` empty.

### What Was Tried and Dropped in Wave 6

During Wave 6 bring-up, three custom `:sbob:core` heuristics were prototyped to force WebFlux steady-state drops and suppress false `PROCESS_EXEC` edges, and then **intentionally backed out** before merging PR #720 (`dfa027978`):

- **Custom Pass B reactive scoping rules:** Attempting to prune WebFlux/Reactor Netty bootstrap call subgraphs inside Pass B broke easily whenever reactive pipelines bounced through generic `Flux`/`Mono` operators or `ChannelHandler` interfaces.
- **Spring AOT bootstrap class-name patterns:** Filtering startup vs. steady-state edges by naming conventions (`*Bootstrap*`, `*AutoConfiguration*`, `*Initializer*`) coupled `:sbob:core` to one framework version and risked misclassifying application callbacks or future Spring Boot releases.
- **Hardcoded one-time-init method lists:** Maintaining per-class, per-version method-exclusion lists inside `:sbob:core` was brittle across Netty/Spring upgrades, opaque to operators auditing `sbob-jvm.yaml`, and unsound if a library refactor moved steady-state work behind a formerly startup-only method.

The **sound JVM/JNI mechanics** discovered in Wave 6 were kept because they reflect genuine JVM, Linux, or JNI contracts rather than framework guesswork: `BuiltinFfiModel`, Netty Epoll `jniUpcallTargets`, Netty unix-common/QUIC/macOS-DNS native models, omitting raw `epoll/Native` from `phase0PreInitClasses`, JBoss Logging companions, reflective wildcard handling, JVMS §5.5 superinterface initialization, `virtualWaitlist` deduplication, and basename-preserving `NativeLibraryLoadGuard` staging (`lib-<sha>/<safe-basename>`) required by Netty's `dladdr`-based `JNI_OnLoad` check.

## Decision

Replace ad-hoc framework bytecode heuristics with **explicit, coordinate-matched library capability summaries** (Wave 7, PR #721 `dfcd47a14`), paired with operator **explainability (`sbob explain` / `explainSbob`)** and **opt-in staging `kernelMode=observe` mode** (Wave 8):

1. **Strict per-JAR origin matching:** Match summaries only against each JAR's own provenance (`LibraryJarOrigin`) — preferring primary Maven `META-INF/maven/.../pom.properties` coordinates whose `artifactId` matches the JAR filename prefix (preventing shaded `pom.properties` such as `jctools-core` inside `netty-common-4.2.20.Final.jar` from shadowing the primary artifact), with single-JAR corroborated fallback (`Automatic-Module-Name`, `Bundle-SymbolicName`, or package prefixes) for Gradle-built JARs lacking `pom.properties`.
2. **Cap effects only; never skip Pass A closure:** Summarized JARs still walk full Pass A bytecode closure so `sbob-classes.allow`, `sbob-proxies.allow`, `hiddenClassLambdaHosts`, and `jdkModules` remain complete.
3. **Never cap application callbacks or explicit waivers:** Application classes (`BOOT-INF/classes/`) are never placed in `classToLibraryJar`, so callbacks invoked *from* a summarized parser or framework keep all of their own effects. Explicit waivers (`sbob-waivers.yaml`) bypass summary caps.
4. **Omit core framework orchestration JARs:** Core Spring orchestration artifacts (`spring-core`, `spring-web`, `spring-context`, `spring-boot*`) are intentionally omitted from the built-in catalog so arbitrary application plumbing cannot be silently masked.
5. **Auditability and user control:** Record every touched summary, its matched JAR/version, effective ceiling/steady-state sets, capped effects, and digest in `audit.appliedLibrarySummaries`. Allow operators to layer offline repo `capability-summary.json` files, custom YAML, `--no-builtin-library-summaries`, and `sbob.libraryCapabilities { allow(...); allowStartupOnly(...); disable(...) }` overrides (`custom > repo > builtin`, exact > wildcard).

## Alternatives Considered

- **Retain custom WebFlux/Netty Pass B heuristics in `:sbob:core`:** Rejected due to upgrade fragility across Spring Boot/Reactor Netty minor releases, risk of silently masking real steady-state capabilities in reactive callbacks, and lack of operator visibility or override hooks.
- **Require manual per-app `sbob-waivers.yaml` entries for every standard library:** Rejected as high-friction for real-world Spring Boot services where Netty, Tomcat, H2, Logback, and Jackson are universal defaults.
- **Skip Pass A bytecode analysis for summarized JARs:** Rejected because it would break `sbob-classes.allow`, proxy tuple closure, hidden lambda hosts, and `jlink` module closure — and would miss effects emitted via application callbacks invoked by those libraries.

## Consequences

- Spring WebFlux + Reactor Netty 4.2 enforces `JVM_EFFECT_PROCESS_EXEC` denial (live `/probe/exec` returning `EXEC_BLOCKED`) and steady-state `NET_BIND_LISTEN` + `NATIVE_LIB_LOAD` drops with zero WebFlux-specific heuristics in `:sbob:core` and no harness escape hatches.
- Developers upgrading or debugging unfamiliar JARs can inspect exact effect emitters, witness chains, and unsummarized JARs via `sbob explain` / `explainSbob`, and soak missing classes/proxies/native libs in staging via `-javaagent:...=kernelMode=observe,observeReport=<file>`.
- Curated catalog entries in [`library-capability-catalog.json`](../../sbob/core/src/main/resources/dev/mazewall/sbob/core/library-capability-catalog.json) must carry a rationale and remain conservative; whenever a library adds legitimate OS behavior, operators can override it locally without modifying `:sbob:core`.
