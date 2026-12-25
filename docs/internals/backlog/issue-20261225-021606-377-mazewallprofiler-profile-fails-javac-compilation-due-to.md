---
title: "MazewallProfiler.profile fails javac compilation due to Callable vs Function0 overload ambiguity and rejects checked exceptions in Java lambdas"
severity: "HIGH"
status: "open"
dependencies: []
component: "profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/MazewallProfiler.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/Profiler.kt,profiler/src/main/kotlin/io/mazewall/profiler/api/ScopedProfiler.kt"
target_symbols:
  - "MazewallProfiler,ScopedProfiler"
open_questions: false
---

# [HIGH] MazewallProfiler.profile fails javac compilation due to Callable vs Function0 overload ambiguity and rejects checked exceptions in Java lambdas

**Context:** MazewallProfiler exports both profile(Callable<T>) and non-synthetic profile(Function0<T>), making every value-returning Java lambda ambiguous in javac; void overloads take java.lang.Runnable and omit @Throws(Exception::class), forcing Java tests to wrap checked IOException/SQLException in RuntimeException.

**Needed:** Export io.mazewall.platform.function.ThrowingRunnable, mark all Function0 overloads @JvmSynthetic, annotate ThrowingRunnable/Callable overloads on MazewallProfiler and ScopedProfiler with @Throws(Exception::class), rename ScopedProfiler.{begin,capture,captureValue}, and narrow legacy object Profiler to internal.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Profiler (`:profiler` Java 25 interop, after `:platform` adds `ThrowingRunnable`)
- **Execution Phase:** Phase B (Public API Cutover — see `docs/plans/EGM_MODULE_DELEGATION_PLAN.md` Workflow 5)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `profiler.api:205-207`: `MazewallProfiler` and `Profiler` export both `profile(Callable<T>)` and non-synthetic `profile(Function0<T>)`, causing `javac` `reference to profile is ambiguous` on every value-returning Java lambda!
- `MazewallProfiler.profile(Runnable)` returns `ProfilingResult<kotlin.Unit>` and forbids checked `IOException`/`SQLException` in Java lambdas; `ScopedProfiler.captureScope` / `captureScopeValue` likewise omit `@Throws(Exception::class)`.

### Implementation Blueprint
1. Add `public fun interface ThrowingRunnable { @Throws(Exception::class) public fun run() }` in `io.mazewall.platform.function` (`:platform`), deleting `io.mazewall.profiler.api.ThrowingRunnable`.
2. Annotate all Kotlin `() -> T` (`Function0`) overloads on `MazewallProfiler` and `ScopedProfiler` with `@JvmSynthetic`.
3. Provide `@Throws(Exception::class) fun profile(action: ThrowingRunnable): ProfilingResult<Void?>` and `@Throws(Exception::class) fun <T> profile(action: Callable<T>): ProfilingResult<T>` on `MazewallProfiler` (JLS §15.12.2.5 resolves value-returning lambdas unambiguously to `Callable<T>` and void statements to `ThrowingRunnable`).
4. Rename `ScopedProfiler.{beginScope, captureScope, captureScopeValue}` -> `{begin, capture, captureValue}` with `@Throws(Exception::class)` + `component1()`/`component2()` on `ScopedCaptureResult<T>`; narrow legacy `object Profiler` to `internal` (`grantFriendAccess` preserves frozen `profiler-tier-e/` compilation).

### Module Boundary & Parallel-Agent Guardrails
- Touch `:platform` (`ThrowingRunnable`), `profiler/src/main/kotlin/io/mazewall/profiler/api/`, `profiler.api`, and `tests/consumers/`. Zero edits to `profiler-tier-e/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew apiDump :profiler:check -PincludeTierE=true :profiler-tier-e:compileKotlin consumerCheck` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-377-mazewallprofiler-profile-fails-javac-compilation-due-to  file: issue-20261225-021606-377-mazewallprofiler-profile-fails-javac-compilation-due-to.md -->
