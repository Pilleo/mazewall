---
title: "SBOB native library guard bypass via reflection/MethodHandle, fail-open null evaluatorRef, and bootstrap JAR split"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/agent/src/main/kotlin/io/mazewall/sbob/agent/internal/NativeLibraryCallSiteRewriter.kt,sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/NativeLibraryLoadGuard.kt,sbob/agent/src/main/kotlin/io/mazewall/sbob/agent/SbobAgent.kt"
target_symbols:
  - "NativeLibraryCallSiteRewriter,NativeLibraryLoadGuard,SbobAgent"
open_questions: false
---

# [HIGH] SBOB native library guard bypass via reflection/MethodHandle, fail-open null evaluatorRef, and bootstrap JAR split

**Context:** Call-site rewriting misses reflective/MethodHandle invocations of System.load/loadLibrary and SymbolLookup.libraryLookup; NativeLibraryLoadGuard.guardPath/guardLibraryName fail open when evaluatorRef is null; appendSelfJarToBootstrap omits sbob-runtime JAR in split-JAR runs causing a classloader split.

**Needed:** Instrument JDK native-load callees via retransformClasses in premain, make NativeLibraryLoadGuard fail closed when uninitialized, and append both sbob-agent and sbob-runtime JARs to bootstrap classloader with halt() on failure.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-SBOB (`:sbob:runtime`, `:sbob:agent`)
- **Execution Phase:** Phase A (Immediate Parallel — Disjoint `sbob/` Subtree)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `NativeLibraryCallSiteRewriter.kt:52-197`: only rewrites direct static bytecode `INVOKESTATIC`/`INVOKEVIRTUAL` calls in app/launched/hidden classes; `Class.forName("java.lang.System").getMethod("load", String::class.java).invoke(null, "/tmp/evil.so")` and `MethodHandles.lookup()` bypass it completely.
- `NativeLibraryLoadGuard.kt:335-343`: `evaluatorRef.get()?.verifyAndStagePath(path) ?: path` fails **open** whenever `evaluatorRef` is `null`.
- `SbobAgent.kt:287-302` (`appendSelfJarToBootstrap`): appends only `SbobAgent`'s JAR, omitting `sbob-runtime.jar` in split-JAR deployments so bootstrap-loaded `NativeLibraryLoadGuard` has `evaluatorRef == null`.

### Implementation Blueprint
1. Instrument the JDK native-load callees (`java/lang/Runtime` `load0`/`loadLibrary0`, `jdk/internal/loader/NativeLibraries`, and `java/lang/foreign/SymbolLookup` `libraryLookup`) via `Instrumentation.retransformClasses` during `premain` before Stage K0 so reflection and `MethodHandle` calls hit `NativeLibraryLoadGuard`.
2. Change `NativeLibraryLoadGuard.guardPath` and `guardLibraryName` to fail **closed** (throw `SecurityException`) when `evaluatorRef.get() == null` once agent bootstrap has begun.
3. In `appendSelfJarToBootstrap`, locate and append both `SbobAgent::class.java` and `NativeLibraryLoadGuard::class.java` code-source JARs, failing closed (`Runtime.getRuntime().halt(...)`) if either cannot be appended and asserting `NativeLibraryLoadGuard::class.java.classLoader == null`.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `sbob/agent/` and `sbob/runtime/`. Do NOT touch frozen `sbob/core/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :sbob:runtime:check :sbob:agent:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-579-sbob-native-library-guard-bypass-via-reflection-methodha  file: issue-20261225-021604-579-sbob-native-library-guard-bypass-via-reflection-methodha.md -->
