---
title: "SBOB bytecode guard bypass via custom ClassLoader spoofing, forged Proxy, and canRetransform false"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/agent/src/main/kotlin/io/mazewall/sbob/agent/SbobClassFileTransformer.kt,sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/BytecodeGuardEngine.kt,sbob/agent/src/main/kotlin/io/mazewall/sbob/agent/SbobAgent.kt"
target_symbols:
  - "SbobClassFileTransformer,BytecodeGuardEngine,SbobAgent"
open_questions: false
---

# [HIGH] SBOB bytecode guard bypass via custom ClassLoader spoofing, forged Proxy, and canRetransform false

**Context:** SbobClassFileTransformer.classifyLoader maps any unknown custom ClassLoader to LAUNCHED_CLASSLOADER where BytecodeGuardEngine checks only class-name membership without code-source or digest pinning; extractProxyInterfaces accepts forged $Proxy classes with arbitrary <clinit>/method bytecode; SbobAgent registers addTransformer(transformer, false) making retransformClasses skip the guard.

**Needed:** Pin verified Spring Boot LaunchedClassLoader identity and sealed archive ProtectionDomain, classify unknown loaders as LoaderKind.UNKNOWN -> RejectWithPoison, verify ProxyGenerator caller via StackWalker plus ClassFile structural proxy checks, and pass canRetransform = true in SbobAgent.initialize.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-SBOB (`:sbob:runtime`, `:sbob:agent`)
- **Execution Phase:** Phase A (Immediate Parallel — Disjoint `sbob/` Subtree)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SbobClassFileTransformer.kt:147-165` (`classifyLoader`): falls through `else -> LoaderKind.LAUNCHED_CLASSLOADER` without verifying classloader identity or `ProtectionDomain` code source. Any custom `URLClassLoader` defining bytecode under a name in `sbob-classes.allow` passes `BytecodeGuardEngine.evaluateLaunchedClassLoader` (`BytecodeGuardEngine.kt:116-129`).
- `SbobClassFileTransformer.kt:195-215` (`isDynamicProxyName` / `extractProxyInterfaces`): checks only class name (`jdk/proxy*`, `com/sun/proxy/*`, `*/$Proxy*`), `ACC_FINAL`, superclass `java/lang/reflect/Proxy`, and interface names — allowing forged `$Proxy` classes with arbitrary `<clinit>` / method bodies.
- `SbobAgent.kt:227`: calls `instrumentation.addTransformer(transformer, false)` (`canRetransform = false`), so `Instrumentation.retransformClasses(...)` skips `SbobClassFileTransformer` completely.

### Implementation Blueprint
1. Add `LoaderKind.UNKNOWN` to `LoaderKind` in `BytecodeGuardEngine.kt` and unconditionally return `poison(internalName, ...)` for `LoaderKind.UNKNOWN`.
2. In `SbobClassFileTransformer.classifyLoader`: classify a loader as `LAUNCHED_CLASSLOADER` **only** when its runtime class is `org.springframework.boot.loader.launch.LaunchedClassLoader` loaded by `systemClassLoader` (already SHA-256 verified by `sbob-loader.sha256`) and its `protectionDomain.codeSource` resolves inside the verified sealed archive path; map all other non-bootstrap/non-system/non-agent loaders to `LoaderKind.UNKNOWN`.
3. For dynamic proxies, verify via `StackWalker.getInstance(RETAIN_CLASS_REFERENCE)` that `java.lang.reflect.ProxyGenerator` / `java.lang.reflect.Proxy$ProxyBuilder` is on the defining call stack **and** structurally validate via `java.lang.classfile.ClassFile` that methods/fields match standard `Proxy` `InvocationHandler` dispatch without custom `<clinit>` execution logic.
4. Change `SbobAgent.kt:227` to `instrumentation.addTransformer(transformer, true)`.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `sbob/agent/` and `sbob/runtime/`. NEVER edit frozen `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, or `sbob/gradle-plugin/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :sbob:runtime:check :sbob:agent:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-810-sbob-bytecode-guard-bypass-via-custom-classloader-spoofi  file: issue-20261225-021604-810-sbob-bytecode-guard-bypass-via-custom-classloader-spoofi.md -->
