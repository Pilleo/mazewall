---
title: "Fix SbobAgent bootstrap race, YAML depth/recursive-keys hardening, :sbob:runtime lifecycle, and test splits"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/agent/src/main/kotlin/io/mazewall/sbob/agent/SbobAgent.kt"
  - "sbob/schema/src/main/kotlin/io/mazewall/sbob/schema/internal/YamlSupport.kt"
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/LoggingStructuredConfigInspector.kt"
  - "sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/SbobEnclaveExecutor.kt"
  - "sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/NativeLibraryStager.kt"
  - "sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/SbobKernelLockdown.kt"
  - "sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/SbobParser.kt"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/SbobCoreSoundnessRegressionTest.kt"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/ReflectionEscapeAndWaiverTest.kt"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/LookupEscapeTest.kt"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/ScopeSuitabilityAnalyzerTest.kt"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/ScopedAiToolTest.kt"
  - "sbob/agent/src/test/kotlin/io/mazewall/sbob/agent/SbobAgentUnitTest.kt"
  - "sbob/adapters/src/integrationTest/kotlin/io/mazewall/sbob/adapters/RealMicronautAotHarness.kt"
target_symbols:
  - "bootstrapState"
  - "newLoader"
  - "inspectYaml"
  - "engageStageK1"
open_questions: false
---

# [HIGH] Fix SbobAgent bootstrap race, YAML depth/recursive-keys hardening, :sbob:runtime lifecycle, and test splits

**Context:** Wave 5 audits (#417 item 10, #418 item 4, #420 items 3, 6-8, #421 item 5) found multiple scoped issues in :sbob: (1) SbobAgent.bootstrapState() (SbobAgent.kt:245,282,380-381,421-440) attaches SbobClassFileTransformer and replaces the observe shutdown hook before activeStateRef.compareAndSet(null, state); a concurrent premain()/initializeInProcess() loser leaks its transformer/hook and clobbers observeShutdownHookRef. (2) YamlSupport.newLoader() (YamlSupport.kt:35-45) omits bounded event-depth/count pre-check before loadFromString; LoggingStructuredConfigInspector.inspectYaml() (lines 99-105) allows MAX_YAML_ALIASES = 50 without setAllowRecursiveKeys(false). (3) SbobEnclaveExecutor.kt:90-100 interrupts worker on InterruptedException and throws without a bounded join. (4) NativeLibraryStager.kt:23-30 runs blocking filesystem I/O inside ConcurrentHashMap.computeIfAbsent. (5) SbobKernelLockdown.engageStageK1() (lines 159-182) calls NativeLibraryLoadGuard.markSteadyState() irreversibly before kernel probe/validation and Landlock setup; defaultBackend/engageStageK0 (lines 87-95) also omit @JvmStatic/@JvmOverloads. (6) Six unit tests sit at 953-1000 LOC (SbobCoreSoundnessRegressionTest.kt 1000, ReflectionEscapeAndWaiverTest.kt 997, LookupEscapeTest.kt 997, ScopeSuitabilityAnalyzerTest.kt 987, ScopedAiToolTest.kt 969, SbobAgentUnitTest.kt 953) plus RealMicronautAotHarness.kt (910 LOC).

**Needed:** Verify with ./gradlew :sbob:schema:test :sbob:core:test :sbob:agent:test :sbob:runtime:test :sbob:runtime:apiCheck.

---
<!-- id: issue-20261228-165127-362-fix-sbobagent-bootstrap-race-yaml-depth-recursive-keys-h  file: issue-20261228-165127-362-fix-sbobagent-bootstrap-race-yaml-depth-recursive-keys-h.md -->
