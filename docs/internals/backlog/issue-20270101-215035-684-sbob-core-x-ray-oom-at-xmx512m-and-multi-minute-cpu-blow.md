---
title: "sbob-core X-Ray OOM at -Xmx512m and multi-minute CPU blowup on 20-30 MB shaded monolith JARs"
severity: "HIGH"
status: "open"
dependencies: []
open_questions: false
---

# [HIGH] sbob-core X-Ray OOM at -Xmx512m and multi-minute CPU blowup on 20-30 MB shaded monolith JARs

**Context:** During Tier 12 Wave 12X dogfooding of `DependencyXrayScanner.scanFiles` on 209 deduplicated runtime JARs (`153.3 MB` total, including shaded monoliths `pulsar-client-5.0.2.jar` `29.56 MB`, `hazelcast-5.7.0.jar` `20.39 MB`, and `trino-jdbc-484.jar` `10.10 MB`), three scalability bottlenecks were observed:

1. **`-Xmx512m` OOM even in serial mode (`parallelism = 1`, `task-14551`):** `java.lang.OutOfMemoryError: Java heap space` at `RtaPassRunner.kt:137` (`callEdges.mapValues { it.value.toSet() }`), reached transitively via `RtaCallGraphEngine.analyzeSinglePassRaw` from `XrayArtifactAnalyzer.buildLazySliceUrlContext` (`XrayArtifactAnalyzer.kt:410`). `XrayArtifactLoader.loadFromPaths` holds every unit's `SnapshotUniverse` in memory simultaneously while `buildLazySliceUrlContext` duplicates the entire unfiltered call graph.
2. **Multi-minute CPU blowup in `reverseCallEdges` (`-Xmx2g`, `0` Full GCs, `jstack 3380866` in `task-14684`):** `mazewall-xray-worker-1` burned `137.1+ s` of pure CPU in `XrayUrlSinkClassifier.buildSliceContext` (`XrayUrlSinkClassifier.kt:230`: `reverseCallEdges.computeIfAbsent(callee) { HashSet() }.add(caller)`) inverting the entire virtual-dispatch call graph of a monolith JAR (`hazelcast-5.7.0.jar`), even though `propagateNonLocalUrls` only traverses edges involving URL/URI/container/Object methods.
3. **Multi-minute straggler CPU in `EnvAndRuntimeContractScanner` (`-Xmx2g`, `jstack 3401363` in `task-14792`):** `mazewall-xray-worker-1` burned `112.9+ s` of CPU on `pulsar-client-5.0.2.jar` (while 3 sibling workers sat idle in `WAITING`) inside `EnvAndRuntimeContractScanner.scanClassMethods` (`EnvAndRuntimeContractScanner.kt:273`) calling `CompoundElement.elementList()` -> `CodeImpl.inflateLineNumbers()` (`BoundAttribute.standardAttribute`).

Note: `pulsar-client 4.0.15 -> 5.0.2` completed once in `task-14684` (~3+ min, reporting 9 escalations including `io_uring` native libs and `CleanerJava24Linker$Holder#<clinit>` `JVM_EFFECT_FFI_DOWNCALL`), and `s3 2.60.1 -> 2.61.10` completed in `19.4 s`.

**Needed:**
- Add regression tests (synthetic large call graph / streaming unit load) and fix the three hotspots cleanly without breaking byte-identical determinism:
  1. Stream or release `SnapshotUniverse` per unit once analyzed (or bound loader retention before cross-JAR pass) and avoid copying full `callEdges` maps via `mapValues { it.value.toSet() }` when only URL-relevant edges are needed.
  2. Filter `reverseCallEdges` construction in `XrayUrlSinkClassifier.buildSliceContext` to methods that can actually participate in URL/URI/container propagation (`returnsUrlOrUri`, `isContainerOrObjectReturn`, `hasUnmodeledUrlSource`, `readsUrlField`, or direct network evidence).
  3. Avoid eager `CompoundElement.elementList()` / `CodeImpl.inflateLineNumbers()` in `EnvAndRuntimeContractScanner.scanClassMethods` unless a finding needs a line number; consider scheduling largest JARs first (LPT) in `XrayParallelRunner` to curb straggler tail latency.

---
<!-- id: issue-20270101-215035-684-sbob-core-x-ray-oom-at-xmx512m-and-multi-minute-cpu-blow  file: issue-20270101-215035-684-sbob-core-x-ray-oom-at-xmx512m-and-multi-minute-cpu-blow.md -->
