---
title: "Finish remaining Detekt ratchets: NoBlockingOrNestedSynchronized.checkTwoHop, LargeClass 550, checkValueClassGenerics, and cpdCheck toward 90"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "build"
open_questions: false
---

# [MEDIUM] Finish remaining Detekt ratchets: NoBlockingOrNestedSynchronized.checkTwoHop, LargeClass 550, checkValueClassGenerics, and cpdCheck toward 90

**Context:** Wave 4G PR 1 resolved `issue-193` and cut `detektMain` from 701 → ~76 findings by enabling `UnusedImport`, `WildcardImport`, `FatalErrorMustPropagate`, `NoSideEffectInAtomicUpdate.checkTwoHop`, and tightening `ForbiddenSuppress`. The remaining 3 ratchets were kept at their clean green settings pending dedicated follow-up refactors:
- `NoBlockingOrNestedSynchronized.checkTwoHop: true`: 38 two-hop lock-refactor sites across `enforcer`, `platform`, `portals/runtime`, and `profiler` (notably `TestProfilerRuntime.ensureStarted()` holding `lifecycleLock` across `startRuntimeSession()` -> `Future.get()` / `Thread.join()`).
- `LargeClass: 550`: 16 classes over 550 lines (`sbob/core` x6, `enforcer` x2, `profiler` x2, `platform` x1, `portals/runtime` x1, `portals/worker` x1, `portals/codegen` x1, `sbob/runtime` x1).
- `PublicApiJavaInterop.checkValueClassGenerics: true`: 4 sites (`PortalIsolationException.kt`, `PortalRuntime.kt`, `StacktraceScopingPolicy.kt`).
- `cpdCheck`: 32 blocks remaining at 90 tokens (next remaining block is the 153-token `RuntimeProfileDocument` DTO field list; `HelperSecurityObservation`, `SbobProfileDiffer`/`XrayDiffRenderer`, `NativeArena`, `SeccompConnection`, and `detekt-rules` `TwoHopCallWalker` are already extracted).
- **Policy note:** `PublicApiJavaInterop.checkPublicDataClasses` remains `false` (174 public data classes including `@Serializable` DTOs/records across 11 modules; evaluate selectively in dedicated API PRs rather than bulk-breaking Kotlin ergonomics).

**Needed:** Refactor the remaining two-hop lock sites, split the 16 classes over 550 lines, resolve the 4 value-class generic signatures, lower `cpdCheck` `--minimum-tokens` toward 90 after extracting genuine code duplicates, and flip those 3 flags in `config/detekt/detekt.yml`.

---
<!-- id: issue-20261228-110814-922-finish-remaining-detekt-ratchets-noblockingornestedsynch  file: issue-20261228-110814-922-finish-remaining-detekt-ratchets-noblockingornestedsynch.md -->
