---
title: "MemoryWrappers.SupervisorResponseSegment silently truncates exec paths, getSystemStrerror calls MT-unsafe strerror(3), and Segment wrappers allow ConfinedSegment forgery"
severity: "HIGH"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "platform/src/main/kotlin/io/mazewall/ffi/memory/MemoryWrappers.kt,platform/src/main/kotlin/io/mazewall/ffi/Layouts.kt,detekt-rules/src/main/kotlin/io/mazewall/detekt/MustCaptureErrnoImmediately.kt"
target_symbols:
  - "SupervisorResponseSegment,ErrnoSegment,MustCaptureErrnoImmediately"
open_questions: false
---

# [HIGH] MemoryWrappers.SupervisorResponseSegment silently truncates exec paths, getSystemStrerror calls MT-unsafe strerror(3), and Segment wrappers allow ConfinedSegment forgery

**Context:** SupervisorResponseSegment.setPath silently truncates UTF-8 paths to SUPERVISOR_RESPONSE_PATH_CAP; getSystemStrerror invokes MT-unsafe POSIX strerror(3) via uncached downcall and forces MemoryWrappers.kt into APPROVED_DOWNCALL_FILES; 9 *Segment constructors allow forging ConfinedSegment from arbitrary MemorySegment; ErrnoSegment.carrierPool leaks Arena.global() per thread and clobbers errno on re-entrancy.

**Needed:** Fail closed on oversized paths in SupervisorResponseSegment and relocate it to :enforcer, replace getSystemStrerror with ErrnoMapping / cached strerror_r and remove MemoryWrappers.kt from APPROVED_DOWNCALL_FILES, seal *Segment constructors over NativeArena, and make ErrnoSegment re-entrancy- and thread-exit-safe.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` FFM memory, coordinated with `:enforcer` & `:detekt-rules`)
- **Execution Phase:** Phase A (Immediate Parallel — `platform/ffi/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `MemoryWrappers.kt:477-486`: `SupervisorResponseSegment.setPath` silently truncates UTF-8 bytes to `SUPERVISOR_RESPONSE_PATH_CAP`, splitting multi-byte UTF-8 and aliasing overlong paths onto shorter prefixes; `SUPERVISOR_RESPONSE_*` (`Layouts.kt:243-250`) also embeds `:enforcer` private wire structs in `:platform` UAPI layouts.
- `MemoryWrappers.kt:613-627`: `getSystemStrerror` calls POSIX MT-unsafe `strerror(3)` via an uncached `Linker.downcallHandle` on every invocation and forces `"MemoryWrappers.kt"` into `MustCaptureErrnoImmediately.APPROVED_DOWNCALL_FILES` (`MustCaptureErrnoImmediately.kt:125`), exempting 627 lines from `errno`-capture linting.
- `MemoryWrappers.kt:79-494`: 9 `*Segment` value classes expose `public val segment: MemorySegment` + `ConfinedSegment(segment)`, allowing `ConfinedSegment` forgery around arbitrary unscoped/shared segments.
- `MemoryWrappers.kt:192-214`: `ErrnoSegment.carrierPool` allocates from `Arena.global()` per thread (leaking when dynamic platform threads exit) and clobbers `errno` across re-entrant `withCapturedState` calls.

### Implementation Blueprint
1. Fail closed (`require(bytes.size <= SUPERVISOR_RESPONSE_PATH_CAP)`) in `SupervisorResponseSegment.setPath` and move `SupervisorResponseSegment` + `SUPERVISOR_RESPONSE_*` to `io.mazewall.ffi.enforcer`.
2. Replace `getSystemStrerror` with `ErrnoMapping` (or cached `strerror_r` inside `RealNativeProcess.kt`) and remove `"MemoryWrappers.kt"` from `MustCaptureErrnoImmediately.APPROVED_DOWNCALL_FILES`.
3. Seal all `*Segment` primary constructors (`private`/`internal` over `ManagedSegment`) exposing only `context(arena: NativeArena) allocate(...)`.
4. Back `ErrnoSegment.carrierPool` with `Arena.ofAuto()` + an in-use re-entrancy guard falling back to a confined segment.

### Module Boundary & Parallel-Agent Guardrails
- Touch `platform/ffi/`, `enforcer/ffi/enforcer/` (for relocated `SupervisorResponseSegment`), and `MustCaptureErrnoImmediately.kt`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :detekt-rules:check :platform:check :enforcer:compileKotlin :enforcer:test` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-508-memorywrappers-supervisorresponsesegment-silently-trunca  file: issue-20261225-021605-508-memorywrappers-supervisorresponsesegment-silently-trunca.md -->
