---
title: "kernelhound: optional Policy-ADT refactor, SyscallMatchers/FaultErrno sealing, naming unification, and bridge split"
severity: "LOW"
status: "open"
dependencies: []
component: "kernelhound"
target_files:
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/IoBoundarySpec.kt"
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/SyscallBarrier.kt"
  - "kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/SyscallFault.kt"
target_symbols:
  - "IoBoundarySpec"
  - "SyscallMatchers"
  - "SyscallFault"
  - "KernelFaultErrno"
  - "SbobKernelHound"
  - "PortalKernelHound"
  - "SbobEscapeAssertionError"
open_questions: false
---

# [LOW] kernelhound: optional Policy-ADT refactor, SyscallMatchers/FaultErrno sealing, naming unification, and bridge split

**Context:** Optional post-hardening API simplification and module-boundary split for `:kernelhound`. These are intentionally deferred until after the active KernelHound hardening PRs land to avoid merge conflicts and API churn during hardening.

**Dependencies:** Wait until the active KernelHound hardening PRs merge to `master` before claiming this issue.

**Scope & Exact Anchors:**
1. **Fold flat booleans into closed policy ADTs:** Replace `IoBoundarySpec`'s 21+ flat booleans (`kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/IoBoundarySpec.kt:120-520`) with closed policy ADTs (`DiskPolicy`, `NetworkPolicy`, `DescendantPolicy`, `ThreadLeakPolicy`).
2. **Replace `SyscallMatchers` factory sprawl:** Replace the 48 factories on `SyscallMatchers` (`kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/SyscallBarrier.kt:9-520`) with closed `SyscallTarget` / `StackFrameFilter` ADTs.
3. **Identity & errno sealing:** Unify `SocketIdentity` / `GrantedDescriptorIdentity` and seal `FaultErrno` (`kernelhound/src/main/kotlin/dev/mazewall/kernelhound/api/SyscallFault.kt:35,43,58`).
4. **Naming & assertion hierarchy unification:** Align void vs value-returning API naming (`assert*` vs `observe*` vs `with*`) and unify the `SbobEscapeAssertionError` hierarchy.
5. **Optional experimental bridge split:** Evaluate/extract experimental `SbobKernelHound` and `PortalKernelHound` bridges out of core `:kernelhound` so core can also drop `requires transitive dev.mazewall.enforcer`.

**Acceptance Criteria:**
- Closed `DiskPolicy`, `NetworkPolicy`, `DescendantPolicy`, `ThreadLeakPolicy`, `SyscallTarget`, `StackFrameFilter`, and `FaultErrno` types replace flat booleans/factories/raw errno ints with exhaustive `when` handling.
- `assert*` / `observe*` / `with*` naming and `SbobEscapeAssertionError` hierarchy are consistent across `:kernelhound` public API.
- If the experimental bridge split is executed, core `:kernelhound` compiles and passes tests without `requires transitive dev.mazewall.enforcer` and bridge modules stay independently loadable.
- Update `kernelhound/api/kernelhound.api` (and any affected bridge `*.api` snapshots) via `./gradlew updateKotlinAbi`, update `docs/architecture/proposal-testing-profiler.md` and `docs/guides/testing-with-mazewall.md`, and verify with `./gradlew :kernelhound:test :kernelhound:apiCheck`.

---
<!-- id: issue-20270102-010500-533-kernelhound-optional-policy-adt-refactor-syscallmatchers  file: issue-20270102-010500-533-kernelhound-optional-policy-adt-refactor-syscallmatchers.md -->
