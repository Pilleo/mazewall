---
title: "Decentralize remaining central module allowlists (PathRouter, WorkflowValidator, VerifySupportedApiSurface, VerifyJpmsModules, SidecarConfinementWitnessTest)"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] Decentralize remaining central module allowlists (PathRouter, WorkflowValidator, VerifySupportedApiSurface, VerifyJpmsModules, SidecarConfinementWitnessTest)

**Context:** `ArchitectureAtlasPolicy.discoverPublishedModules` now derives published modules dynamically from `settings.gradle.kts` and `id("mazewall.publishing-conventions")`, eliminating the hardcoded `PUBLISHED_MODULES` list. Several other central allowlists and module registries remain hardcoded and force unrelated PRs to edit shared files:

- `tools/ci/src/main/kotlin/io/mazewall/ci/PathRouter.kt` (`BaselineKernelTarget` and module/path trigger prefix lists). Note: `tools/ci` is a separate Gradle build with no access to the root project model, so it needs either a generated/shared manifest or declarative filesystem-based discovery.
- `tools/ci/src/main/kotlin/io/mazewall/ci/WorkflowValidator.kt` (workflow lane/cache/output mirror registries).
- `build-logic/src/main/kotlin/io/mazewall/build/VerifySupportedApiSurface.kt` (`PORTAL_ARTIFACTS`, `PORTAL_IMPLEMENTATION_PACKAGES`, `SUPPORTED_PLATFORM_TYPES`, `MODULE_FORBIDDEN_SYMBOLS`).
- `build-logic/src/main/kotlin/io/mazewall/build/VerifyJpmsModules.kt` (hardcoded module/export check lists).
- `tests/repository/src/test/kotlin/io/mazewall/SidecarConfinementWitnessTest.kt` (`PRODUCTION_MODULES` currently omits `:portals:processor`).

**Needed:**
1. Where build-logic tasks run inside the root project model, consume `ArchitectureAtlasPolicy.discoverPublishedModules` or per-module Gradle extension metadata instead of maintaining separate lists.
2. Update `SidecarConfinementWitnessTest` to discover production modules from `settings.gradle.kts` (or include `:portals:processor` immediately as part of the switch).
3. For `tools/ci` (`PathRouter`, `WorkflowValidator`), evaluate a lightweight declarative manifest or keeping only security-invariant checks rather than mirroring module lists and step output names across builds.
4. Keep existing fail-closed behavior and add regression tests verifying newly added modules are picked up without editing central allowlists.

---
<!-- id: issue-20261226-210923-935-decentralize-remaining-central-module-allowlists-pathrou  file: issue-20261226-210923-935-decentralize-remaining-central-module-allowlists-pathrou.md -->
