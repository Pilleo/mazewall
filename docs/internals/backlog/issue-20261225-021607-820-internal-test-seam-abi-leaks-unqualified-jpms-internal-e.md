---
title: "Remaining :enforcer public API test-seam leaks (SandboxDispatcher, InstallationReceipt, Platform/MazewallEvents)"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/InstallationReceipt.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/api/Platform.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/diagnostics/MazewallEvents.kt"
target_symbols:
  - "SandboxDispatcher.getOrCreateElasticPool,InstallationReceipt,Platform.resetToDefault,MazewallEvents"
open_questions: false
---

# [HIGH] Remaining :enforcer public API test-seam leaks (SandboxDispatcher, InstallationReceipt, Platform/MazewallEvents)

**Context:** Cross-module JPMS exports, `:profiler` `kotlinx.serialization` demotion, `:portals:{codegen,worker}` Gradle `api()`/`implementation()`/lazy `Provider`/`@MazewallInternal` cleanup, and `:sbob:runtime` duplicate `KernelCapabilities` removal landed in Wave 3 (`fix/jpms-abi-flakes-and-sbob-capabilities`). Three `:enforcer` public API test-seam leaks remain for Wave 4.

**Needed:** Internalize the remaining 3 `:enforcer` test seams and regenerate `enforcer/api/enforcer.api`.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer (`enforcer/` + `enforcer/api/enforcer.api`)
- **Execution Phase:** Wave 4 (`:enforcer` API seam pruning)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Remaining Locations
1. `SandboxDispatcher.getOrCreateElasticPool`: `@PublishedApi` on non-inline caller.
2. `InstallationReceipt` 10-arg public constructor in `enforcer/src/main/kotlin/io/mazewall/enforcer/api/InstallationReceipt.kt`.
3. `Platform.resetToDefault()` and `MazewallEvents` mutators exposed in public `.api`.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `:enforcer` files and update `enforcer/api/enforcer.api` via `./gradlew :enforcer:updateKotlinAbi`.
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:apiCheck unitCheck` locally before opening/updating the PR.

---
<!-- id: issue-20261225-021607-820-internal-test-seam-abi-leaks-unqualified-jpms-internal-e  file: issue-20261225-021607-820-internal-test-seam-abi-leaks-unqualified-jpms-internal-e.md -->
