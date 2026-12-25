---
title: "ProductionDeploymentVerifier ships obsolete V1 workstation-pinned JDK/Ubuntu hashes, ELF GOT offsets, stale 7-JAR check, and test fixture names in :platform/src/main"
severity: "HIGH"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "platform/src/main/java/io/mazewall/ffi/internal/ProductionDeploymentVerifier.java,platform/src/main/java/io/mazewall/ffi/internal/LiveStackBootstrap.java,platform/src/main/kotlin/io/mazewall/ffi/internal/RealNativeStackContexts.kt,enforcer/src/main/kotlin/io/mazewall/ffi/enforcer/internal/OwnedStackScopingBootstrap.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/OwnedDomainSupport.kt"
target_symbols:
  - "ProductionDeploymentVerifier,LiveStackBootstrap,OwnedStackScopingBootstrap,OwnedDomainSupport"
open_questions: false
---

# [HIGH] ProductionDeploymentVerifier ships obsolete V1 workstation-pinned JDK/Ubuntu hashes, ELF GOT offsets, stale 7-JAR check, and test fixture names in :platform/src/main

**Context:** IMPORTANT ARCHITECTURAL CORRECTION (D6): FrozenStackScoping.Live is Tier E Mode B (libmazewall_live_stack.so, B7 real-kernel qualified on master in PR #742; OwnedDomain.kt:210 only rejects helperless liveHelperContext == null installs by design) and MUST BE PRESERVED. However, ProductionDeploymentVerifier.java in :platform/src/main still carries obsolete V1 scaffolding alongside Manifest v2 (observeCheckedV2): hardcoded developer-workstation JDK 25.0.5+8-LTS / ubuntu:libc6:2.43-2ubuntu2.4 strings, 8 binary SHA-256 hashes, 12 raw ELF GOT offsets, stale classpath.size() != 7 in V1 observeChecked, and :enforcer/src/test fixture class names (managed_fixture, OwnedStackScopingPackagedFixture).

**Needed:** Preserve Tier E Mode B (FrozenStackScoping.Live, LiveStackBootstrap JNI ABI, and Manifest v2 observeCheckedV2), check profiler/native/ C++ callers first, and prune obsolete V1 workstation hashes, ELF offsets, stale 7-JAR observeChecked V1, and :enforcer/src/test fixture names out of :platform/src/main (relocating any V1 test-only constants to :test-support:native-fixtures).

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` `ProductionDeploymentVerifier`, preserving Tier E Mode B `MAZEWALL-MANIFEST 2`)
- **Execution Phase:** Phase A (Immediate Parallel — `platform/src/main/java/io/mazewall/ffi/internal/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- **CRITICAL GUARDRAIL (`D6`):** Do **NOT** delete `FrozenStackScoping.Live`, `LiveStackBootstrap.java` JNI method signatures, or `observeCheckedV2` (`MAZEWALL-MANIFEST 2`)! `FrozenStackScoping.Live` is **Tier E Mode B** (`docs/architecture/tier-e-architecture.md` §4), which is B7 real-kernel qualified (`OwnedDomain.kt:210` only blocks *helperless* `liveHelperContext == null` calls).
- What *is* real debt in `ProductionDeploymentVerifier.java` (720 LOC): lines 27–106, 365–389, 402–511, and 675–719 retain obsolete pre-v2 (`MAZEWALL-MANIFEST 1`) workstation pins (`25.0.5+8-LTS`, `ubuntu:libc6:2.43-2ubuntu2.4`, 8 `.so` SHA-256 digests, 12 raw ELF GOT offsets, `MANAGED_ROLES` `"managed_fixture"`, `:enforcer/src/test` `OwnedStackScopingPackagedFixture` names, and stale `if (classpath.size() != 7)` at L693 after PR #836 shrank `MANAGED_ROLES` to 5).

### Implementation Blueprint
1. Inspect `profiler/native/` (read-only!) to verify every JNI entrypoint called on `LiveStackBootstrap` / `ProductionDeploymentVerifier`.
2. Keep `LiveStackBootstrap` zero-field JNI contract and `observeCheckedV2` (`mazewall-observed-java/2` / `MAZEWALL-MANIFEST 2`) 100% intact.
3. Remove obsolete V1 workstation SHA-256s, ELF hex offsets, `ubuntu:libc6:2.43-2ubuntu2.4`, `classpath.size() != 7` V1 `observeChecked` (if unused by `profiler/native/`), and `:enforcer/src/test` fixture class names from `:platform/src/main`, moving any still-needed test-only oracle constants into `:test-support:native-fixtures` and deduplicating shared runtime/flag/witness helpers (~250–400 LOC cut).

### Module Boundary & Parallel-Agent Guardrails
- Touch `ProductionDeploymentVerifier.java` and its tests; NEVER edit `profiler/native/` or `profiler-tier-e/`, and keep `-PincludeTierE=true` + Docker `CONFINED` B7 qualification green.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :platform:check :enforcer:test -PincludeTierE=true :profiler-tier-e:compileKotlin` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-156-productiondeploymentverifier-ships-workstation-pinned-jd  file: issue-20261225-021605-156-productiondeploymentverifier-ships-workstation-pinned-jd.md -->
