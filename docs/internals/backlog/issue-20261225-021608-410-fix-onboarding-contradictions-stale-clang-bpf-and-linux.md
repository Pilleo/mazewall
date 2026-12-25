---
title: "Fix onboarding contradictions, stale Clang BPF and Linux 7.0+ Portal claims, split-brain README entrypoints, nonexistent Mazewall.installOnProcess error, and duplicate ADR-006"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "docs"
target_files:
  - "README.md,GETTING_STARTED.md,STABILITY.md,enforcer/README.md,profiler/README.md,enforcer/src/main/kotlin/io/mazewall/seccomp/ProcessFilterInstaller.kt,docs/architecture/overview.md,docs/public-api.md,docs/guides/portal-service-isolation.md"
target_symbols:
  - "ProcessFilterInstaller"
open_questions: false
---

# [MEDIUM] Fix onboarding contradictions, stale Clang BPF and Linux 7.0+ Portal claims, split-brain README entrypoints, nonexistent Mazewall.installOnProcess error, and duplicate ADR-006

**Context:** 4 READMEs claim Clang BPF + nonexistent invocation_state.c are required; 4 docs claim Portals require Linux 7.0+/ABI v8 (direct Portals/RawPortal run on Linux 5.13+); README.md teaches 3 competing Tier 1 APIs, hides RawPortal/SealedProcessSpawner, links ABI fixtures instead of preview/ quickstarts, and links a stale '0 lines of code' memo; ProcessFilterInstaller.kt:138 names nonexistent Mazewall.installOnProcess; profiler/README.md cites nonexistent scripts/run_tests.sh; ADR-006 is duplicated.

**Needed:** Purge Clang BPF requirements, separate Linux 5.13+ direct Portals/RawPortal from ABI v8 root daemon, unify onboarding around ProcessLockdown + InProcessDomain.call + AutoCloseable SandboxedProcess + attack-detection table, fix broken error/script/package/version references, and renumber duplicate ADR-006 to ADR-007.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Spring-Docs (Documentation & Onboarding Owner)
- **Execution Phase:** Phase B (Final Documentation & Quickstart Sync after Public API Cutover)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `README.md:206-217`, `GETTING_STARTED.md:53-55`, `demos/cli-demo/README.md:7-19`, `demos/README.md:5-7`: claim Clang with BPF backend and nonexistent `profiler/src/main/c/btf/invocation_state.c` are required to build `:profiler` / `:demos:cli-demo`.
- `README.md:485`, `STABILITY.md:33`, `docs/architecture/overview.md:58`, `docs/guides/portal-service-isolation.md:218-219`: claim Portals require Linux 7.0+ / Landlock ABI v8, hiding that direct `PortalRuntime` and zero-codegen `RawPortal` run on Linux 5.13+ (ABI v1+).
- `README.md`: teaches 3 competing Tier 1 APIs on one page, leaks FDs in `MazewallProcess` snippet, hides `SealedProcessSpawner` and `RawPortal`, links internal ABI fixtures instead of `tests/consumers/preview/`, links outdated `"MazewallProcess has 0 lines of code"` memo (`README.md:121`), and repeats 150-word audit-spec paragraphs.
- Broken references: `ProcessFilterInstaller.kt:138` (`Mazewall.installOnProcess`), `profiler/README.md:247` (`./scripts/run_tests.sh`), `overview.md:31` (`io.mazewall.enforcer.policy`, `PolicyPresets.READ_ONLY`), `public-api.md:21` (`io.mazewall`), `GETTING_STARTED.md:36` (`2.4.20` vs `2.4.21`), `GETTING_STARTED.md:421` (`IO_MAZEWALL_FALLBACK` claim), and duplicate `ADR-006` numbering (`ADR-006-library-capability-summaries-over-bytecode-heuristics.md`).

### Implementation Blueprint
1. Purge Clang BPF prerequisites and separate Linux 5.13+ direct Portals / `RawPortal` from optional Linux 7.0+ ABI v8 root daemon across all 4 docs.
2. Rewrite `README.md`, `GETTING_STARTED.md`, `enforcer/README.md`, `profiler/README.md`, and `portal-service-isolation.md` around the unified 6-workflow showcase (`ProcessLockdown.install` / `.builder`, `domain.call`, `AutoCloseable` `SandboxedProcess` + `SealedProcessSpawner`, `PortalRuntime.builder` + `RawPortal`, `ScopedProfiler.capture` + `MazewallProfiler`), link `tests/consumers/preview/`, and add the **"What Happens When a Policy Blocks an Operation"** exception & attack-detection table.
3. Fix `ProcessFilterInstaller.kt:138`, `profiler/README.md:247`, `overview.md:31`, `public-api.md:21`, Kotlin `2.4.21`, and renumber `ADR-006-library-capability-summaries-over-bytecode-heuristics.md` -> `ADR-007` (updating its inbound links).

### Module Boundary & Parallel-Agent Guardrails
- Touch Markdown docs, `ProcessFilterInstaller.kt:138`, and consumer preview examples.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew validateDocRefs verifyArchitectureAtlas validateBacklog consumerCheck` and `git diff --check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021608-410-fix-onboarding-contradictions-stale-clang-bpf-and-linux  file: issue-20261225-021608-410-fix-onboarding-contradictions-stale-clang-bpf-and-linux.md -->
