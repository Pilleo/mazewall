---
title: "Define independent profiler outcomes and upstream maintenance budget"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "profiler"
target_modules: []
target_files:
  - "profiler/HOTSPOT_AGENTLESS.md"
target_symbols: []
open_questions: false
updated: "2026-12-14"
---

# 🟡 [Severity: MEDIUM]: Define independent profiler outcomes and upstream maintenance budget

**Context:**
Architecture assessment finding 4: useful observational attribution is distinct from policy eligibility and future-path coverage. docs/internals/research/hotspot-sbob-coverage-and-performance.md:37-72 records 400 marked operations and 380 useful routes with completeness and policy eligibility false. profiler/hotspot-agentless/patches/README.md:10-24 lists local upstream overlay families. Acceptance: a bounded profiler milestone defines supported behavior scope, unknown/loss accounting, upgrade-diff usefulness, collection CPU/RSS and application latency measurements; an overlay inventory names ownership, upstream disposition and maintenance budget. Enforcement delivery must not require universal agentless attribution. Existing release and native-qualification issues retain ownership of their work.

**Needed:**
1. Record profiler-specific success and stop criteria, map each local overlay family to its maintenance owner and upstream strategy, and distinguish observation milestones from enforcement eligibility gates.

## Repository review addendum — 2026-11-04 (ARCH-06)

[Finding and acceptance](../reviews/2026-11-04-repository-review-findings.md#arch-06).
`profiler/hotspot-agentless/patches/README.md:12–34,133–160` inventories nine coupled
local review families and native/layout obligations, but not named maintenance
owners, bounded upgrade budgets or stop criteria. Keep one canonical collector;
collector capability, product adapters, recovery and release are separate outcomes.

Extend the existing overlay inventory with owner, upstream disposition, compatibility
corpus and practical upgrade/stop budget. Qualify one deliberately selected upstream/
JDK tuple for identity, accounting, physical retirement and Kotlin/Go conformance,
then the actual relevant adapter outcome. Record collection and application costs
against a bounded use case. Broader capture may validly remain no-go; protocol replay
is not native or Kubernetes persistence acceptance. Current definition-accounting
work and its original-attachment qualification remain with issue042. No second engine,
native run or external-release status is inferred by this review.

---

## Current Status

`profiler/hotspot-agentless` is retained per Track 4.1 (`STABILITY.md:31`) distinct from `BobYamlExporter`. Both external upstream submissions opened during profiler work are now closed — `golang/vulndb#6827` (closed as superseded after upstream fixed `GO-2026-5064`/`5338`/`5622`/`6791`) and `kubescape/storage#455` (closed `not planned`; its `IgnoreRule` sync landed in `#473`, and the `Pilleo/storage` fork is retired as an upstream target). See [kubescape-external-handoff.md](../designs/profiler/kubescape-external-handoff.md). Remaining work is codifying the observational baseline (`400/400` ops, `380/400` useful routes, `coverage.complete=false`, `policyEligibility=false`), stop criteria (`issue-042`), and the full 25-patch overlay inventory with owners/upstream-disposition/freeze-budget in `profiler/HOTSPOT_AGENTLESS.md` and `profiler/hotspot-agentless/patches/README.md`.

<!-- id: issue-20261028-230730-812-define-independent-profiler-outcomes-and-upstream-  file: issue-20261028-230730-812-define-independent-profiler-outcomes-and-upstream-.md -->
