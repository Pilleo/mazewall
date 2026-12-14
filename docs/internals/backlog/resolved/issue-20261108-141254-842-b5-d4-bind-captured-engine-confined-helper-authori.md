---
title: "B5 D4 bind captured-engine confined helper authority"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "core"
target_modules:
  - "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/ffi/internal/OwnedStackScopingBootstrap.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/PreparedHelperReadPlan.kt"
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/execution/OwnedDomain.kt"
target_symbols:
  - "OwnedStackScopingBootstrap"
  - "PreparedHelperReadPlan"
  - "OwnedDomain"
open_questions: false
updated: "2026-12-14"
---

# 🟢 [Resolved]: B5 D4 bind captured-engine confined helper authority

**Context:**
Parent issue 885: actual confined helper context and lifetime are not bound to the captured Live engine, independent measured support expectations or a proven no-writer interval.

**Needed:**
1. Review and establish the exact counted owner and trusted helper authority handoff from the originating captured Live engine, before any guard refinement. Absence must refuse before daemon/helper/SETUP/native effects; do not accept arbitrary context/native/Ready providers.
2. Bind independently measured T4 final distribution roles, exact ordered managed classpath/loader and B4 cold support closure to an evidenced no-writer interval; do not treat current-file hashes, pinned descriptors or an enum as independent authority. Record the unresolved T4 checker conflict and exact producer decision.
3. Prove exact sealed process, domain/resource generations, canonical policy digest, engine and real ancestry/common time domain; retain manager, child, plan and session through quiescence/rollback and native-before-original-resource retirement.
4. Define reachable behavioral RED/GREEN and actual owned-child negative controls; no fake Ready, no unauthorized public/native activation. Choose exact write paths and individual protected baseline only after controller accepts the concrete authority provider and counted call path.

Parent issue 885; prerequisites [359](issue-20261103-085251-359-provide-live-pre-call-stack-context-before-user-no.md), [957](issue-20261104-122636-957-establish-safe-java-reentry-handling-for-live-nati.md), and [094](issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex.md) are resolved. (Historical workspace planning notes: [Preparation and current blockers](../../../../.superpowers/sdd/2026-11-03-tier-e-improvement-roadmap/b5-d4-helper-authority-preparation085/plan.md), [successor plan](../../../../.superpowers/sdd/2026-11-03-tier-e-improvement-roadmap/b5-d4-helper-authority-preparation085/plan-fixed1.md).)

## Binding preparation clarification

For a missing-authority negative that retains Ready and has zero effects, the actual origin path must check before ClaimRequested/full claim and recheck exact Ready; a later check must instead retain the real claimed/transferred owner and describe actual cleanup. Parent ancestry is checked before spawn, daemon/helper after their creation but before their next dependent effect, and actual worker on its thread before restriction. Construct the real manager with the exact captured RuntimeSnapshot as NativeEngine and its socket manager derived from that engine; retain the exact counted manager/children. (Historical planning link: [successor plan](../../../../.superpowers/sdd/2026-11-03-tier-e-improvement-roadmap/b5-d4-helper-authority-preparation085/plan-fixed1.md).)

## B4-local helper recipe checkpoint — 2026-11-12 (historical snapshot)

The [conditional full-build evidence](../../evidence/tier-e-b5-helper-recipe-20261112.md) records 4,679 XML test invocations, 45 skips, zero failures/errors, and the conditional 15,000 ms FreshJvm setting.

## Controlled child observation and full-gate checkpoint — 2026-11-13 (historical snapshot)

Root accepted the controlled pre-SETUP sample and full002 as **ACCEPT_SCOPED_CONTROLLED_OBSERVATION_WITH_FULL_GATE**; see [portable evidence](../../evidence/tier-e-owned-helper-child-observation-20261113.md).

---

## Current Status

**Resolved (2026-12-14):** Captured-engine helper authority binding (`HelperSupportLifetime.NoWriters`), [issue 359](issue-20261103-085251-359-provide-live-pre-call-stack-context-before-user-no.md), [issue 957](issue-20261104-122636-957-establish-safe-java-reentry-handling-for-live-nati.md), `PreparedHelperReadPlan.resolveLiveRead` Live path confinement, and `OwnedDomain.kt:297` worker-thread `requireHelperReady` symmetry have landed alongside Stage 2 Live `ADDFD+SEND` authorization in [issue 094](issue-20261114-023757-094-b6-bind-authenticated-listener-authorization-to-ex.md) (see [Stage 2 evidence](../../evidence/tier-e-b6-live-authorization-addfd-20261214.md)). Production Live activation guards (`ContainedExecutors.kt:162`, `OwnedDomain.kt:1540`) stay closed pending separate B7 review.

<!-- id: issue-20261108-141254-842-b5-d4-bind-captured-engine-confined-helper-authori  file: issue-20261108-141254-842-b5-d4-bind-captured-engine-confined-helper-authori.md -->

---

## Historical Checkpoints

*Preserved below for audit history; workspace `.superpowers` links below identify non-portable workspace receipts from those prior checkpoints.*

### B5 carrier helper capture and handoff checkpoint — 2026-11-13 (historical)

See [portable evidence](../../evidence/tier-e-b5-carrier-helper-capture-20261113.md).

### Shared session-to-pin retirement checkpoint — 2026-11-13 (historical)

See [portable evidence](../../evidence/tier-e-b5-session-retirement-20261113.md).

### Canonical helper owner and proc-view checkpoint — 2026-11-13 (historical)

See [portable evidence](../../evidence/tier-e-b5-canonical-helper-owner-20261113.md).

### Transferred-helper Ready consumer and B6 refusal — 2026-11-13 (historical)

See [portable evidence](../../evidence/tier-e-b5-transferred-helper-ready-consumer-20261113.md).

### Registered worker admission with B6 refusal — 2026-11-13 (historical)

See [portable evidence](../../evidence/tier-e-b5-registered-worker-admission-20261113.md) and [actor correction supplement](../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b5-registered-worker-admission-actor-correction-supplement-20261113-001.md).

### Scoped history-only helper retirement — 2026-11-13 (historical)

See [portable evidence](../../evidence/tier-e-b5-history-only-helper-retirement-20261113.md) and [controller decision](../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b5-history-only-helper-retirement-controller-decision-20261113-001.md).

### D4 worker/task lifecycle cross-reference — 2026-11-14 (historical)

See [issue 885](issue-20261108-113622-885-b5-d4-bind-owned-worker-task-lifecycle-and-guarded.md) and [portable evidence](../../evidence/tier-e-b5-worker-task-lifecycle-20261114.md).

### Packaged helper: bounded private flow checkpoint — 2026-11-14 (historical)

See [portable evidence](../../evidence/tier-e-b5-packaged-helper-qualification-20261114.md) and [controller decision](../../../../.superpowers/sdd/2026-11-08-tier-e-remaining-work/task2-current-interface-preparation/b5-packaged-helper-controller-decision-20261114-001.md).
