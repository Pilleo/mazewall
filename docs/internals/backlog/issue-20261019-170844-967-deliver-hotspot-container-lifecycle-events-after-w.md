---
title: "Deliver HotSpot container lifecycle events after watcher startup"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "profiler"
target_modules: [profiler]
target_files:
  - "docs/plans/2026-10-19-hotspot-companion-local-evidence.md"
target_symbols:
  - "ContainerWatcher"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Deliver HotSpot container lifecycle events after watcher startup

**Context:**
Original review context, before the local corrections below:
C1 whole-node review reproduced late registration missing add/remove callbacks and ineffective unregister because StartContainerCollection freezes third-party callbacks. Actual current-main port retains the same boundary. Node-agent source is separate from MazeWall; proof is C1-review/watcher-repro.log.

**Needed:**
1. Fix the actual live subscription/dispatch and initial replay ordering boundary; preserve baseline receivers/selectors and prove late add, remove, re-add and real unregister with race checks.

**Local evidence / remaining gate:**
The original C1 defect was corrected in local `2fd19c15`, but whole53-file review
still rejected I1: raw collection replay could resurrect a pointer after watcher
Remove and before another subscriber allowed deletion. That failed review and its
525-pass covered-case receipt remain historical, not retroactively approved.
Scoped node fix `fd108c3b410dbc06e53984e311b6abc9b9a0fe29` orders current watcher
membership/registration/selected replay/live submissions under the existing mutex
and queue, removing command-local stale replay. The actual assembled proof goes
3fail→3pass in both modes; permanent controls include positive initial replay,
pre-delete barriers, selectors/host exemption, unregister/re-add and independent
baseline delivery. Scoped review: I1ADDRESSED, SpecPASS/QualityAPPROVED,0findings.
Final529connected+30covering race parent/subtest PASS records,0failures/0skips,
guards and ordinary binary pass. No new API/budget/authority. See
[current node evidence](../../plans/2026-10-19-hotspot-companion-local-evidence.md#subsequent-whole-feature-review)
for exact current-main/immutable development graph and retained receipts.
Locally addressed only: issue stays open; no publication/merge, released pins,
workspace-off/full privileged CI/image/native/persisted-profile acceptance yet.

**Current-checkout port (2026-10-23):** Remaining-plan Task4a reproduced the
startup-frozen receiver, late registration/current replay and command-local raw
replay failures in this checkout. Its six-file minimal port includes necessary
predecessor callback assembly, preserving current metadata/filter behavior.
Independent review then reproduced an overtaken Add resurrecting membership;
its scoped current-pointer/pre-delete guard correction passes behavioral controls
in both modes and connected watcher/cmd race checks (2.625s/4.150s), with clean
scoped re-review. Unregister invalidates queued subscription
work, not an entered callback: feature-owned stop/join remains required. This
host-only checkpoint does not replace the historical receipts or close the
release/native/persisted-profile gates. See the
[remaining plan](../../superpowers/plans/2026-10-23-hotspot-remaining-acceptance.md).

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Depends on external Kubescape repositories (`kubescape/node-agent`, `kubescape/storage`), external bridge publication, or live Kubernetes persisted-profile cluster qualification outside this repository, scheduled for Track 4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`).

**Unblock Path:** In Track 4, check out the external Kubescape fork/cluster testbed alongside pinned collector/bridge artifacts, run the required race and persisted-profile cluster qualification suites, record CI/cluster receipts, and archive.

<!-- id: issue-20261019-170844-967-deliver-hotspot-container-lifecycle-events-after-w  file: issue-20261019-170844-967-deliver-hotspot-container-lifecycle-events-after-w.md -->
