---
title: "Smaller worker authority"
severity: "MEDIUM"
status: "superseded"
priority: medium
dependencies: []
component: "portal-runtime"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Smaller worker authority

**Context:**
Allow workload-specific filesystem and network capabilities rather than one broad permission set; preserve legitimate operation through narrowly scoped grants. (Java4Shell-roadmap P2 #14)

**Release boundary (2026-12-02):** Named per-workload sandbox presets are outside the security-primitives release. Workers keep the fixed baseline. See [issue-20261201-233548-428](issue-20261201-233548-428-state-the-security-primitives-portal-release-bound.md). Reopen this only when a workload cannot run on that baseline and a reviewed authority variant is designed.

**Needed:**
1. Define the workload-specific authority requirements for the intended Portal workload.
2. Replace the broad static permission set with narrowly scoped grants for that workload.
3. Add policy-scoping tests proving workers receive only their workload grants.
4. Preserve legitimate operation via integration tests on supported JDKs.
5. Run owning focused checks and the project completion gate.

---

**Disposition (`superseded`, 2026-12-14):** Unscheduled roadmap/enhancement idea consolidated into [docs/plans/IDEAS.md](../../../plans/IDEAS.md).

<!-- id: issue-20261120-170410-059-smaller-worker-authority  file: issue-20261120-170410-059-smaller-worker-authority.md -->
