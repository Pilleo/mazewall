---
title: "State the security-primitives portal release boundary"
severity: "MEDIUM"
status: "resolved"
priority: medium
dependencies: []
component: "portal-runtime"
target_modules: []
target_files:
  - "docs/internals/designs/enforcer/process-portal-design.md"
  - "docs/internals/designs/portal/local-service-isolation-design.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: State the security-primitives portal release boundary

**Resolution (2026-12-02):** Both Portal designs now state the fixed baseline, resource-only profiles, and fail-closed launch boundary. Backlog and whitespace checks passed.

**Context:**
The security-primitives roadmap keeps one fixed worker baseline and one launch rule. Named sandbox presets, a policy language, and a second adaptive worker pool are outside this release. Write that boundary into the portal design so later work does not implement the rest of docs/MazeWall_Security_Primitives_Roadmap.pdf as current scope.

**Needed:**
1. In process-portal-design.md, state that this release keeps the existing worker baseline: classpath and java.home, process-creation denial, and network denial. PortalWorkerProfile remains heap and cgroup limits only.
2. State that named sandbox presets, a universal policy language, and a second adaptive worker pool are outside this release.
3. State that workers are spawned only while the broker JVM has not applied a MazeWall filter, and point at [issue-20261201-233514-786](issue-20261201-233514-786-refuse-portal-worker-spawn-after-this-jvm-applies-.md) for the fail-closed behavior. Do not describe a launcher as part of this release. [issue-20261120-170351-396](../issue-20261120-170351-396-controlled-worker-spawning.md) and [issue-20261120-170410-059](../issue-20261120-170410-059-smaller-worker-authority.md) stay deferred.
4. In local-service-isolation-design.md, point the per-profile policy sentence at that boundary so deferred path and syscall variants are not current work.
5. Do not change runtime code. Run ./scripts/adkw check-backlog and git diff --check.

---
<!-- id: issue-20261201-233548-428-state-the-security-primitives-portal-release-bound  file: issue-20261201-233548-428-state-the-security-primitives-portal-release-bound.md -->
