---
title: "Preserve Portal cgroup ownership on creation failure"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCgroupController.kt"
target_symbols:
  - "RealPortalCgroupController"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Preserve Portal cgroup ownership on creation failure

**Context:**
The setup failure handler could delete a directory that the launcher never acquired.

**Needed:**
1. Separate creation from configuration rollback and preserve both setup and cleanup failures.

## Verification

A disposable filesystem collision retains the prior directory and the original creation exception. Acquired-directory controls verify successful deletion and retained cleanup refusal after configuration failure.

---
<!-- id: issue-20261204-183529-041-preserve-portal-cgroup-ownership-on-creation-failu  file: issue-20261204-183529-041-preserve-portal-cgroup-ownership-on-creation-failu.md -->
