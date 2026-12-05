---
title: "Publish measurement summaries only for completed runs"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/measure_gradle.sh"
target_symbols:
  - "measure_gradle"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Publish measurement summaries only for completed runs

**Context:**
An interrupted or failed measurement published a partial summary CSV under the final name.

**Needed:**
1. Write rows to a private pending CSV and publish on completion.

## Verification

A runner fixture fails at the fourth invocation and retains diagnostic output without a summary.

---
<!-- id: issue-20261205-131512-814-publish-measurement-summaries-only-for-completed-r  file: issue-20261205-131512-814-publish-measurement-summaries-only-for-completed-r.md -->
