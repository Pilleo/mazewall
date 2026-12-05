---
title: "Reject unexpected tasks in fresh test-health evidence"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "buildSrc/src/main/java/io/mazewall/build/TestHealthAggregateAction.java"
target_symbols:
  - "TestHealthAggregateAction"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject unexpected tasks in fresh test-health evidence

**Context:**
A fresh report could claim a task outside the configured test inventory.

**Needed:**
1. Check configured task identity for the current invocation while retaining multiple forks and stale diagnostics.

## Verification

The focused test-health fixture rejects unknown task identities and retains both reports from a known task.

---
<!-- id: issue-20261205-114614-790-reject-unexpected-tasks-in-fresh-test-health-evide  file: issue-20261205-114614-790-reject-unexpected-tasks-in-fresh-test-health-evide.md -->
