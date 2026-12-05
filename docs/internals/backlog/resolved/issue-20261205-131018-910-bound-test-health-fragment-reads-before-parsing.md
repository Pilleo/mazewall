---
title: "Bound test-health fragment reads before parsing"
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

# 🟡 [Severity: MEDIUM]: Bound test-health fragment reads before parsing

**Context:**
Test-health reads were unbounded before parsing.

**Needed:**
1. Read at most the eight MiB limit plus one byte and diagnose bad UTF-8 by path.

## Verification

Direct aggregation covers the byte limit, overflow, and malformed UTF-8 with no stale aggregate.

---
<!-- id: issue-20261205-131018-910-bound-test-health-fragment-reads-before-parsing  file: issue-20261205-131018-910-bound-test-health-fragment-reads-before-parsing.md -->
