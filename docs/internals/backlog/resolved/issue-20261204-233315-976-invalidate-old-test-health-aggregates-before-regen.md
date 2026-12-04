---
title: "Invalidate old test-health aggregates before regeneration"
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

# 🟡 [Severity: MEDIUM]: Invalidate old test-health aggregates before regeneration

**Context:**
A malformed current fragment left the previous successful aggregate visible.

**Needed:**
1. Clear prior output before validating fragments and retain the original failure if staging cleanup fails.

## Verification

The focused verification fixture creates a passing aggregate, injects a malformed fragment and requires the failing build to leave no previous aggregate.

---
<!-- id: issue-20261204-233315-976-invalidate-old-test-health-aggregates-before-regen  file: issue-20261204-233315-976-invalidate-old-test-health-aggregates-before-regen.md -->
