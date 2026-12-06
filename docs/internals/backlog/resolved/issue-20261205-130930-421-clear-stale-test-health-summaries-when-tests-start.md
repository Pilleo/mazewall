---
title: "Clear stale test-health summaries when tests start"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "buildSrc/src/main/java/io/mazewall/build/TestHealthPlugin.java"
target_symbols:
  - "TestHealthPlugin"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Clear stale test-health summaries when tests start

**Context:**
Direct test commands cleared fork fragments and left the prior aggregate visible.

**Needed:**
1. Clear the previous summary together with the previous fragments.

## Verification

A direct test run leaves no stale summary and the check lifecycle publishes a fresh aggregate.

---
<!-- id: issue-20261205-130930-421-clear-stale-test-health-summaries-when-tests-start  file: issue-20261205-130930-421-clear-stale-test-health-summaries-when-tests-start.md -->
