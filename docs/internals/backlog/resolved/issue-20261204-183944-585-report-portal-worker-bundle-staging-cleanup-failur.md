---
title: "Report Portal worker bundle staging cleanup failures"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/WorkerBundleMaterializer.kt"
target_symbols:
  - "WorkerBundleMaterializer"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Report Portal worker bundle staging cleanup failures

**Context:**
Staging deletion failures disappear during extraction or concurrent publication.

**Needed:**
1. Finish owned staging exactly once and keep cleanup evidence.

## Verification

WorkerBundleMaterializerTest covers once-only retirement after an extraction error and publication race.

---
<!-- id: issue-20261204-183944-585-report-portal-worker-bundle-staging-cleanup-failur  file: issue-20261204-183944-585-report-portal-worker-bundle-staging-cleanup-failur.md -->
