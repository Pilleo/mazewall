---
title: "Require executed tests in baseline lane XML receipts"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: [":"]
target_files:
  - "scripts/verify_confined_helper_results.py"
target_symbols:
  - "verify"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Require executed tests in baseline lane XML receipts

**Context:**
Baseline receipt validation trusted aggregate skip claims and accepted entirely skipped suites.

**Needed:**
1. Reconcile skips with testcase elements and require at least one executed result in the baseline lane.

## Verification

Confined helper CI tests verify skip-count discrepancies, fully skipped baseline rejection and valid partial skips.

---
<!-- id: issue-20261204-184713-019-require-executed-tests-in-baseline-lane-xml-receip  file: issue-20261204-184713-019-require-executed-tests-in-baseline-lane-xml-receip.md -->
