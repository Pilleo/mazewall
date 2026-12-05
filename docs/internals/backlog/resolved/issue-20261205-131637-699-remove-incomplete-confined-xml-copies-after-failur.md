---
title: "Remove incomplete confined XML copies after failure"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/verify_confined_helper_results.py"
target_symbols:
  - "_copy_verified_reports"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Remove incomplete confined XML copies after failure

**Context:**
An interrupted report copy left partial XML and prevented same-path retry.

**Needed:**
1. Remove files acquired by the failed copy and keep pre-existing destinations intact.

## Verification

A copy fixture fails on the second file, succeeds on retry, and preserves an existing destination.

---
<!-- id: issue-20261205-131637-699-remove-incomplete-confined-xml-copies-after-failur  file: issue-20261205-131637-699-remove-incomplete-confined-xml-copies-after-failur.md -->
