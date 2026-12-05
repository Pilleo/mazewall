---
title: "Require complete confined workload identity receipts"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/verify_confined_helper_results.py"
target_symbols:
  - "check_identity"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Require complete confined workload identity receipts

**Context:**
Missing groups and duplicate identity fields could pass receipt verification.

**Needed:**
1. Require each consumed field exactly once and identify missing or duplicate fields.

## Verification

Fixtures remove and repeat every required field and verify the actual empty-groups format still passes.

---
<!-- id: issue-20261205-114709-462-require-complete-confined-workload-identity-receip  file: issue-20261205-114709-462-require-complete-confined-workload-identity-receip.md -->
