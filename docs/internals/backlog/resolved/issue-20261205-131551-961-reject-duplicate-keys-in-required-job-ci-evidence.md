---
title: "Reject duplicate keys in required-job CI evidence"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "ci"
target_modules: []
target_files:
  - "scripts/ci_required_gate.py"
target_symbols:
  - "main"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject duplicate keys in required-job CI evidence

**Context:**
The required-job verifier silently selected one value for repeated JSON keys.

**Needed:**
1. Reject duplicate object keys before evaluating lane outcomes.

## Verification

Raw JSON fixtures cover repeated job IDs and result fields. Existing lane outcome tests passed.

---
<!-- id: issue-20261205-131551-961-reject-duplicate-keys-in-required-job-ci-evidence  file: issue-20261205-131551-961-reject-duplicate-keys-in-required-job-ci-evidence.md -->
