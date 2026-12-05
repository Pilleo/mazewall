---
title: "Require matching filenames for confined test suites"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/verify_confined_helper_results.py"
target_symbols:
  - "verify"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Require matching filenames for confined test suites

**Context:**
A correctly named confined suite passed under an unrelated XML filename.

**Needed:**
1. Apply the shared filename check to both test lanes.

## Verification

The receipt fixture renames one otherwise valid confined suite and confirms rejection.

---
<!-- id: issue-20261205-114704-127-require-matching-filenames-for-confined-test-suite  file: issue-20261205-114704-127-require-matching-filenames-for-confined-test-suite.md -->
