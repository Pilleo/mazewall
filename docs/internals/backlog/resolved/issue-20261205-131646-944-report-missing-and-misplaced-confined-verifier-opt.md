---
title: "Report missing and misplaced confined-verifier options"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/verify_confined_helper_results.py"
target_symbols:
  - "main"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Report missing and misplaced confined-verifier options

**Context:**
The verifier reported missing confined time as stale data and silently ignored baseline copy requests.

**Needed:**
1. Require the confined time option and scope report copying to confined mode.

## Verification

CLI fixtures cover missing confined time, misplaced copy options, and valid baseline reads with either timestamp form.

---
<!-- id: issue-20261205-131646-944-report-missing-and-misplaced-confined-verifier-opt  file: issue-20261205-131646-944-report-missing-and-misplaced-confined-verifier-opt.md -->
