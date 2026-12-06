---
title: "Stream confined build logs to their receipt as output arrives"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/run_confined_helper_tests.sh"
target_symbols:
  - "capture_confined_build_log"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Stream confined build logs to their receipt as output arrives

**Context:**
The runner log stayed empty until the child wrote 64 KiB or exited, obscuring live build diagnosis.

**Needed:**
1. Capture available pipe chunks and flush retained bytes while preserving the original limit and exit receipts.

## Verification

A real child writes a short line and waits. The fixture observes it before child exit and verifies exact output bounds and exit receipts after overflow.

---
<!-- id: issue-20261204-233048-617-stream-confined-build-logs-to-their-receipt-as-out  file: issue-20261204-233048-617-stream-confined-build-logs-to-their-receipt-as-out.md -->
