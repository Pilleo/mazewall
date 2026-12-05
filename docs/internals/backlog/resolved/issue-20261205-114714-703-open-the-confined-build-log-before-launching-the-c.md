---
title: "Open the confined build log before launching the command"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/capture_confined_build_log.py"
target_symbols:
  - "capture"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Open the confined build log before launching the command

**Context:**
The capture helper could launch a child even when its log file could not be opened.

**Needed:**
1. Acquire the log before starting the subprocess.

## Verification

The fixture blocks the log path and a real child never creates its startup marker. Live output and byte-limit fixtures pass.

---
<!-- id: issue-20261205-114714-703-open-the-confined-build-log-before-launching-the-c  file: issue-20261205-114714-703-open-the-confined-build-log-before-launching-the-c.md -->
