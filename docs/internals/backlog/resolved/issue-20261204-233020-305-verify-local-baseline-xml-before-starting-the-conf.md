---
title: "Verify local baseline XML before starting the confined lane"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/run_local_build.sh"
target_symbols:
  - "run_local_build"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Verify local baseline XML before starting the confined lane

**Context:**
The local split build skipped the baseline XML verifier that CI requires.

**Needed:**
1. Validate preserved baseline XML between a successful host build and the confined lane.

## Verification

The real verifier runs in the shell fixture and an all-skipped baseline stops before the fake Docker lane.

---
<!-- id: issue-20261204-233020-305-verify-local-baseline-xml-before-starting-the-conf  file: issue-20261204-233020-305-verify-local-baseline-xml-before-starting-the-conf.md -->
