---
title: "Retire stopped containers owned by the confined build"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: [":"]
target_files:
  - "scripts/run_confined_helper_tests.sh"
target_symbols:
  - "finish"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Retire stopped containers owned by the confined build

**Context:**
A confined lane run left its stopped container behind even after collecting its receipt.

**Needed:**
1. Verify terminal state, then remove only the acquired ID and keep command evidence.

## Verification

Fake-Docker fixtures check exact ownership, receipt ordering, unverified states and visible removal failures.

---
<!-- id: issue-20261204-184635-302-retire-stopped-containers-owned-by-the-confined-bu  file: issue-20261204-184635-302-retire-stopped-containers-owned-by-the-confined-bu.md -->
