---
title: "Publish CI resource receipts atomically"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "ci"
target_modules: []
target_files:
  - "scripts/ci_resource_probe.py"
target_symbols:
  - "main"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Publish CI resource receipts atomically

**Context:**
An incomplete receipt write could replace prior complete evidence.

**Needed:**
1. Stage a complete receipt on the destination filesystem, then atomically replace it.

## Verification

The receipt fixture verifies complete prior evidence after publication failure and preserves child exit handling and cancellation.

---
<!-- id: issue-20261205-131519-113-publish-ci-resource-receipts-atomically  file: issue-20261205-131519-113-publish-ci-resource-receipts-atomically.md -->
