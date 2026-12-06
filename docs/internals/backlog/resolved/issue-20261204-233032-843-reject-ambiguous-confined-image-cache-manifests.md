---
title: "Reject ambiguous confined image cache manifests"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "ci"
target_modules: []
target_files:
  - "scripts/confined_ci_image.sh"
target_symbols:
  - "restore_image"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject ambiguous confined image cache manifests

**Context:**
The confined image cache reader ignored records appended after a valid first line.

**Needed:**
1. Read exactly one fixed-width manifest containing the recipe stamp, digest and image ID.

## Verification

The fake Docker fixture rejects repeated records, blank trailing lines and extra fields before attempting image load. Valid records still restore.

---
<!-- id: issue-20261204-233032-843-reject-ambiguous-confined-image-cache-manifests  file: issue-20261204-233032-843-reject-ambiguous-confined-image-cache-manifests.md -->
