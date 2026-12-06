---
title: "Preserve Portal snapshot spill cleanup failures"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalInputSnapshot.kt"
target_symbols:
  - "PortalInputSnapshot"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Preserve Portal snapshot spill cleanup failures

**Context:**
Snapshot capture discarded failures while closing and deleting an owned spill, obscuring incomplete cleanup.

**Needed:**
1. Attempt both releases and preserve failures with fatal-first precedence.

## Verification

A controlled spill deletion refusal is retained with the original read failure. Injected ordinary and fatal close failures preserve identity and suppression, close once, and still delete the owned spill.

---
<!-- id: issue-20261204-173954-325-preserve-portal-snapshot-spill-cleanup-failures  file: issue-20261204-173954-325-preserve-portal-snapshot-spill-cleanup-failures.md -->
