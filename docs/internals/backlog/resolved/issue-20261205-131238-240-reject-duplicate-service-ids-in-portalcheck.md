---
title: "Reject duplicate service IDs in portalCheck"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules: [":portals:codegen"]
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalDiagnosticTasks.kt"
target_symbols:
  - "PortalCheckTask"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject duplicate service IDs in portalCheck

**Context:**
Direct portalCheck configuration silently dropped duplicate service IDs.

**Needed:**
1. Report all duplicated IDs before resolving bundle inputs.

## Verification

Codegen fixtures cover duplicate, distinct, and empty task service inventories.

---
<!-- id: issue-20261205-131238-240-reject-duplicate-service-ids-in-portalcheck  file: issue-20261205-131238-240-reject-duplicate-service-ids-in-portalcheck.md -->
