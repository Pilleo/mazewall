---
title: "Report missing bundle inputs in portalCheck"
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

# 🟡 [Severity: MEDIUM]: Report missing bundle inputs in portalCheck

**Context:**
A partially configured portalCheck failed with a generic unset Gradle property error.

**Needed:**
1. Report both required input properties before touching the archive, digest or scratch directory.

## Verification

Codegen fixtures cover missing properties independently and together, no services, and normal portalCheck verification.

---
<!-- id: issue-20261205-114259-732-report-missing-bundle-inputs-in-portalcheck  file: issue-20261205-114259-732-report-missing-bundle-inputs-in-portalcheck.md -->
