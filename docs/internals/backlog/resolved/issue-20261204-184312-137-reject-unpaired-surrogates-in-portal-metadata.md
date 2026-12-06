---
title: "Reject unpaired surrogates in Portal metadata"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCatalogResource.kt"
target_symbols:
  - "PortalCatalogResource"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject unpaired surrogates in Portal metadata

**Context:**
The metadata byte check silently replaced invalid UTF-16 code units.

**Needed:**
1. Encode strictly before checking the existing metadata byte limit.

## Verification

PortalCatalogGenerationTest checks both unpaired surrogate types, a supplementary character, and the 4096-byte limit.

---
<!-- id: issue-20261204-184312-137-reject-unpaired-surrogates-in-portal-metadata  file: issue-20261204-184312-137-reject-unpaired-surrogates-in-portal-metadata.md -->
