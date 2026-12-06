---
title: "Reject malformed UTF-8 in Portal classpath catalogs"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalServiceManifest.kt"
target_symbols:
  - "PortalServiceManifestCatalog"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject malformed UTF-8 in Portal classpath catalogs

**Context:**
A malformed metadata byte could become a replacement character in service identities or produce a misleading resource lookup failure.

**Needed:**
1. Use a single bounded strict decoder for both artifact and service catalogs.

## Verification

The catalog suite rejects malformed bytes in a manifest field and artifact index, preserves valid Unicode, and retains existing valid-resource and validation cases.

---
<!-- id: issue-20261204-173500-275-reject-malformed-utf-8-in-portal-classpath-catalog  file: issue-20261204-173500-275-reject-malformed-utf-8-in-portal-classpath-catalog.md -->
