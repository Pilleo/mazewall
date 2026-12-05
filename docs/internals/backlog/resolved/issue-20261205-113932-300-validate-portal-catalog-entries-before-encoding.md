---
title: "Validate Portal catalog entries before encoding"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCatalogResource.kt"
target_symbols:
  - "encodeIndex"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Validate Portal catalog entries before encoding

**Context:**
Portal index encoders could emit duplicate entries or invalid service IDs their loaders rejected.

**Needed:**
1. Apply the service ID value type and reject duplicate entries before encoding.

## Verification

The runtime fixture exercises valid sorted output, invalid IDs and duplicate keys in both producers.

---
<!-- id: issue-20261205-113932-300-validate-portal-catalog-entries-before-encoding  file: issue-20261205-113932-300-validate-portal-catalog-entries-before-encoding.md -->
