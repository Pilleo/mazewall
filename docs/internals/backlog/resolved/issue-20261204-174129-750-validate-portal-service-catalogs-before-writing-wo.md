---
title: "Validate Portal service catalogs before writing worker cache entries"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntimeConfig.kt"
target_symbols:
  - "PortalRuntimeConfig"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Validate Portal service catalogs before writing worker cache entries

**Context:**
Classpath configuration copied worker artifacts before validating service group compatibility.

**Needed:**
1. Validate the service catalog before materializing artifact resources.

## Verification

The classpath configuration test refuses incompatible group metadata before creating the cache. Matching and conflicting explicit artifact override controls retain their original behavior.

---
<!-- id: issue-20261204-174129-750-validate-portal-service-catalogs-before-writing-wo  file: issue-20261204-174129-750-validate-portal-service-catalogs-before-writing-wo.md -->
