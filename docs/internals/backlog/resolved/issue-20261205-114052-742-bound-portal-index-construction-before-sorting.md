---
title: "Bound Portal index construction before sorting"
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

# 🟡 [Severity: MEDIUM]: Bound Portal index construction before sorting

**Context:**
Portal index generation allocated and sorted the full index before checking its byte bound.

**Needed:**
1. Count strict UTF-8 entry bytes and LF terminators while collecting keys.

## Verification

Runtime and Codegen fixtures cover exact UTF-8 boundaries and reject overlong indexes without consuming subsequent keys.

---
<!-- id: issue-20261205-114052-742-bound-portal-index-construction-before-sorting  file: issue-20261205-114052-742-bound-portal-index-construction-before-sorting.md -->
