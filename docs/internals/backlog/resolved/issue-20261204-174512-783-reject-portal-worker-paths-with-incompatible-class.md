---
title: "Reject Portal worker paths with incompatible classpath delimiters"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalWorkerBundleFormat.kt"
target_symbols:
  - "PortalWorkerBundleFormat"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Reject Portal worker paths with incompatible classpath delimiters

**Context:**
A producer could package library names rejected by extraction or interpreted as multiple classpath entries. Cache root names could also make a valid library path ambiguous.

**Needed:**
1. Validate worker library names during bundling and extraction, and validate paths before exposing a joined worker classpath.

## Verification

The producer fixture refuses colon and backslash library names. Runtime tests refuse incompatible cache roots and archive entries without publishing partial output, and preserve names and cache directories containing spaces.

---
<!-- id: issue-20261204-174512-783-reject-portal-worker-paths-with-incompatible-class  file: issue-20261204-174512-783-reject-portal-worker-paths-with-incompatible-class.md -->
