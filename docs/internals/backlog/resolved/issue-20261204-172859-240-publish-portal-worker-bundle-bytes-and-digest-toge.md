---
title: "Publish Portal worker bundle bytes and digest together"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules: [":portals:codegen"]
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalWorkerBundleTask.kt"
target_symbols:
  - "PortalWorkerBundleTask"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Publish Portal worker bundle bytes and digest together

**Context:**
The archive could be replaced before writing the digest succeeded, leaving a mismatched bundle pair.

**Needed:**
1. Stage both outputs and restore prior files when publication fails.

## Verification

The bundle task preserves the old archive when its digest destination is invalid and restores both files on a failed digest move. The four focused cases include basename changes, repacks, and relocation with byte-identical cache restoration.

---
<!-- id: issue-20261204-172859-240-publish-portal-worker-bundle-bytes-and-digest-toge  file: issue-20261204-172859-240-publish-portal-worker-bundle-bytes-and-digest-toge.md -->
