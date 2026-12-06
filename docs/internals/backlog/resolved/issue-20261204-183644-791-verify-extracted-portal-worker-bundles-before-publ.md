---
title: "Verify extracted Portal worker bundles before publication"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/WorkerBundleMaterializer.kt"
target_symbols:
  - "WorkerBundleMaterializer"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Verify extracted Portal worker bundles before publication

**Context:**
A bundle with matching archive bytes but an invalid extracted layout could leave a published cache directory when verification failed.

**Needed:**
1. Apply the existing extracted-content and classpath verification in the staging tree before publishing.

## Verification

A correctly hashed ZIP without worker libraries leaves no published destination and the prior valid bundle remains verifiable. The cache suite also covers existing-entry verification and successful extraction.

---
<!-- id: issue-20261204-183644-791-verify-extracted-portal-worker-bundles-before-publ  file: issue-20261204-183644-791-verify-extracted-portal-worker-bundles-before-publ.md -->
