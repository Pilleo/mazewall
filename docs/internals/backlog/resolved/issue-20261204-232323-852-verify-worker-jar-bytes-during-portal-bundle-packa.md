---
title: "Verify worker JAR bytes during Portal bundle packaging"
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

# 🟡 [Severity: MEDIUM]: Verify worker JAR bytes during Portal bundle packaging

**Context:**
A worker JAR could change between its digest pass and the ZIP write without failing publication.

**Needed:**
1. Bound both reads and verify the actual JAR bytes in the ZIP staging pass.

## Verification

PortalWorkerBundleCacheFunctionalTest forces same-length drift, growth and truncation between the reads.

---
<!-- id: issue-20261204-232323-852-verify-worker-jar-bytes-during-portal-bundle-packa  file: issue-20261204-232323-852-verify-worker-jar-bytes-during-portal-bundle-packa.md -->
