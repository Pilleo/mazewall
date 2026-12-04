---
title: "Preflight Portal worker artifact catalogs before caching"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: [":portals:runtime"]
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalWorkerArtifactCatalog.kt"
target_symbols:
  - "PortalWorkerArtifactCatalog"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Preflight Portal worker artifact catalogs before caching

**Context:**
Catalog loading cached earlier artifacts before discovering missing later resources.

**Needed:**
1. Resolve every metadata record and its bundle resource before cache materialization.

## Verification

PortalServiceManifestTest verifies a later missing record leaves the cache absent and valid multiple entries load.

---
<!-- id: issue-20261204-184223-283-preflight-portal-worker-artifact-catalogs-before-c  file: issue-20261204-184223-283-preflight-portal-worker-artifact-catalogs-before-c.md -->
