---
title: "Bound Portal worker digest sidecar reads"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules: [":portals:codegen"]
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalWorkerDigest.kt"
target_symbols:
  - "readWorkerBundleDigest"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Bound Portal worker digest sidecar reads

**Context:**
Portal metadata and portalCheck each read digest sidecars without a byte bound.

**Needed:**
1. Share a bounded ASCII SHA-256 sidecar reader before publication and diagnostics.

## Verification

Codegen tests cover both tasks rejecting oversized and malformed digest sidecars, preservation of prior metadata, and a real generated sidecar passing portalCheck.

---
<!-- id: issue-20261204-184417-621-bound-portal-worker-digest-sidecar-reads  file: issue-20261204-184417-621-bound-portal-worker-digest-sidecar-reads.md -->
