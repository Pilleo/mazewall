---
title: "Verify staged Portal worker bytes before publishing metadata"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules: [":portals:codegen"]
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PublishPortalWorkerArtifactMetadataTask.kt"
target_symbols:
  - "PublishPortalWorkerArtifactMetadataTask"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Verify staged Portal worker bytes before publishing metadata

**Context:**
A stale sidecar could label different worker bytes and defer the mismatch to applications loading the artifact.

**Needed:**
1. Hash the bounded staged copy and refuse inconsistent metadata before publication.

## Verification

The stale-sidecar test failed before the fix and now preserves the prior resources. The packaged Portal functional fixture loads and verifies the matching bundle from a relocated host JAR.

---
<!-- id: issue-20261204-173256-509-verify-staged-portal-worker-bytes-before-publishin  file: issue-20261204-173256-509-verify-staged-portal-worker-bytes-before-publishin.md -->
