---
title: "Enforce Portal catalog byte limits before publication"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules: [":portals:codegen"]
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalCodegenPlugin.kt"
target_symbols:
  - "GeneratePortalStubsTask"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Enforce Portal catalog byte limits before publication

**Context:**
Codegen could publish service manifests and indexes that the runtime refused because they exceeded the catalog resource bound.

**Needed:**
1. Share the byte limit across the producer and consumer and preserve prior outputs on oversized input.

## Verification

Codegen tests generate manifests and both index styles at exactly 4096 bytes and load them through the runtime. One-byte-over changes fail before publication and leave the earlier metadata intact.

---
<!-- id: issue-20261204-173755-749-enforce-portal-catalog-byte-limits-before-publicat  file: issue-20261204-173755-749-enforce-portal-catalog-byte-limits-before-publicat.md -->
