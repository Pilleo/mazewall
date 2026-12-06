---
title: "Preserve dangling links during Portal output rollback"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "portal-codegen"
target_modules: [":portals:codegen"]
target_files:
  - "portals/codegen/src/main/kotlin/io/mazewall/portal/codegen/PortalCodegenPlugin.kt"
target_symbols:
  - "GeneratedOutputPublisher"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Preserve dangling links during Portal output rollback

**Context:**
Generated output transactions treated dangling links as absent and could lose their prior directory entries.

**Needed:**
1. Back up and restore exact output entries without following links and retire dangling backup entries.

## Verification

PortalStubGeneratorTest forces rollback after publishing over a dangling link and tests successful retirement of its backup.

---
<!-- id: issue-20261204-232517-867-preserve-dangling-links-during-portal-output-rollb  file: issue-20261204-232517-867-preserve-dangling-links-during-portal-output-rollb.md -->
