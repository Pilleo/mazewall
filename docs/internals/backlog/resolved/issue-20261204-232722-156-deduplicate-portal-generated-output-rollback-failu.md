---
title: "Deduplicate Portal generated output rollback failures"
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

# 🟡 [Severity: MEDIUM]: Deduplicate Portal generated output rollback failures

**Context:**
Repeated observes of one rollback IOException inflated suppressed failures for generated output publication.

**Needed:**
1. Apply the shared identity-aware CleanupFailures precedence in generation and publication.

## Verification

PortalStubGeneratorTest confirms repeated secondary failures appear once, the primary identity is stable, and rollback continues.

---
<!-- id: issue-20261204-232722-156-deduplicate-portal-generated-output-rollback-failu  file: issue-20261204-232722-156-deduplicate-portal-generated-output-rollback-failu.md -->
