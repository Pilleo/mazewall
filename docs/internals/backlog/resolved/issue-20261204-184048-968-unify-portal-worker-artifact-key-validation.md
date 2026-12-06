---
title: "Unify Portal worker artifact key validation"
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

# 🟡 [Severity: MEDIUM]: Unify Portal worker artifact key validation

**Context:**
Codegen allowed repeated dots in generated worker keys, which runtime rejects.

**Needed:**
1. Use the runtime key boundary during index encoding and validate before writing metadata.

## Verification

PortalCatalogGenerationTest checks a valid dotted key and keeps previously published metadata after rejection.

---
<!-- id: issue-20261204-184048-968-unify-portal-worker-artifact-key-validation  file: issue-20261204-184048-968-unify-portal-worker-artifact-key-validation.md -->
