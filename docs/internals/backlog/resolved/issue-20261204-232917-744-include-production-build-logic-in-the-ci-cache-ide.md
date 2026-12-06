---
title: "Include production build logic in the CI cache identity"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "ci"
target_modules: []
target_files:
  - "scripts/ci_cache_key.sh"
target_symbols:
  - "ci_cache_key"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Include production build logic in the CI cache identity

**Context:**
Changing tracked buildSrc production code or resources did not invalidate the container cache identity.

**Needed:**
1. Track production build logic through the same job-scoped key helper.

## Verification

The real Git fixture changes tracked Kotlin, Java and resource inputs and preserves generated, fixture and unrelated-source exclusions.

---
<!-- id: issue-20261204-232917-744-include-production-build-logic-in-the-ci-cache-ide  file: issue-20261204-232917-744-include-production-build-logic-in-the-ci-cache-ide.md -->
