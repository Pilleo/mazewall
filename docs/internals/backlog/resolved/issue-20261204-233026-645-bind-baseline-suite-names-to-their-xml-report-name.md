---
title: "Bind baseline suite names to their XML report names"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/verify_confined_helper_results.py"
target_symbols:
  - "verify"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Bind baseline suite names to their XML report names

**Context:**
Baseline XML validation accepted unlabeled or copied suites whose filenames disagreed with the declared identity.

**Needed:**
1. Require a nonblank suite name and its exact Gradle report filename.

## Verification

Receipt fixtures cover real names, unnamed suites, and duplicate aliases. The existing Enforcer baseline output also validates.

---
<!-- id: issue-20261204-233026-645-bind-baseline-suite-names-to-their-xml-report-name  file: issue-20261204-233026-645-bind-baseline-suite-names-to-their-xml-report-name.md -->
