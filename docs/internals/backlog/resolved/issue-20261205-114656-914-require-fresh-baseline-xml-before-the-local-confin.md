---
title: "Require fresh baseline XML before the local confined build"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/run_local_build.sh"
target_symbols:
  - "run_local_build"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Require fresh baseline XML before the local confined build

**Context:**
A successful host command could leave existing baseline XML and still start the confined lane.

**Needed:**
1. Record the host-phase start under the lock and require fresh baseline XML before starting Docker.

## Verification

A shell fixture with a successful stub Gradle command and old XML fails before running the confined lane. The positive fixture writes fresh XML.

---
<!-- id: issue-20261205-114656-914-require-fresh-baseline-xml-before-the-local-confin  file: issue-20261205-114656-914-require-fresh-baseline-xml-before-the-local-confin.md -->
