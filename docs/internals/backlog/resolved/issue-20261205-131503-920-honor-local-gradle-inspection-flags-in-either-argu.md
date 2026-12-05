---
title: "Honor local Gradle inspection flags in either argument order"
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

# 🟡 [Severity: MEDIUM]: Honor local Gradle inspection flags in either argument order

**Context:**
Inspection passed through only with special argument positions.

**Needed:**
1. Forward help, version, or dry-run wherever the Gradle option precedes the option terminator.

## Verification

Shell fixtures verify inspection does not require Docker in either flag order and real builds still require both lanes.

---
<!-- id: issue-20261205-131503-920-honor-local-gradle-inspection-flags-in-either-argu  file: issue-20261205-131503-920-honor-local-gradle-inspection-flags-in-either-argu.md -->
