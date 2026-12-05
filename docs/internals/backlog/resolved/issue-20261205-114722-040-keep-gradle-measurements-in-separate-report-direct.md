---
title: "Keep Gradle measurements in separate report directories"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "scripts/measure_gradle.sh"
target_symbols:
  - "measure_gradle"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Keep Gradle measurements in separate report directories

**Context:**
Measurement labels could overwrite a prior run or route reports outside the checkout.

**Needed:**
1. Validate a single label, resolve the reports parent inside the checkout, and acquire a fresh run directory.

## Verification

A stub Gradle runner confirms successful fresh output and rejects reused labels and out-of-checkout paths before launch.

---
<!-- id: issue-20261205-114722-040-keep-gradle-measurements-in-separate-report-direct  file: issue-20261205-114722-040-keep-gradle-measurements-in-separate-report-direct.md -->
