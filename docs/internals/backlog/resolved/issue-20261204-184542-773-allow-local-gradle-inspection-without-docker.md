---
title: "Allow local Gradle inspection without Docker"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: [":"]
target_files:
  - "scripts/run_local_build.sh"
target_symbols:
  - "run_local_build"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Allow local Gradle inspection without Docker

**Context:**
The local build driver applied Docker prerequisites to help, version, and dry runs.

**Needed:**
1. Forward supported inspection commands directly to Gradle and keep both execution lanes mandatory.

## Verification

The shell driver fixture checks all inspection aliases and mandatory execution lanes. Real Gradle help, version, and build dry-run also passed.

---
<!-- id: issue-20261204-184542-773-allow-local-gradle-inspection-without-docker  file: issue-20261204-184542-773-allow-local-gradle-inspection-without-docker.md -->
