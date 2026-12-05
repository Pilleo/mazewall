---
title: "Validate archived backlog links and duplicates"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "buildSrc/src/main/java/io/mazewall/build/BacklogIndexValidator.java"
target_symbols:
  - "BacklogIndexValidator"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Validate archived backlog links and duplicates

**Context:**
Archived index rows were ignored by backlog validation.

**Needed:**
1. Validate archived paths and resolved membership without requiring the full archive to be indexed.

## Verification

Fixtures cover broken, duplicate, non-resolved, and escaping archive links alongside valid historical rows.

---
<!-- id: issue-20261205-131613-305-validate-archived-backlog-links-and-duplicates  file: issue-20261205-131613-305-validate-archived-backlog-links-and-duplicates.md -->
