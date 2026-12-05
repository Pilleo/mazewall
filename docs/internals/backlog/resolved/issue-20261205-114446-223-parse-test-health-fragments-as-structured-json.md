---
title: "Parse test-health fragments as structured JSON"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "build"
target_modules: []
target_files:
  - "buildSrc/src/main/java/io/mazewall/build/TestHealthAggregateAction.java"
target_symbols:
  - "TestHealthAggregateAction"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Parse test-health fragments as structured JSON

**Context:**
Text matching accepted truncated or nested fragments as valid current evidence.

**Needed:**
1. Read required top-level fields using the Gradle JSON parser and serialize the parsed object.

## Verification

The focused test-health fixture rejects truncated and nested-only fragments while retaining valid reports.

---
<!-- id: issue-20261205-114446-223-parse-test-health-fragments-as-structured-json  file: issue-20261205-114446-223-parse-test-health-fragments-as-structured-json.md -->
