---
title: "Re-enable CodeQL Kotlin extraction when CodeQL supports Kotlin 2.5.0"
severity: "MEDIUM"
status: "blocked"
blocked_by: "upstream github/codeql-action bundle supporting Kotlin 2.5.0"
dependencies: []
open_questions: false
---

# [MEDIUM] Re-enable CodeQL Kotlin extraction when CodeQL supports Kotlin 2.5.0

**Context:** CodeQL bundle `v2.27.7` (`github/codeql-action` `v4.39.7`, commit `536ab0cf61cdc964bbc218ac93b5274e7c297b2c`) fails on Kotlin `2.5.0` with `Kotlin version 2.5.0 is too recent. CodeQL currently supports versions below 2.4.30`. To keep Java and C++ CodeQL scanning active without blocking PRs, `.github/workflows/security-scanners.yml` sets `CODEQL_EXTRACTOR_JAVA_AGENT_DISABLE_KOTLIN: "true"` while Semgrep OSS (`config/semgrep/mazewall-security.yml`) continues scanning Kotlin, Java, and C++.

**Needed:** Once an upstream `github/codeql-action` bundle supports Kotlin `2.5.0`, bump the pinned action SHA and remove `CODEQL_EXTRACTOR_JAVA_AGENT_DISABLE_KOTLIN: "true"` in `.github/workflows/security-scanners.yml`, update `docs/architecture/testing-strategy.md`, verify `Security Scanners / CodeQL (java-kotlin)` passes cleanly, and delete this issue file.

---
<!-- id: issue-20261222-044751-743-re-enable-codeql-kotlin-extraction-when-codeql-supports  file: issue-20261222-044751-743-re-enable-codeql-kotlin-extraction-when-codeql-supports.md -->
