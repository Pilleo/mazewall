---
title: "Delete the runner-owned Tier E definition directory after profileCommand"
severity: "MEDIUM"
status: "open"
priority: high
dependencies: []
component: "profiler"
target_modules:
  - ":profiler"
target_files:
  - "profiler/src/main/kotlin/io/mazewall/profiler/api/MazewallProfiler.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/AgentStrategyTest.kt"
target_symbols:
  - "MazewallProfiler"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Delete the runner-owned Tier E definition directory after profileCommand

**Context:** `MazewallProfiler.profileCommand` calls `Files.createTempDirectory("tier-e-agent")` when `AgentOptions.definitions` is null, then keeps only the definitions file path. The source comment says this directory is never deleted. `close()` only sets `closed`. A thrown agent run leaves the same directory behind. That directory holds the native definition file, which is the post-run stack dictionary of class and method frames, plus the ready-gate sibling. `AgentStrategyTest` always passes an explicit definitions path, so the owned-temp path is untested.

**Needed:** Remember the directory created for a null definitions path and delete it after `profileCommand` returns or throws. A cleanup failure must not hide the original run failure. Leave a caller-supplied definitions path in place, including when the run throws. Cover both outcomes in `AgentStrategyTest` with an injected `AgentCommandRunner`.

Verify with `./gradlew :profiler:test --tests io.mazewall.profiler.AgentStrategyTest`.

---
<!-- id: issue-20261215-002107-613-delete-the-runner-owned-tier-e-definition-director  file: issue-20261215-002107-613-delete-the-runner-owned-tier-e-definition-director.md -->
