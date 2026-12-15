---
title: "Reject a blank Tier E agent library path"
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

# 🟡 [Severity: MEDIUM]: Reject a blank Tier E agent library path

**Context:** `MazewallProfiler.profileCommand` treats a blank `AgentOptions.agentLibrary` as a request to read `MAZEWALL_TIER_E_AGENT`. The source comment says to reject that path when callers need a missing-path error. `Path.of("")` therefore never reaches the runner. A caller cannot observe that the library was missing, and a set environment variable silently replaces it. The `agent-run` CLI always passes `--agent`. `AgentStrategyTest` only uses `Path.of("/opt/agent.so")`, so the blank path is untested.

**Needed:** Reject a blank `agentLibrary` before reading the environment and before calling the runner. Do not add a new public constructor in this change. A blank path is not a supported way to select `MAZEWALL_TIER_E_AGENT`. Cover the rejection in `AgentStrategyTest` with an injected `AgentCommandRunner` that is not invoked.

Verify with `./gradlew :profiler:test --tests io.mazewall.profiler.AgentStrategyTest`.

---
<!-- id: issue-20261215-002946-240-reject-a-blank-tier-e-agent-library-path  file: issue-20261215-002946-240-reject-a-blank-tier-e-agent-library-path.md -->
