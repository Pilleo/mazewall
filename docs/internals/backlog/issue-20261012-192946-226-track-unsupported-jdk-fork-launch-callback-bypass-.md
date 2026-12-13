---
title: "Track unsupported JDK FORK launch callback bypass in supervised agent demo"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "core"
target_modules: []
target_files:
  - "demos/agent-sandbox-demo"
target_symbols:
  - "StacktraceScopingPolicy"
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: MEDIUM]: Track unsupported JDK FORK launch callback bypass in supervised agent demo

**Context:**
Task4a actual JDK25 FORK-mode probe allowed the malicious web-stack shell without a custom spawn verdict. Possible CLONE provenance is untraced; only early VFORK bootstrap is supported.

**Needed:**
1. Reproduce the exact FORK callback gap with actual syscall provenance and supported launch controls; determine a separately reviewed fail-closed supported scope without broad CLONE supervision, permission unions or JVM coordination regressions.


## Deferral (2026-12-13)

- Scoped to the legacy `demos/agent-sandbox-demo` `USER_NOTIF` `VFORK`/`FORK` callback (`AgentDemo.kt` already fails closed when `launchMechanism != vfork`) and superseded once Track 1 `MazewallProcess` replaces ad-hoc `ProcessBuilder` tool calls.
---
<!-- id: issue-20261012-192946-226-track-unsupported-jdk-fork-launch-callback-bypass-  file: issue-20261012-192946-226-track-unsupported-jdk-fork-launch-callback-bypass-.md -->
