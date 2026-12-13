---
title: "Ship independently runnable pitch ready Koog document agents"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "integrations"
target_modules: []
target_files:
  - "demos/koog-document-agent"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: HIGH]: Ship independently runnable pitch ready Koog document agents

**Context:**
Approved full pitch plan Tasks0-2 and Koog portion Task5: standalone published-only consumer, real scripted AIAgent normal/denied/allowed flows, strict bounded reader, generated process Markdown outline service with test-only denial/crash controls, safe model-facing failures preserving local originals. No new production backend, no live provider, no self-approval or false isolation. Approved app-only agents-core1.3.0 dependency and existing SDK versions.

**Needed:**
1. Task0 pin merged baseline and publication/marker availability; Task1 reader/agent tests RED->GREEN; Task2 published codegen/opaque bounded outline service; Task5 safe request-specific error observations; Task7 copied-consumer integration, final review/gates. Track progress here, no worktrees/plan files/journals.

## Outcome

- Standalone builds use exact published SDK/plugin-marker bytes, with strict
  dependency verification, locking and configuration-cache checks.
- Trusted bootstrap binds the document root; real AIAgent denial/recovery tests
  preserve host-canary bytes and require actual platform-worker retirement.
- Generated opaque outline workers enforce64KiB input/16KiB output/128headings and
  exclude fenced code. Denial/crash controls stay in a separate test-only project.
- Safe model observations retain original failures and exact call correlation;
  missing correlation refuses provider execution. Successful content/prompts and
  remote providers are not thereby trusted.

Host, packaged-native, archive and closure checks passed; [current qualification](issue-20261029-112338-058-qualify-copied-pitch-consumers-measurements-and-ho.md).
Local publication staging does not establish remote release authenticity. No model
or credential inspection was used for qualification. Open pending managed landing.

---

## Resolution (2026-12-13)

Closed as obsolete: `:integrations:koog` is retired in favor of Spring AI (`ToolCallback` / `spring-ai-agent`).

---
<!-- id: issue-20261029-112338-086-ship-independently-runnable-pitch-ready-koog-docum  file: issue-20261029-112338-086-ship-independently-runnable-pitch-ready-koog-docum.md -->
