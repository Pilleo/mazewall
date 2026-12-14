---
title: "Preserve unknown-identity HotSpot reporter failures through the fatal owner"
severity: "MEDIUM"
status: "deferred"
priority: high
dependencies: []
component: "profiler"
target_modules: [profiler]
target_files:
  - "profiler/hotspot-agentless/patches/gadget-additions/pkg/symbolizer/otel/structured.go.txt"
target_symbols:
  - "storeTrace"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Preserve unknown-identity HotSpot reporter failures through the fatal owner

**Context:**
Task3 reproduced unknown-definition replacement and processmanager reporter errors being logged without the existing fatal callback; RED receipts are retained in build/kubescape-dev/task-3. Scoped source remedy is implemented with Task3; independent review remains pending.

**Needed:**
1. Review Task3 immutable unknown-definition storage and original-cause callback routing with its RED/GREEN host evidence before closing this issue.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Code and host/race tests already landed under `profiler/hotspot-agentless/`, while archival explicitly waits on an independent delivery/publication review or fresh native qualification of rebuilt collector assets in an authorized rootful Docker/kernel environment (Track 3–4 in `docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`).

**Unblock Path:** Complete independent delivery review of the landed `profiler/hotspot-agentless/` changes and run fresh native collector bundle qualification under authorized rootful Docker (or approve archival against existing host receipts during Track 3–4).

<!-- id: issue-20261018-172609-510-preserve-unknown-identity-hotspot-reporter-failure  file: issue-20261018-172609-510-preserve-unknown-identity-hotspot-reporter-failure.md -->
