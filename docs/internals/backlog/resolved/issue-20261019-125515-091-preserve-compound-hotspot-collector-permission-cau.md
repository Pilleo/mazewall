---
title: "Preserve compound HotSpot collector permission causes across schema3 wire"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "profiler"
target_modules: ["profiler", "hotspot-bridge"]
target_files:
  - "profiler/hotspot-agentless/internal/capture/observed.go"
  - "experiments/hotspot-agentless/internal/capture/observed.go"
  - "hotspot-bridge/wire/decoder.go"
target_symbols:
  - "runObserved"
open_questions: false
---

# 🟡 [Severity: HIGH]: Preserve compound HotSpot collector permission causes across schema3 wire

**Context:**
PR540 actual producer EIO plus EACCES probe retains the native error tree but emits only errno5; the SDK loses errors.Is(EACCES). Evidence: build/kubescape-dev/pr540-review-20261019/actual-producer-joined-errno-probe.log. Approved bounded additive schema3 errno_causes fix; no release publication.

**Needed:**
1. Add RED SDK and real producer-to-decoder regressions for joined EIO and permission causes, then implement bounded validated schema3 causes without changing strict encoding.

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Resolution (2026-12-14)

Resolved in `profiler/hotspot-agentless/internal/capture/observed.go` (`ErrnoCauses`) and `internal/bridge/wire/{record.go,decoder.go,copy.go,failure_causes_test.go}` (verified passing under `go test -race`).

<!-- id: issue-20261019-125515-091-preserve-compound-hotspot-collector-permission-cau  file: issue-20261019-125515-091-preserve-compound-hotspot-collector-permission-cau.md -->
