---
title: "Align presentation deck and demo guidance with current feature evidence"
severity: "HIGH"
status: "deferred"
priority: high
dependencies: []
component: "docs"
target_modules: []
target_files:
  - "docs/presentation/presentation.html"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: HIGH]: Align presentation deck and demo guidance with current feature evidence

**Context:**
The HTML deck1135-1227 presents eBPF/DWARF/ROP and dynamic kernel identity-map enforcement instead of current Seccomp-BPF/Landlock and experimental USER_NOTIF supervision; it links missing article0-developer-primer.html and loads remote fonts. Root module index omits agent/Koog/Spring; web guidance overstates the current CVE sweep.

**Needed:**
1. Create a concise offline feature story over existing HTML and demo guides, with individually runnable JUnit examples and standard IDE/Gradle reports; label implemented, experimental, hardware-gated and vision items, distinguish synthetic exploitation from real CVE fixtures, and show owned workers versus process Portal isolation.

**Acceptance:** Every current-feature claim points to an executable scenario or exact qualified receipt. Current Seccomp/Landlock/USER_NOTIF and explicit context are not described as implemented eBPF/DWARF/ROP/tenant-memory isolation. Local links resolve; deck works with network disabled and keyboard navigation at presentation resolution. Root and demo indexes include all five demos and actual JDK25 demo setup. Current recipe and historical acceptance provenance are visually distinct.

---
## Repository-review revalidation — 2026-11-04

[KD-02](../reviews/2026-11-04-repository-review-findings.md#kd-02): label deterministic
mock tool calls as synthetic boundary inputs rather than a model/prompt-injection experiment.
Keep presentation statements tied to actual executable controls and qualified outcomes; the
review supplies no model-robustness or production-readiness result.

## Synthetic inputs — 2026-12-05

Koog tool arguments and the agent demo's `MockAttackLlm` calls are labeled
synthetic. Each agent scenario links to its runnable Gradle command.

## Still open

The broader presentation rewrite remains open: executable receipts for every current-feature claim, offline deck checks, and the five-demo index. Synthetic labeling is the landed slice.

---
<!-- id: issue-20261013-005318-944-align-presentation-deck-and-demo-guidance-with-cur  file: issue-20261013-005318-944-align-presentation-deck-and-demo-guidance-with-cur.md -->
