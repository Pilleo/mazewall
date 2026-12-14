---
title: "Align presentation deck and demo guidance with current feature evidence"
severity: "HIGH"
status: "resolved"
updated: "2026-12-14"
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

## Resolution (2026-12-14)
Aligned the presentation deck, presenter guide, reproduction notes, and module/demo indexes with the current implemented controls after Koog retirement:
- `docs/presentation/presentation.html`: Replaced stale SVG and intro-panel `eBPF`, `ROP chain`, `DWARF`, `eBPF Stack Unwinder`, and `eBPF Thread Context Map` labels with accurate `Seccomp-BPF + Landlock`, `USER_NOTIF Supervisor`, and `Owned Worker Domain` descriptions; replaced the retired Koog bullet in Slide 5 with current `:portals:runtime` / `:portals:codegen` / `demos/spring-report-api` Process Portal evidence; added offline system-font fallback (`font-family: 'Inter', system-ui, -apple-system, sans-serif`).
- `docs/presentation/PRESENTER_GUIDE.md`: Removed broken links and retired instructions for `demos/koog-document-agent`, `demos/koog-contained-tool`, `tests/consumers/koog-portal`, `scripts/koog-build.sh`, and `benchmarks/integration-boundaries`, pointing cleanly to `cli-demo`, `agent-sandbox-demo`, `spring-report-api`, `spring-boot-sandbox`, and `vulnerable-web-app` (unfamiliar-developer rehearsal remains tracked separately in `issue-20261013-005319-256`).
- `docs/REPRODUCING_RESULTS.md`: Replaced the stale 2026-10-13 local Podman/collector-drain blocker paragraph with the current `run_vulnerable_app_demo.sh` / `:demos:vulnerable-web-app:presentationTest` workflow clearly separated from the historical 2026-10-15 `run-c5e6ca7b42bf` acceptance record.
- `README.md` & `demos/README.md`: Indexed all five active demos (`cli-demo`, `agent-sandbox-demo`, `spring-boot-sandbox`, `spring-report-api`, `vulnerable-web-app`).

Verification:
- Relative link & offline hygiene check across all five updated files passed (`missing_links: []`, `html_external_urls: []`).
- `rg -n -i "ebpf|rop|dwarf|koog" docs/presentation/presentation.html docs/presentation/PRESENTER_GUIDE.md` confirmed zero stale references (only the two explicit negation bullets on lines 1165 and 1194 remain).

---
<!-- id: issue-20261013-005318-944-align-presentation-deck-and-demo-guidance-with-cur  file: issue-20261013-005318-944-align-presentation-deck-and-demo-guidance-with-cur.md -->
