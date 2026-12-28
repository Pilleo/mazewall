---
title: "Collapse xray-report.html guarantee-gap list inside details disclosure and surface risk strip above the fold"
severity: "MEDIUM"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/core/src/main/resources/io/mazewall/sbob/core/xray-report.html"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/XrayLoaderAndRendererPitestTest.kt"
target_symbols:
  - "renderBanner"
open_questions: false
---

# [MEDIUM] Collapse xray-report.html guarantee-gap list inside details disclosure and surface risk strip above the fold

**Context:** In xray-report.html (lines 143-166 and 311-312), renderBanner() is mounted above riskStripHost and renders every entry in report.guaranteeGaps expanded inline. On typical 30-55 JAR applications (emitting 40-54 per-artifact REFLECTION_OR_DYNAMIC_DISPATCH and UNRESOLVED_ENV_OR_SYSPROP entries), the amber disclaimer list spans ~3,500 px (4-5 screens) before the risk-flag summary counters, search/filter controls, or any artifact card appear.

**Needed:** Keep the fail-closed WHAT THIS X-RAY CANNOT GUARANTEE banner header, severity counts, and kernel-confinement callout visible while wrapping the per-gap item list in a collapsible <details><summary> disclosure (defaulting open only when completeness === 'PARTIAL_UNVERIFIED' or artifacts.length === 0) and rendering riskStripHost above the fold; update HTML renderer tests in XrayLoaderAndRendererPitestTest.

---
<!-- id: issue-20261228-190135-264-collapse-xray-report-html-guarantee-gap-list-inside-deta  file: issue-20261228-190135-264-collapse-xray-report-html-guarantee-gap-list-inside-deta.md -->
