---
title: "Present real input document output through the generated Portal worker"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies: []
component: "integrations"
target_modules: []
target_files:
  - "demos/koog-document-agent/src/main/kotlin/demo/koog/OutlineFileApplication.kt"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Present real input document output through the generated Portal worker

**Context:**
Approved useful-application Task4: actual selected Markdown input -> actual process outline output; preserve opaque generated worker, old runPortal/demoPortal/AIAgent tests and separate launch-compatible process baseline. Host file acquisition is not guest parsing containment.

**Needed:**
1. Write actual file-mode native regression RED, implement outline CLI using existing runtime/tool/configuration, require changed output and actual child death, preserve limits/control fixture and update packaging.

## Outcome

`outlineFile`/installed `outline` process actual selected Markdown files through
the opaque worker. Changed files produce changed output; oversized input rejects
before launch and terminal controls reject before display. Legacy commands, parser
limits and the launch-compatible process baseline are preserved.

Native and installed-launcher checks require actual child death before output;
[current qualification](issue-20261029-112338-058-qualify-copied-pitch-consumers-measurements-and-ho.md).
Host acquisition is outside parser containment. The former failed-parser cache
minor was fixed in [the cleanup follow-up](issue-20261030-144908-235-remove-outline-caches-after-confirmed-retirement-o.md).
Open pending managed landing; no installation was replaced.

## Resolution (2026-12-13)
- Fixed in commit 2c2dc791a (real input document output presented through Portal worker).

---
<!-- id: issue-20261030-100712-704-present-real-input-document-output-through-the-gen  file: issue-20261030-100712-704-present-real-input-document-output-through-the-gen.md -->
