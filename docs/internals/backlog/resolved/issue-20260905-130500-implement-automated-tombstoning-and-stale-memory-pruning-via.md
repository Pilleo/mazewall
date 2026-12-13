---
title: "Implement automated tombstoning and stale memory pruning"
severity: "MEDIUM"
status: "resolved"
priority: low
dependencies: []
component: "testing"
target_modules:
  - ":platform"
target_files:
  - "scripts/audit_negative_memory.py"
needs_kernel: false
core_lock: false
effort: "medium"
autonomy: "supervised"
open_questions: false
review_verdict: skipped
has_side_effects: true

paperclip_issue_id: "1bfc0377-5c27-47df-91b5-8a3177cc7e5a"
paperclip_identifier: "MAZ-1488"
---

# 🟡 [Severity: MEDIUM]: Implement automated tombstoning and stale memory pruning

**Context:**
Codanna has been removed from this repository. Do not restore it to implement this issue.
The original Python target and commands below are historical. The operator-approved
2026-10-14 cleanup retired this bespoke helper; its bytes remain available at
`96789e51`. Any future automatic memory-deletion capability needs a fresh scope
under the existing agent memory/control-plane tools, rather than restoring that script.

As a codebase evolves through refactorings, classes and methods get renamed, moved, or deleted entirely. Negative memories and past bug records in `agentmemory` that reference deleted symbols become obsolete noise, cluttering the token budget and confusing autonomous agents with ghost invariants. By leveraging Codanna's fast AST symbol index, an automated audit script can verify the existence and caller counts of all symbols referenced in memory, pruning or tombstoning records whose target symbols no longer exist in the code tree.

**Needed:**
The numbered steps below are historical and must not be implemented; they depend on the removed Codanna index.
1. Update `scripts/audit_negative_memory.py` to extract symbol identifiers from all indexed negative memory records.
2. For each extracted symbol, query `codanna retrieve symbol <symbol_name>`.
3. If Codanna reports the symbol is missing or has 0 callers after a refactor, mark the memory entry as tombstoned in `.codanna/negative_memory_tombstones.json`.
4. Call `agentmemory.memory_governance_delete` or flag the memory to prevent it from being injected during agent turns.
5. Provide a CLI command `--dry-run` to preview stale memory candidates before committing deletions.
6. Verify by running `python3 scripts/audit_negative_memory.py --dry-run`.

---

**Verification:** `./gradlew :tools:orchestrator:checkBacklog` plus the `verify_cheap` commands above (if any).

## Resolution (2026-12-13)

Closed as obsolete: Codanna integration was removed from the repository.

---
<!-- id: issue-20260905-130500  file: issue-20260905-130500-implement-automated-tombstoning-and-stale-memory-pruning-via.md -->
<!-- Agent: fill Context and Needed; add files/symbols if the impact walk missed them. Do not rename the file. -->
