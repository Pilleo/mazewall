---
name: fix_backlog_item
description: >
  TDD protocol for an open ADK backlog item. Trigger on: fix backlog, implement
  this issue, resolve issue.
---

# Fix backlog item

1. Read the issue in `docs/internals/backlog/`. Answer its questions from the repo before asking a human.
2. `./scripts/adkw blast-radius <Symbol>`. If it is not `READY`, record degraded evidence and continue.
3. Write a failing test. Do not implement until it fails for the right reason.
4. Implement the smallest fix. Do not swallow errors or disable tests to get green.
5. Run the relevant project test command.
6. `./gradlew refreshBacklogTotals validateBacklogIndex` (and `./scripts/adkw check-backlog` if installed). Check `git status` and preserve unrelated edits.
7. **Landed code closes the issue immediately:** once the scoped fix and its runnable host/CI regression tests pass, set `status: "resolved"` (or `"wont-fix"` / `"superseded"` where applicable) and `git mv` the file to `docs/internals/backlog/resolved/`. Never keep a landed fix open waiting on unprovisioned hardware, passive future CI runs, or downstream release matrices (record qualification scope in the PR/design doc or `STABILITY.md`). Never turn issue files into multi-hundred-line session diaries or cite ephemeral `/tmp/` paths.
