---
name: fix_backlog_item
description: >
  TDD protocol for an open ADK backlog item. Trigger on: fix backlog, implement
  this issue, resolve issue.
---

# Fix backlog item

1. Read the issue in `docs/internals/backlog/` (list with `./scripts/adkw backlog`). Answer its questions from the repo before asking a human.
2. Check symbol impact with `./scripts/sg.sh` (`ast-grep`) or `jbcontext` (`code_search`).
3. Write a failing test. Do not implement until it fails for the right reason.
4. Implement the smallest fix. Do not swallow errors or disable tests to get green.
5. Run the relevant project test command.
6. **Landed code closes the issue immediately:** once the scoped fix and its runnable host/CI regression tests pass, delete the issue file via `git rm docs/internals/backlog/issue-*.md` in the same resolving commit, record the closure rationale in the commit message / PR body, update the owning `docs/architecture/*.md` doc if behavior or invariants changed, and run `./scripts/adkw check-backlog` (`./gradlew validateBacklog`).
7. Never keep a landed fix open waiting on unprovisioned hardware, passive future CI runs, or downstream release matrices (record qualification scope in the PR/architecture doc or `STABILITY.md`). Never cite `.superpowers/` or `build/scratch/`.
