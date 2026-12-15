---
name: create_backlog_issue
description: >
  Create a structured ADK backlog issue. Use when filing a bug, gap, or task.
  Trigger on: new issue, backlog, file a bug.
---

# Create backlog issue

**Do NOT file a backlog issue for:**
- Speculative ideas or future roadmap enhancements (add a 1-line bullet to `docs/plans/IDEAS.md`).
- External repositories or scratch-VM ops issues.
- Whole-release or hardware qualification checklists (track those in `STABILITY.md` or `docs/plans/ROADMAP.md`).

Every backlog issue must be an actionable in-repo bug or technical debt item whose acceptance criteria can run in this repository (`status: open`, or `status: blocked` with a non-empty `blocked_by:` reference). `docs/internals/backlog/` is hot-only: closed issues are deleted via `git rm` when resolved rather than archived in `HEAD`.

Do not invent issue filenames.

```bash
./scripts/adkw new-issue --title "<title>" --severity MEDIUM --file <path> --symbol <Symbol> --context "<why>" --step "<first needed step>"
./scripts/adkw backlog
./scripts/adkw check-backlog
```

`--title` is required. Unknown flags fail. The issue id matches the filename. No arbitrary line cap applies to active debugging details, and do not reference `.superpowers/` or `build/scratch/`. Keep one issue to one change.
