---
status: active
owner_packages: ["dev.mazewall.build"]
last_verified: 2026-12-25
---

# Mazewall Documentation & Harness Standards

Mazewall follows a **Harness-Engineered documentation model**: small, evergreen architectural specs in versioned Markdown, immutable ADRs for load-bearing trade-offs, a hot-only active backlog, and automated build gates keeping links and invariants synchronized with code.

## Directory Contract

| Path | Purpose | Line Budget | Update Rule |
|---|---|---|---|
| `docs/architecture/*.md` | Evergreen subsystem specs | `<= 350` lines (`active`/`experimental`), `<= 300` lines (`frozen`), uncapped for `proposal-*.md` | **Consult -> Build -> Update** in the same commit when behavior/APIs change |
| `docs/decisions/ADR-*.md` (and dated deferrals) | Immutable Architecture Decision Records ("why") | `<= 80` lines per new ADR | Append new ADRs rather than mutating historical rationale |
| `docs/internals/backlog/issue-*.md` | **Hot-only** active work items & bugs | None (keep issues self-contained & clear) | `git rm` on completion rather than archiving to `resolved/` or maintaining index READMEs |
| `docs/diagrams/*.puml`, `*.svg` | Curated teaching sequence diagrams | Curated manually | No auto-generated class dumps; update only for protocol shifts |
| `docs/plans/ROADMAP.md`, `IDEAS.md` | Release roadmap & deferred enhancements | Kept concise | Hold speculative ideas in `IDEAS.md` without implementing unrequested scaffolding |
| `docs/presentation/` | Slide/figure decks for external talks | Unmanaged by coding harness | **Excluded from coding-agent context** unless explicitly requested |

## Mandatory Frontmatter Schema (`docs/architecture/*.md`)

Every file in `docs/architecture/` must start with exactly three metadata keys:

```yaml
---
status: active | experimental | frozen | proposal
owner_packages: ["dev.mazewall.enforcer", "..."]
last_verified: YYYY-MM-DD
---
```

## Bidirectional Code Pointers (`// @ref:`)

Safety-critical classes place a repo-relative `// @ref:` comment before their primary declaration (above any KDoc block and separated from KDoc by a blank line, satisfying `ktlint` `no-consecutive-comments`) pointing to the authoritative doc (and optional `#section` anchor):

```kotlin
// @ref: docs/architecture/enforcer-bpf.md#bpf-construction — BPF linear scan and 8-bit jump constraint

/** ... */
internal object BpfFilter { ... }
```

- Verified automatically by `./gradlew validateDocRefs` (wired into `unitCheck` and `check`).
- Leading `/` paths, `..` traversal segments, and missing target files fail the build.

## Hot Backlog Workflow

- Active issues live directly under `docs/internals/backlog/issue-<timestamp>-<seq>-<slug>.md` (no `README.md`, `HISTORY.md`, or `resolved/` folder).
- List, scaffold, and validate active issues via `./scripts/adkw backlog`, `./scripts/adkw new-issue --title "..."`, and `./scripts/adkw check-backlog` (`./gradlew validateBacklog`).
- When an issue is fixed or dropped, delete (`git rm`) its file in the resolving commit; Git history (`archive/pre-doc-prune`) preserves closed rationale.

## Code Intelligence & Scratch Hygiene

- Use `./scripts/sg.sh` (`ast-grep`) for structural searches and `jbcontext` (`code_search`) for semantic discovery instead of legacy removed `adkw slice`/`blast-radius` commands.
- Write ephemeral scratch files, test dumps, or drafts inside `build/scratch/` (gitignored), never inside `.claude/`, `.codex/`, `.superpowers/`, or tracked docs.
- Versioned Git documentation (`AGENTS.md`, `docs/architecture/`, `docs/decisions/`) is authoritative over any external agent memory (`agentmemory`).

## Parallel Branch & Generated-Doc Merge Hygiene

- `.gitattributes` configures `docs/internals/backlog/*.md merge=union` for conflict-free concurrent backlog entries and `docs/architecture/atlas.md merge=ours-regen` for the generated boundary atlas (structural topology only; conflicts are rare).
- Run `./scripts/adkw setup-git` once per machine checkout to register `merge.ours-regen.driver=true` and `rerere.enabled=true` locally. Without that driver, Git falls back to standard 3-way merge (`git checkout --theirs docs/architecture/atlas.md` during rebase).
- Never hand-resolve conflicts in `docs/architecture/atlas.md` or `*/api/*.api`; after rebasing onto `origin/master`, regenerate them via `./gradlew updateArchitectureAtlas updateKotlinAbi` so `:verifyArchitectureAtlas` and `:checkKotlinAbi` pass. Volume metrics (files, LOC, `.api` lines, concepts, package hotspots) are generated on demand via `./gradlew reportArchitectureMetrics` (not tracked in Git).
- Before editing shared modules or architecture docs in parallel across machines, run `./scripts/adkw pr-overlaps <path-or-prefix>...` to detect overlapping open/draft PRs, and open a Draft PR early to publish your claimed paths.
