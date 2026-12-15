# ADR-005: Living Architecture Docs, Hot Backlog, and Retired Tooling

- **Status:** Accepted
- **Date:** 2026-12-15
- **Area:** Repository harness & agent documentation

## Context

Accumulating point-in-time design specs, hundreds of resolved backlog markdown files, hand-maintained index tables, Paperclip sync scripts, and generated class diagrams caused massive context bloat (~140k stale markdown lines), frequent index merge churn, and brittle agent tooling (`adkw slice` / `blast-radius`).

## Decision

1. Consolidate evergreen specs into concise `docs/architecture/*.md` files (`<= 350` lines active/experimental, `<= 300` lines frozen) and concise ADRs (`docs/decisions/`, `<= 80` lines), enforcing links via `// @ref:` + Gradle `validateDocRefs`.
2. Switch `docs/internals/backlog/` to **hot-only**: only open `issue-*.md` files remain on `HEAD` (`git rm` when resolved); remove `backlog/README.md`, `HISTORY.md`, `resolved/`, and index-rewriting Gradle actions in favor of `./gradlew validateBacklog` and `./scripts/adkw`.
3. Retain `archive/pre-doc-prune` as the historical Git tag for retired evidence, reviews, and closed issues; use `./scripts/sg.sh` (`ast-grep`) and `jbcontext` (`code_search`) for code navigation.
4. Keep Maven Central publishing and speculative linters/diagrammers (`OpenSpec`, `LikeC4`, `D2`, `Qodana`, `Semgrep`, `Lincheck`, `CodeQL`) deferred in `docs/plans/IDEAS.md`.

## Consequences

- Coding agents consult `AGENTS.md` `read_if` tables and update `docs/architecture/` atomically with behavioral changes (`Consult -> Build -> Update`).
- Versioned Git docs are authoritative over any external `agentmemory` notes.
