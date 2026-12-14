# mazewall agent guide

mazewall is a Linux JVM sandboxing library built on Seccomp-BPF, Landlock, and the JDK Foreign Function & Memory API. It targets JDK 25 idioms and supports JDK 22 or later.

## Security invariants

- Fail closed. Never swallow, downgrade, or silently bypass `EPERM` or `EACCES`; fallback behavior is opt-in only.
- Never block JVM coordination syscalls. The complete list and argument constraints are in [enforcer/AGENTS.md](enforcer/AGENTS.md).
- Never install seccomp from a virtual thread; it permanently contaminates its carrier. See [enforcer/AGENTS.md](enforcer/AGENTS.md).
- Never combine `SECCOMP_FILTER_FLAG_TSYNC` with `SECCOMP_FILTER_FLAG_NEW_LISTENER`.
- Match every `sock_filter` member to the Linux UAPI: `code` is 16-bit, `jt`/`jf` are 8-bit, and `k` is 32-bit. Never widen `k` or a C `int` to `JAVA_LONG`.
- Never modify, filter, or handle `GITHUB_TOKEN`; credential management is the operator's responsibility.
- Do not make breaking API changes, add dependencies, or change the core BPF linear-scan design without explicit approval.
- Thread-scoped containment is not a complete ACE boundary. Preserve the process-wide Tier 1 baseline and document exact limitations.

## Module boundaries

Read the nearest module instructions before changing code:

- [platform/AGENTS.md](platform/AGENTS.md): FFM layouts, syscall metadata, native-engine isolation.
- [enforcer/AGENTS.md](enforcer/AGENTS.md): containment, JVM floor, Loom, Landlock, and native safety.
- [profiler/AGENTS.md](profiler/AGENTS.md): USER_NOTIF, ptrace/Yama, and profiler protocol.
- [portals/runtime/AGENTS.md](portals/runtime/AGENTS.md), [portals/codegen/AGENTS.md](portals/codegen/AGENTS.md), and [portals/worker/AGENTS.md](portals/worker/AGENTS.md): broker/worker process isolation.

Skills live in `.agents/skills/` and are loaded when their task applies; do not inline their procedures here. Follow [the code-quality standards](.agents/CODE_QUALITY.md) for design and implementation.

## Coding defaults

- Use sealed classes/interfaces for closed states and outcomes, enums for finite choices, and exhaustive `when`/`switch` branches over closed types.
- Use strict domain types and pure decision functions; keep effects at explicit boundaries and necessary mutable state narrowly owned.
- Choose the least visibility needed for each declaration and setter: local/private first, then `internal` or package-private, then public only for a required API or caller. Justify exceptions with an actual interop, lifecycle, or compatibility requirement.
- Always prefer stricter coding practices that help to avoid illegal states and confusion in the future.

## Native and lifecycle discipline

- Keep FFM layouts and downcalls behind `NativeEngine`/`io.mazewall.ffi`; use confined arenas and capture `errno` immediately after a native call.
- Landlock setup precedes Seccomp installation. Preserve that order.
- A file descriptor must be owned before it is closed. Do not mint a closeable token around an invented integer.
- Do not turn kernel, permission, or containment failures into warnings unless the operator explicitly chose that fallback.

## Documentation and worktree safety

- Never create or use Git worktrees unless the operator explicitly authorizes their use for the current task. Work in the current checkout by default; a skill, isolation preference, or generic instruction to continue does not grant worktree permission.
- Read the relevant design document before changing behavior, threat model, native layout, or protocol semantics.
- Keep design documentation and public guidance accurate when behavior changes. Backlog issues track actionable in-repo bugs and debt (`open` or `blocked` with explicit `blocked_by`). Close an issue to `resolved/` immediately when the scoped fix and runnable tests land (`resolved`), when bounded by kernel/JVM physics or non-goals (`wont-fix`), or when moved to OpenSpec / `docs/plans/IDEAS.md` / an external handoff doc (`superseded`). Never hold a landed code fix open for unprovisioned hardware, passive future CI runs, or downstream release matrices (record qualification matrices in `STABILITY.md` or OpenSpec milestones).
- Treat existing uncommitted work as user-owned. Stage only files belonging to the current change.
- Before conflict resolution or branch updates, inspect `git status` and preserve unrelated work with a recoverable stash when needed.

## Pull request workflow

- Do not push directly to the default branch. Use a scoped pull request and preserve unrelated work.
- Preserve serial PR merge handling and reject a task diff that escapes its declared scope.
- Coordinate concurrent agents so they do not mutate the same worktree without explicit assignment.

## Verification

Use focused host tests while iterating:

```bash
./gradlew :<module>:compileKotlin
./gradlew :<module>:test --tests <TestClass>
./gradlew :<module>:test
```

`./gradlew build` is the complete quality gate for included modules: formatting, lint/static analysis, tests, and configured coverage thresholds. Run it once at the completion checkpoint after focused checks pass:

```bash
./gradlew build
```

For kernel-specific iteration, select the owning module's `integrationTest` or `freshJvmTest` task, or use `./scripts/run_containerized_tests.sh kernelCheck` in the configured container environment. For single-class kernel iteration with `--tests`, use `:enforcer:integrationTestFocused --tests <Class>` or `:enforcer:freshJvmTestFocused --tests <Class>` (same for `:profiler`) because running `--tests` on a canonical kernel task discards its local `UP-TO-DATE` history, forcing the next commit to rerun the full suite. The full build already selects integration suites; equivalent commands are alternatives, not additional completion gates. See [the testing strategy](docs/internals/designs/core/testing-strategy.md) for prerequisites and current cache behavior.

Documentation-only changes need reference/link checks, `git diff --check`, and backlog validation; run compilation/tests when executable behavior or build wiring changes.

Build maintenance commands are explicit: `./gradlew format` and `./gradlew installGitHooks` mutate source and checkout setup respectively. Use `./gradlew unitCheck` for host-safe verification and `./gradlew kernelCheck` for privileged integration verification. When dependency declarations change, regenerate and review locks and checksums with `./gradlew dependencies --write-locks --write-verification-metadata sha256`.

Verification efficiency defaults:
- Prefer `--rerun` on the single target task rather than `--rerun-tasks`, which forces upstream `:build-logic`, `:platform`, and `:enforcer` tasks to re-run unnecessarily.
- Keep unsandboxed `./gradlew` and `git` commands unchained (avoid joining helper shell/python steps with `&&`) so prefix auto-approval avoids repeated prompt stalls.

## Code intelligence and backlog

- Use `./scripts/sg.sh` for structural search. Use `./scripts/adkw blast-radius <Symbol>` before changing public or cross-module symbols.
- Use a file outline first for unknown or large files; it is recommended, not a pre-read gate for short or already-understood files.
- Record discovered bugs, security gaps, and kernel nuances as a backlog issue using `./scripts/adkw new-issue`; keep `docs/internals/backlog/README.md` in sync.
- Before a merge or rebase, inspect `git status` and preserve unrelated work. Never use destructive resets or checkouts to discard user changes.

## Useful commands

```bash
./scripts/adkw check-backlog
```

## Agent DevKit (ADK) commands

- Outline unknown or large source files with `./scripts/adkw slice <file-or-class> [--json]` when it reduces reading.
- Before modifying a core symbol, run `./scripts/adkw blast-radius <SymbolName>`.
- Scaffold issues with `./scripts/adkw new-issue --title "<title>"` and run `./scripts/adkw check-backlog` before completion.

<!-- jbcontext-instructions-start -->
# Tools

## Semantic Code Search (jbcontext)

You have access to the jbcontext MCP `code_search` tool for searching the codebase semantically.
This tool can search for code snippets related in meaning to the search query and search objective.

### Query Tips

- Be descriptive: "Where is a function that validates user email addresses" > "email"
- Include context: "Find error handling middleware for HTTP requests with logging"
- Specify what you're looking for: "React component that renders a modal dialog"

### When to use

`code_search` is a **code-discovery** tool. Reach for it only when a task requires finding or understanding code whose location you don't already know.

Skip it - go straight to the right tool - when:

- the task names the exact file, class, or symbol (keyword grep is faster);
- the relevant file is already open or identified;
- the task doesn't involve locating code at all - git operations (rebase, merge, commit), running tests or builds, shell/statusline/config setup, or reviewing a diff you already have.

### How to use it

- Start with `code_search` before planning, editing, or exact search in unfamiliar code when you do not yet know the right file, subsystem, implementation, or related test.
- Use one focused natural-language query per search.
- Do not start with grep, ripgrep, or find when the search problem is still semantic or exploratory.
- Inspect the first relevant file or directory before issuing another broad semantic search.
- Use another broad `code_search` only if the local path stops being productive.
- Once you know the relevant file, symbol, or directory, switch to direct file reads or exact search for local inspection.
- If you search again after finding a relevant area, narrow with `pathFilter`.

<!-- jbcontext-instructions-end -->
