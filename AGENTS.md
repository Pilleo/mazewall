# mazewall agent guide

mazewall is a Linux JVM sandboxing library built on Seccomp-BPF, Landlock, and the JDK Foreign Function & Memory API. It targets and requires JDK 25 or later.

## Security invariants

- Fail closed. Never swallow, downgrade, or silently bypass `EPERM` or `EACCES`; fallback behavior is opt-in only.
- Never block JVM coordination syscalls. The complete list and argument constraints are in [enforcer/AGENTS.md](enforcer/AGENTS.md).
- Never install seccomp from a virtual thread; it permanently contaminates its carrier. See [enforcer/AGENTS.md](enforcer/AGENTS.md).
- Never combine `SECCOMP_FILTER_FLAG_TSYNC` with `SECCOMP_FILTER_FLAG_NEW_LISTENER`.
- Match every `sock_filter` member to the Linux UAPI: `code` is 16-bit, `jt`/`jf` are 8-bit, and `k` is 32-bit. Never widen `k` or a C `int` to `JAVA_LONG`.
- Never modify, filter, or handle `GITHUB_TOKEN`; credential management is the operator's responsibility.
- Breaking API changes are allowed before the first release; update `*/api/*.api` snapshots (`./gradlew updateKotlinAbi`) in the same commit so the surface change is reviewable.
- Do not add dependencies or change the core BPF linear-scan design without explicit approval.
- Thread-scoped containment is not a complete ACE boundary. Preserve the process-wide Tier 1 baseline and document exact limitations.

## Architecture routing (`read_if`) & Consult → Build → Update

Follow **Consult → Build → Update** on every non-trivial change: read the matching `read_if` document before modifying a subsystem, and update that doc in the same commit whenever invariants, public APIs, or protocols change.

| If your task touches… | Read first (`read_if`) |
|---|---|
| System topology, module boundaries, sequence overview | [docs/architecture/overview.md](docs/architecture/overview.md) |
| Module topology, JPMS export counts, `main()` entrypoints, kernel sprawl ledger | [docs/architecture/atlas.md](docs/architecture/atlas.md) (structural only via `./gradlew updateArchitectureAtlas`; volume metrics via `./gradlew reportArchitectureMetrics`) |
| Clean-slate rewrite audits, zoom-out navigation, 10-minute presentation diagrams | [docs/architecture/zoom-out-guide.md](docs/architecture/zoom-out-guide.md) |
| Threat model, Tier 1 vs Tier 2, `NO_EXEC_HOTSPOT`, K8s profiles | [docs/architecture/security-model.md](docs/architecture/security-model.md) & [ADR-002](docs/decisions/ADR-002-bpf-linear-scan-and-tier1-baseline.md) |
| BPF filter compiler, JVM syscall floor, FFM `Layouts`, install order | [docs/architecture/enforcer-bpf.md](docs/architecture/enforcer-bpf.md) & [ADR-001](docs/decisions/ADR-001-landlock-before-seccomp.md) |
| UAPI sealing, inbound/outbound FFM bitmasks, `NoElseOnSealedWhen` | [ADR-006](docs/decisions/ADR-006-asymmetric-uapi-sealing.md) |
| Landlock rulesets, `FileDescriptor` epochs, `ManagedRuntime` workers | [docs/architecture/enforcer-landlock-workers.md](docs/architecture/enforcer-landlock-workers.md) & [ADR-004](docs/decisions/ADR-004-usernotif-vs-tsync-and-fd-ownership.md) |
| `SeccompNotifLoop`, `ADDFD`, `ID_VALID` TOCTOU, supervisor `connect()` | [docs/architecture/usernotif-liveness.md](docs/architecture/usernotif-liveness.md) |
| Tier S `Profiler`, `BillOfBehavior`, Yama/ptrace, agentless overlays | [docs/architecture/profiler-usernotif.md](docs/architecture/profiler-usernotif.md) |
| `ScopedProfiler` & transaction TCP I/O verification | [docs/architecture/scoped-sbob-profiling.md](docs/architecture/scoped-sbob-profiling.md) |
| `KernelHound` (`TestSupervisorDaemonMain`, `IoBoundary`, `beginIoBoundary`, `NonBlocking`, `SyscallBarrier`, `SbobKernelHound`, `PortalKernelHound`, blind spots) | [docs/architecture/proposal-testing-profiler.md](docs/architecture/proposal-testing-profiler.md) & [docs/guides/testing-with-mazewall.md](docs/guides/testing-with-mazewall.md) |
| `MazewallProcess` / `SealedProcessSpawner` external subprocess confinement | [enforcer/README.md](enforcer/README.md#confining-external-subprocesses-mazewallprocess-experimental) |
| `:sbob:*` static generator, dependency X-Ray, and Spring Boot sealing | [docs/guides/sbob-xray.md](docs/guides/sbob-xray.md), [docs/guides/sbob-spring-boot.md](docs/guides/sbob-spring-boot.md), [proposal-sbob-static-generator.md](docs/architecture/proposal-sbob-static-generator.md), [proposal-sbob-dependency-xray.md](docs/architecture/proposal-sbob-dependency-xray.md), [proposal-sbob-xray-diff.md](docs/architecture/proposal-sbob-xray-diff.md) |
| `:portals:*` broker/worker IPC, `Capability.ReadFd`, cgroups, reply caps | [docs/architecture/portals.md](docs/architecture/portals.md) |
| JVMTI-eBPF Stack Profiler & Live Corridor (`:profiler-jvmti-ebpf`, `LiveCorridorPlan`) | [docs/architecture/jvmti-ebpf-and-live-corridor.md](docs/architecture/jvmti-ebpf-and-live-corridor.md), [docs/architecture/profiler-jvmti-ebpf.md](docs/architecture/profiler-jvmti-ebpf.md), [docs/architecture/live-corridor.md](docs/architecture/live-corridor.md), & [ADR-003](docs/decisions/ADR-003-loom-virtual-thread-prohibition.md) |
| Build gates, 7-lane CI, `KernelEnvironmentFingerprint`, C ABI oracle | [docs/architecture/testing-strategy.md](docs/architecture/testing-strategy.md) |
| Docs budgets, `// @ref:` contract, hot backlog rules | [docs/architecture/documentation-standards.md](docs/architecture/documentation-standards.md) & [ADR-005](docs/decisions/ADR-005-living-docs-hot-backlog-and-retired-tooling.md) |

## Module boundaries

Read the nearest module instructions before changing code:

- [platform/AGENTS.md](platform/AGENTS.md): FFM layouts, syscall metadata, native-engine isolation.
- [enforcer/AGENTS.md](enforcer/AGENTS.md): containment, JVM floor, Loom, Landlock, and native safety.
- [profiler/AGENTS.md](profiler/AGENTS.md): USER_NOTIF, ptrace/Yama, and profiler protocol.
- [kernelhound/AGENTS.md](kernelhound/AGENTS.md): Layer 1 `ScopedProfiler`, Layer 2 `KernelHound`, and pre-exec Landlock test supervisor.
- [kernelhound-sbob/AGENTS.md](kernelhound-sbob/AGENTS.md): experimental `:kernelhound-sbob` bridge compiling SBoB/X-Ray ceilings into Policy ADTs.
- [kernelhound-portals/AGENTS.md](kernelhound-portals/AGENTS.md): experimental `:kernelhound-portals` bridge adapting `PortalLoopbackHarness` & `Capability.ReadFd`.
- [portals/runtime/AGENTS.md](portals/runtime/AGENTS.md), [portals/codegen/AGENTS.md](portals/codegen/AGENTS.md), [portals/worker/AGENTS.md](portals/worker/AGENTS.md), [portals/processor/AGENTS.md](portals/processor/AGENTS.md), and [portals/testing/AGENTS.md](portals/testing/AGENTS.md): broker/worker process isolation.
- [sbob/AGENTS.md](sbob/AGENTS.md): static SBoB analysis, X-Ray scanning, AOT/GraalVM sealing, and runtime agent enforcement.

Skills live in `.agents/skills/` and are loaded when their task applies; do not inline their procedures here. Follow [the code-quality standards](.agents/CODE_QUALITY.md) for design and implementation.

## Coding defaults

- Use sealed classes/interfaces for closed states and outcomes, enums for finite choices, and exhaustive `when`/`switch` branches over closed types.
- Follow [ADR-006](docs/decisions/ADR-006-asymmetric-uapi-sealing.md) for UAPI boundaries: outbound closed types, inbound parse-once ADTs with `Unknown(raw)` + fail-closed collapse, and no `else ->` on sealed types.
- Use strict domain types and pure decision functions; keep effects at explicit boundaries and necessary mutable state narrowly owned.
- Choose the least visibility needed for each declaration and setter: local/private first, then `internal` or package-private, then public only for a required API or caller. Justify exceptions with an actual interop, lifecycle, or compatibility requirement.
- Always prefer stricter coding practices that help to avoid illegal states and confusion in the future.

## Native and lifecycle discipline

- Keep FFM layouts and downcalls behind `NativeEngine`/`dev.mazewall.ffi`; use confined arenas and capture `errno` immediately after a native call.
- Landlock setup precedes Seccomp installation. Preserve that order.
- A file descriptor must be owned before it is closed. Do not mint a closeable token around an invented integer.
- Do not turn kernel, permission, or containment failures into warnings unless the operator explicitly chose that fallback.

## Documentation, context & backlog hygiene

- **Context, Memory & Review Policy:**
  - Versioned Git docs (`docs/architecture/`, `docs/decisions/`, `AGENTS.md`) are authoritative over `agentmemory` — never rely on or save code/architecture facts in `agentmemory` when they belong in versioned docs.
  - Put ephemeral scratch, drafts, and ad-hoc dumps inside `build/scratch/` (gitignored), never in tracked paths or hidden agent directories (`.claude/`, `.codex/`, `.superpowers/`); exclude `docs/presentation/` from coding-agent context unless explicitly asked.
  - Use `@[plugin:egm]` on-demand for Zone 0 / high-risk design changes; OpenSpec and heavy diagram/lint stacks remain deferred in [docs/plans/IDEAS.md](docs/plans/IDEAS.md).
- Never create or use Git worktrees unless the operator explicitly authorizes their use for the current task. Work in the current checkout by default; a skill, isolation preference, or generic instruction to continue does not grant worktree permission.
- Follow **Consult → Build → Update**: read the relevant `docs/architecture/` spec before changing behavior, threat model, native layout, or protocol semantics, and update it alongside your change.
- Backlog issues (`docs/internals/backlog/issue-*.md`) are **hot-only**: only open or explicitly `blocked` actionable issues belong on `HEAD`. Delete (`git rm`) an issue in its resolving commit (or when closed as `wont-fix` / moved to `docs/plans/IDEAS.md`); historical closed issues remain preserved at tag `archive/pre-doc-prune`.
- Treat existing uncommitted work as user-owned. Stage only files belonging to the current change.
- Before conflict resolution or branch updates, inspect `git status` and preserve unrelated work with a recoverable stash when needed.

## Pull request workflow

- Do not push directly to the default branch (`master`). Use a scoped pull request and preserve unrelated work.
- Preserve serial PR merge handling and reject a task diff that escapes its declared scope.
- Coordinate concurrent agents so they do not mutate the same worktree without explicit assignment.
- For parallel multi-machine work:
  - Run `./scripts/adkw setup-git` once per machine checkout to enable `rerere` and the `merge.ours-regen` driver for `docs/architecture/atlas.md`.
  - For concurrent local agents on one machine, use 2–3 fixed manual `git clone`s (never `git worktree`s) sharing `~/.gradle/caches/build-cache-1`, with per-checkout hook locks/logs under `${XDG_RUNTIME_DIR:-/tmp}/mazewall-hooks-$(id -u)/<checkout-hash>/`.
  - Run `./scripts/adkw pr-overlaps <target-path-or-dir>...` before editing shared modules or `docs/architecture/*.md`, and push an early Draft PR (`gh pr create --draft`) so peer agents see claimed files.
  - Never hand-resolve conflicts in `docs/architecture/atlas.md` or `*/api/*.api`; `atlas.md` now tracks structural topology only (conflicts are rare), and volume metrics come from `./gradlew reportArchitectureMetrics`. If either conflicts after rebasing onto `origin/master` (`git fetch origin master && git rebase origin/master`), keep `origin/master`'s `atlas.md` (`git checkout --theirs docs/architecture/atlas.md` if the driver is unconfigured) and regenerate via `./gradlew updateArchitectureAtlas updateKotlinAbi`.
  - Rebase onto `origin/master` and re-verify before merging (`master` enforces strict up-to-date status checks).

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

For kernel-specific iteration, select the owning module's `integrationTest` or `freshJvmTest` task, or use `./scripts/run_containerized_tests.sh kernelCheck` in the configured container environment. For single-class kernel iteration with `--tests`, use `:enforcer:integrationTestFocused --tests <Class>` or `:enforcer:freshJvmTestFocused --tests <Class>` (same for `:profiler`) because running `--tests` on a canonical kernel task discards its local `UP-TO-DATE` history, forcing the next commit to rerun the full suite. The full build already selects integration suites; equivalent commands are alternatives, not additional completion gates. See [the testing strategy](docs/architecture/testing-strategy.md) for prerequisites and current cache behavior.

Documentation-only changes need reference/link checks, `git diff --check`, and backlog validation; run compilation/tests when executable behavior or build wiring changes.

Build maintenance commands are explicit: `./gradlew format` and `./gradlew installGitHooks` mutate source and checkout setup respectively. Use `./gradlew unitCheck` for host-safe verification and `./gradlew kernelCheck` for privileged integration verification. When dependency declarations change, regenerate and review locks and checksums with `./gradlew dependencies --write-locks --write-verification-metadata sha256`.

Verification efficiency defaults:
- Use `./scripts/gradlew-polite` for concurrent local checkouts: it maintains an adaptive 2-slot host pool (`MAZEWALL_LOCAL_BUILD_SLOTS` override; `1` slot below 8 cores), applies a shared `mazewall-build.slice` cgroup quota reserving 2 cores on `>= 8`-core hosts (`MAZEWALL_DISABLE_SYSTEMD_SLICE=1` opt-out) plus `nice -n 10` and `ionice -c 2 -n 7`, and injects configuration-cache-neutral `--max-workers` throttling when a sibling slot is active (no `-P` fork toggles). `pre-push` defaults to `--max-workers=2`, serializes host `kernelCheck` 1-wide on `kernel-check.lock` (`MAZEWALL_PREPUSH_LOCK_WAIT_TIMEOUT_S=1800`), and holds all build slots exclusively via `run_with_exclusive_build_slots` during Docker `CONFINED` runs.
- Prefer `--rerun` on the single target task rather than `--rerun-tasks`, which forces upstream `:build-logic`, `:platform`, and `:enforcer` tasks to re-run unnecessarily.
- Keep unsandboxed `./gradlew` and `git` commands unchained (avoid joining helper shell/python steps with `&&`) so prefix auto-approval avoids repeated prompt stalls.

## Code intelligence and backlog

- Use `./scripts/sg.sh` (`ast-grep`) for structural searches and `jbcontext` (`code_search`) for semantic code discovery or cross-module impact mapping.
- Inspect unfamiliar or large files targetedly before deep edits; consult `// @ref:` links in headers to locate the owning architecture spec (`./gradlew validateDocRefs` enforces them).
- Record discovered bugs, security gaps, and kernel nuances as a hot backlog issue using `./scripts/adkw new-issue --title "<title>"`, list active items with `./scripts/adkw backlog`, and delete resolved issue files (`git rm`) on completion.
- Before a merge or rebase, inspect `git status` and preserve unrelated work. Never use destructive resets or checkouts to discard user changes.

## Useful commands

```bash
./scripts/adkw backlog
./scripts/adkw check-backlog
./scripts/adkw new-issue --title "<title>"
./scripts/adkw setup-git
./scripts/adkw pr-overlaps <path-or-prefix>...
```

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
