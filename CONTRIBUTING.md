# Contributing to mazewall

Thank you for your interest in contributing to **mazewall**.

mazewall sits at the intersection of security, Linux kernel internals, and JVM runtime mechanics. It is a security-critical library that interfaces directly with the Linux kernel and JVM threads. Errors here lead to silent security bypasses or permanent JVM deadlocks — not just bugs.

As a contributor, keep the north star in mind: give developers easy-to-use tools to restrict code execution as much as possible, with automated SBoB generation and surgical sandboxing for the most dangerous parts of their code.

---

## Before You Start

**Read these first — they contain non-negotiable safety constraints:**

| Document | Why it matters |
|---|---|
| [AGENTS.md](AGENTS.md) | Hard boundaries for AI and human contributors: what never to block, what never to bypass |
| [enforcer/AGENTS.md](enforcer/AGENTS.md) | JVM coordination syscalls, Loom carrier thread rules, FFM errno safety |
| [profiler/AGENTS.md](profiler/AGENTS.md) | USER_NOTIF ACK loop deadlock prevention, ptrace scope, strace parsing |
| [docs/architecture/overview.md](docs/architecture/overview.md) | Component topology, trust boundaries, interaction diagram index |
| [docs/architecture/security-model.md](docs/architecture/security-model.md) | Full threat model — what mazewall stops and what it doesn't |

---

## Architecture in One Paragraph

mazewall is organized around core and portal modules: **`:platform`** (shared Linux FFM bindings, syscall metadata, and `NativeEngine` boundary), **`:enforcer`** (production runtime — BPF compilation, filter installation, Landlock, `ContainedExecutors`), **`:profiler`** (dev/test tool — `USER_NOTIF` daemon, iterative Landlock profiler, `BillOfBehavior` compiler), and **`:portals:runtime`**, **`:portals:codegen`**, and **`:portals:worker`** (process-isolated portal worker runtime and code generation). The demo subprojects in `demos/` consume these artifacts. The most critical architectural constraint is the profiler's **ACK loop**: the daemon must always ACK every intercepted syscall or the worker thread deadlocks permanently. See [docs/architecture/usernotif-liveness.md](docs/architecture/usernotif-liveness.md) and [docs/diagrams/user_notif_liveness.svg](docs/diagrams/user_notif_liveness.svg) for the full sequence diagram.

---

## Guidelines

1. **Security first:** Never implement silent fallback or bypass behavior. The default is fail-closed. See [AGENTS.md §2](AGENTS.md).
2. **TDD:** Reproduce bugs with a failing test before fixing. New features get tests before implementation.
3. **Log issues:** Any kernel behavior discovery, JVM quirk, or security nuance you find goes in the [`docs/internals/backlog/`](docs/internals/backlog/) directory (`./scripts/adkw new-issue`).
4. **Discuss major changes:** Open a GitHub issue before starting large architectural or API changes.
5. **Code quality:** Follow [the code-quality standards](.agents/CODE_QUALITY.md): sealed states/outcomes, enums for finite choices, exhaustive branches, strict domain types, pure decisions, and minimum visibility. Formatting, lint/static analysis, tests, and configured coverage thresholds are part of `./gradlew build`.

---

## Development Setup

You need a **Linux host or container with kernel ≥ 6.2** for integration tests. Host-safe unit tests do not require containment privileges, but the build still requires its native toolchain: Linux headers, a C compiler, clang with a BPF backend, and LLVM tools. See [the testing strategy](docs/architecture/testing-strategy.md) for prerequisites.

### Option A: Run directly on a Linux host

```bash
# Focused iteration: host-safe unit tests and unit-only coverage
./gradlew unitCheck

# Focused complete build-tool regressions
./gradlew -p build-logic check

# Focused kernel iteration on a suitable host
./gradlew kernelCheck

# Alternative containerized test runner
./scripts/run_containerized_tests.sh kernelCheck

# Completion gate: formatting, lint, tests, and configured coverage thresholds
./gradlew build
```

See the [test ownership map](tests/README.md), [script index](scripts/README.md), and
[maintainer documentation](docs/internals/README.md) for where to make changes.

The full build already selects kernel and fresh-JVM suites for included modules (defaulting to the `BASELINE` lane automatically when `CAP_CHECKPOINT_RESTORE` is absent on the host); equivalent iteration commands need not be repeated after that gate. Documentation-only changes use reference/link checks, `git diff --check`, and backlog validation.

Convention plugins live in the standalone included build `build-logic` (`./gradlew -p build-logic check`), while shared test utilities live in `:test-support:*`. Focused/module checks are not substitutes for the complete root gate. GitHub CI runs four required verification lanes (`core-quality`, `confined-helper-kernel`, `mutation-tests`, `security-check`) joined by `build-test-publish`. Run the full gate before local publication. When dependency declarations change, refresh dependency locks and verification checksums with `bash scripts/sync_dependency_locks.sh`.

### Commit verification

The version-controlled `scripts/hooks/pre-commit` audits the staged source on every
commit (including alternate indexes, filenames with spaces, and renames) and runs the
cached Gradle `unitCheck` (or documentation validators only for docs-only commits matching
`docs/`, `.agents/`, root `*.md`, or `AGENTS.md`), with Git-local environment isolation
before invoking Gradle. Set `MAZEWALL_PRECOMMIT_FULL=1` to run the legacy full build +
`CONFINED` gate on commit. On push, `pre-push` runs `kernelCheck` (defaulting to `--max-workers=2` and serialized 1-wide across clones on host-wide `kernel-check.lock`),
`verifyGradleReproducibility`, and the host `BASELINE` + rootful Docker `CONFINED` split
when `CAP_CHECKPOINT_RESTORE` is absent (skipping pure-doc pushes, including new branches
diffed against `origin/master`). Non-docs Gradle invocations from both `pre-commit` and
`pre-push` delegate through `./scripts/gradlew-polite` when executable (2-slot pool with
shared `mazewall-build.slice` quota, `nice`/`ionice`, and concurrent worker/fork throttling).
Hook locks and logs are stored per checkout under
`${XDG_RUNTIME_DIR:-/tmp}/mazewall-hooks-$(id -u)/<checkout-hash>/` (with shared
host-wide `kernel-check.lock` and `confined-docker.lock`). Kernel integration suites
and the `CONFINED` container are reused locally when code and the kernel environment are
unchanged; set `MAZEWALL_FRESH_KERNEL_EVIDENCE=1` (hook) or
`-Pmazewall.freshKernelEvidence=true` (Gradle) to force fresh kernel evidence.

Run `./gradlew build` directly for host verification (using `BASELINE` automatically when `CAP_CHECKPOINT_RESTORE` is absent) or `./scripts/run_confined_helper_tests.sh` to run the confined container lane explicitly. The full GitHub CI gate is required before merging.

The hook regressions can be run independently:

```bash
bash scripts/tests/git_hook_environment_test.sh
bash scripts/tests/git_hook_docs_only_test.sh
bash scripts/tests/gradlew_polite_test.sh
```

It exercises disposable Git commits, including linked worktrees, alternate indexes,
filenames with spaces, renames, Git-local env isolation, and full-build / confined-lane
gating.

### Optional architecture report

RefactorFirst is intentionally not part of `build`, `check`, `unitCheck`, or `kernelCheck`.
Generate its informational report explicitly when planning architectural work:

```bash
./gradlew refactorFirstReport
```

The task analyzes committed production sources from `platform`, `enforcer`, `profiler`,
`portal`, `portal-codegen`, and `portal-worker`. It rejects uncommitted changes in those
source roots, builds an isolated sparse snapshot so linked worktrees and unrelated modules
cannot leak into the analysis, and writes
`build/reports/refactorFirst/refactor-first-report.html`. Use `--rerun-tasks` to regenerate
the report for an unchanged commit.

### Option B: Isolated Podman environment (recommended)

```bash
podman compose -f infra/dev/compose.yml up -d
podman compose -f infra/dev/compose.yml exec mazewall ./gradlew check
```

The Podman environment provides the correct kernel capabilities and nested seccomp profile needed for integration tests.

### Module-Level Checks

```bash
./gradlew :enforcer:unitCheck  # host-safe coverage thresholds
# Host-only mutation thresholds: serial modules, two PIT workers, one ordinary test fork
./gradlew :enforcer:pitest :platform:pitest :profiler:pitest :portals:runtime:pitest \
  --max-workers=1 --no-parallel \
  -Pmazewall.pitest.threads=2 -Pmazewall.test.maxParallelForks=1
./gradlew :enforcer:kernelCheck # combined native-contract thresholds
./gradlew :profiler:unitCheck
```

PIT defaults to two workers in every module. `-Pmazewall.pitest.threads` takes
precedence over the compatible `-Dpitest.threads`; the selected value must be a positive integer.

---

## Responsible Disclosure

If you discover a security vulnerability, **do not open a public issue**. Follow standard responsible disclosure — contact the maintainer directly before publishing.
