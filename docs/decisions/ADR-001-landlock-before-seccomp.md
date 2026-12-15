# ADR-001: Install Landlock Before Seccomp-BPF

- **Status:** Accepted
- **Date:** 2026-12-15
- **Area:** `:enforcer`, `:portals:worker`

## Context

Mazewall combines Landlock LSM rulesets (filesystem paths, TCP ports on ABI v4+, IPC scope on ABI v6+/v8) with Seccomp-BPF syscall filters (`NO_EXEC`, `NO_NETWORK`, `STRICT`, `PURE_COMPUTE`). Strict Seccomp profiles block `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, and directory traversal (`openat` with `O_PATH`).

## Decision

Landlock setup and enforcement **always** precede Seccomp-BPF filter installation across every tier, worker preset, and Portal baseline.

## Alternatives Considered

- Allowlist `landlock_*` inside strict Seccomp profiles: rejected because opening `O_PATH` handles during ruleset construction would also expose directory-probing syscalls or complicate strict `PURE_COMPUTE` filters.
- Dynamically reorder based on preset: rejected as error-prone; partial containment windows risk inconsistent `PR_SET_NO_NEW_PRIVS` and partial failure state.

## Consequences

- Kernel setup follows one invariant sequence: platform-thread check -> Landlock ruleset -> `PR_SET_NO_NEW_PRIVS` -> `seccomp(2)`.
- Code that alters containment setup must preserve this order (`ContainedExecutors`, `Landlock`, `PortalWorkerMain`). See [enforcer-bpf.md](../architecture/enforcer-bpf.md).
