# ADR-008: Observational Seeding of Operator-Reviewed Live Corridor Plans

**Status:** Accepted  
**Date:** 2026-12-25  
**Numbering note:** `ADR-007` is reserved for Track 8 (`issue-20261225-021608-410`) to renumber the duplicate `ADR-006`.

## Context

Mazewall maintains two distinct mechanisms that historically shared the "Tier E" label:

- **JVMTI-eBPF Stack Profiler** (historically called Tier E Mode A; `:profiler-jvmti-ebpf`, `libmazewall_jvmti_ebpf_profiler.so`): non-blocking eBPF + JVMTI syscall attribution. Target markers and dictionaries are tracee-controlled, so raw output permanently carries `policy_eligibility = false` and `coverage.complete = false` (`toPolicy()` throws `IncompleteProfileException`).
- **Live Corridor** (historically called Tier E Mode B; `FrozenStackScoping.Live` in `:enforcer`, `libmazewall_live_stack.so`): synchronous `USER_NOTIF` + `ConfinedHelperRelay` + `SECCOMP_IOCTL_NOTIF_ADDFD` enforcement restricting `open0`/`openat0` regular-file reads to exact enrolled Java call stacks.

Previously, [security-model.md](../architecture/security-model.md), [profiler-jvmti-ebpf.md](../architecture/profiler-jvmti-ebpf.md), and [jvmti-ebpf-and-live-corridor.md](../architecture/jvmti-ebpf-and-live-corridor.md) forbade any observational telemetry from reaching authorization code. In practice, operators could only build Live Corridor enrollments by hand-reflecting private JDK `sun.nio.fs.*` frames and `:enforcer` worker-tail frames.

## Decision

1. **Raw observational telemetry remains permanently non-authorizing (`policy_eligibility = false`).** Calling `toPolicy()` or `toProcessSandboxSpec()` on any JVMTI-eBPF profile continues to throw `IncompleteProfileException`, and observational profiles may never add, widen, or infer filesystem roots, network endpoints, syscall routes, or open flags.
2. **Observational output may *seed* an operator-reviewed `LiveCorridorPlan`.** Both `MazewallProfiler` (`USER_NOTIF`) and `JvmtiEbpfProfiler` may export candidate Java call-stack corridors into a reviewable `LiveCorridorPlan` JSON artifact under an authority ceiling declared independently by the operator:
   - The `--entry` method and protected read root come strictly from the operator, never from the profile.
   - Missing coverage in an incomplete profile makes the allowlist *narrower* (fails closed with `-EPERM`), never broader.
   - A poisoned profile (forged frames, forged invocation bindings, or raced user buffers) can only propose a corridor through methods that actually exist; therefore the CLI must emit an untrusted-provenance review diff and never auto-apply.
3. **Mandatory independent verification before enforcement:**
   - Every enrolled method in the plan must resolve by exact `(owner, name, descriptor)` against SHA-256-pinned application JARs (via the loaded class's `ProtectionDomain.CodeSource`) or `jrt:/modules/java.base`, rejecting implicit/upcall/reflection frames (`<clinit>`, `ClassLoader.loadClass`, `LambdaForm`, JNI/FFM stubs) and hidden/lambda classes in the JSON plan.
   - The reviewed `live-corridors.json` plan file must be integrity-pinned (SHA-256 in `MAZEWALL-MANIFEST 2` or loaded from the root/owner-protected `live-dir`).
   - At runtime, Live Corridor enforces the plan strictly against truthful synchronous JVMTI `GetStackTrace` snapshots inside `libmazewall_live_stack.so` and atomic `SECCOMP_IOCTL_NOTIF_ADDFD | SECCOMP_ADDFD_FLAG_SEND` mediation.

## Consequences

- **Positive:** Turns both `MazewallProfiler` and `JvmtiEbpfProfiler` into practical, low-friction discovery frontends for Live Corridor while keeping the enforcement TCB minimal and fail-closed.
- **Negative / Residual Risk:** Operator review remains the defense against a real-but-overly-permissive corridor (e.g., an enrolled generic dispatcher that accepts attacker-controlled paths). `stat`/`statx`/`faccessat`/`readlinkat` metadata syscalls are not mediated by Linux Landlock (ABI 1–8) and remain documented as an explicit Live Corridor limitation.
