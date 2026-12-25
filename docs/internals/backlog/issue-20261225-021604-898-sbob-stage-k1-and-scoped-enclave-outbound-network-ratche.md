---
title: "SBOB Stage K1 and scoped enclave outbound network ratchet fails open on CONNECT/SENDMSG/SENDMMSG and dead allowedSocketDomains"
severity: "HIGH"
status: "open"
dependencies: []
component: "sbob"
target_files:
  - "sbob/runtime/src/main/kotlin/io/mazewall/sbob/runtime/SbobPolicyCompiler.kt"
target_symbols:
  - "SbobPolicyCompiler"
open_questions: false
---

# [HIGH] SBOB Stage K1 and scoped enclave outbound network ratchet fails open on CONNECT/SENDMSG/SENDMMSG and dead allowedSocketDomains

**Context:** collectStageK1Syscalls passes drops instead of cumulativeDenied to addCommonEffectDenials (and compileScopedEntrypointPolicy ignores process baseline denials), leaving CONNECT/SENDMSG/SENDMMSG unblocked when NET_CONNECT_TCP is dropped post-startup; StageK0Plan.allowedSocketDomains is computed but never compiled into Seccomp.

**Needed:** Evaluate CONNECT/SENDMSG/SENDMMSG against cumulativeDenied in Stage K1 and scoped enclaves, and enforce allowedSocketDomains via a Seccomp socket(domain) allowlist rule.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-SBOB (`:sbob:runtime`, coordinated with `Agent-Enforcer-Kernel` if adding a Seccomp domain inspector)
- **Execution Phase:** Phase A (Immediate Parallel — `sbob/runtime/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SbobPolicyCompiler.kt:293`: `collectStageK1Syscalls` passes `drops` (instead of `cumulativeDenied` computed at L220) into `addCommonEffectDenials(drops, blocked)`. When `NET_DATAGRAM` and `NET_UNIX_SOCKET` were denied at Stage K0 and `NET_CONNECT_TCP` is dropped at Stage K1, the 3-way `&&` at L336-339 evaluates `false` at both stages — leaving `CONNECT`, `SENDMSG`, and `SENDMMSG` permanently open.
- `SbobPolicyCompiler.kt:253-269, 303-317`: `compileScopedEntrypointPolicy` checks only `entrypoint.deniedEffects` without unioning `profile.processEffects.absentAndDenied + steadyStatePostStartupDrop`.
- `SbobPolicyCompiler.kt:29, 136-154, 209`: `StageK0Plan.allowedSocketDomains` is computed and exposed on `StageK0Plan` but never compiled into `seccompPolicy` or enforced by `SbobKernelLockdown`.

### Implementation Blueprint
1. In `collectStageK1Syscalls`, emit `CONNECT`/`SENDMSG`/`SENDMMSG` denials whenever `drops` intersects `{NET_CONNECT_TCP, NET_DATAGRAM, NET_UNIX_SOCKET}` and `cumulativeDenied` covers all three.
2. In `compileScopedEntrypointPolicy`, compute `cumulativeDenied = profile.processEffects.absentAndDenied.toSet() + profile.processEffects.steadyStatePostStartupDrop.toSet() + entrypoint.deniedEffects.toSet()` before calling `collectWorkerBlockedSyscalls`.
3. Compile `allowedSocketDomains` into Seccomp BPF `socket(domain, ...)` filtering (or fail closed when domain narrowing cannot be enforced).

### Module Boundary & Parallel-Agent Guardrails
- Touch `sbob/runtime/` (and coordinate any `PolicyBuilder` socket-domain rule with `:enforcer`). Zero edits to frozen `sbob/core/`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :sbob:runtime:check :sbob:spring-boot:check` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021604-898-sbob-stage-k1-and-scoped-enclave-outbound-network-ratche  file: issue-20261225-021604-898-sbob-stage-k1-and-scoped-enclave-outbound-network-ratche.md -->
