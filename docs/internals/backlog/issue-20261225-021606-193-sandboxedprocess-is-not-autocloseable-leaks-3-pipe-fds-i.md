---
title: "SandboxedProcess is not AutoCloseable, leaks 3 pipe FDs in runAndWait(), and risks 64 KiB stdout pipe deadlock"
severity: "HIGH"
status: "open"
dependencies: []
component: "enforcer"
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/api/SandboxedProcess.kt,enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/RealSandboxedProcess.kt"
target_symbols:
  - "SandboxedProcess,RealSandboxedProcess"
open_questions: false
---

# [HIGH] SandboxedProcess is not AutoCloseable, leaks 3 pipe FDs in runAndWait(), and risks 64 KiB stdout pipe deadlock

**Context:** SandboxedProcess does not implement AutoCloseable and runAndWait() leaves stdin/stdout/stderr pipe descriptors open while waiting without draining stdout, leaking 3 FDs per spawn and deadlocking if child output exceeds the 64 KiB pipe buffer.

**Needed:** Implement AutoCloseable on SandboxedProcess closing all pipe streams and proxy channels deterministically, and add a concurrent-draining captureOutput(timeout) helper.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Enforcer-Kernel (`:enforcer` `SandboxedProcess`)
- **Execution Phase:** Phase A/B (`enforcer/subprocess/` & `SandboxedProcess.kt`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `SandboxedProcess.kt` & `RealSandboxedProcess.kt:34-72`: `SandboxedProcess` does not extend `AutoCloseable`, and `runAndWait(timeout)` neither drains stdout/stderr nor closes the 3 parent pipe streams (`inputStream`, `outputStream`, `errorStream`), leaking 3 FDs per spawn and deadlocking until timeout whenever child output exceeds 64 KiB.

### Implementation Blueprint
1. Make `SandboxedProcess` extend `AutoCloseable`, closing `inputStream`, `outputStream`, `errorStream`, and `proxyChannel` idempotently via `ResourceRetirement` (and closing streams in `runAndWait` when `Redirect.DISCARD`/`INHERIT` or after completion where appropriate).
2. Add `captureOutput(timeout: Duration, maxBytes: Int = DEFAULT_CAPTURE_CAP): CapturedOutput` draining stdout/stderr concurrently without 64 KiB pipe deadlocks.

### Module Boundary & Parallel-Agent Guardrails
- Touch `SandboxedProcess.kt`, `RealSandboxedProcess.kt`, `RemoteSandboxedProcess.kt`, and `enforcer.api`.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :enforcer:apiDump :enforcer:test :profiler:freshJvmTestFocused --tests io.mazewall.profiler.ScopedFdHygieneFreshJvmTest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021606-193-sandboxedprocess-is-not-autocloseable-leaks-3-pipe-fds-i  file: issue-20261225-021606-193-sandboxedprocess-is-not-autocloseable-leaks-3-pipe-fds-i.md -->
