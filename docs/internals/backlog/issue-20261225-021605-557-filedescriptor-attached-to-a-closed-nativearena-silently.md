---
title: "FileDescriptor attached to a closed NativeArena silently skips close(2) and erases FdEpoch leak tracking"
severity: "HIGH"
status: "open"
dependencies: []
component: "platform"
target_files:
  - "platform/src/main/kotlin/io/mazewall/platform/fd/FileDescriptor.kt"
target_symbols:
  - "FileDescriptor,FdEpoch"
open_questions: false
---

# [HIGH] FileDescriptor attached to a closed NativeArena silently skips close(2) and erases FdEpoch leak tracking

**Context:** closeOwnedResource returns early without calling close(2) when !isLiveForIo(), which becomes false as soon as an attached NativeArena closes, and close() then calls markClosed() removing the leaked kernel FD from FdEpoch leak audits; viewRole is also a non-volatile mutable var and FdEpoch.claimOpen is dead.

**Needed:** Decouple needsKernelClose() (!lifecycle.closed && FdEpoch live ownership) from arena liveness so closeOwnedResource always invokes close(2), make viewRole an immutable constructor val, and remove dead FdEpoch.claimOpen.

## Multi-Agent Delegation Specification

- **Owning Module Agent:** Agent-Platform (`:platform` `FileDescriptor`)
- **Execution Phase:** Phase A (Immediate Parallel — `platform/fd/`)
- **Master Coordination & Target API Spec:** `docs/plans/EGM_MODULE_DELEGATION_PLAN.md`

### Verified Source Locations & Mechanism
- `FileDescriptor.kt:330-337, 346, 408, 664`: `isValid` checks `(owner == null || owner.isAlive)`, `isLiveForIo()` delegates to `isValid`, and `closeOwnedResource` returns early on `if (value < 0 || isClosedType() || !isLiveForIo()) return` **without calling `close(2)`**, after which `.close()` calls `markClosed()` erasing the leaked kernel FD from `FdEpoch.snapshotRealOwned()`!
- `FileDescriptor.kt:133, 323, 570, 581`: `viewRole` is a non-`@Volatile` mutable `var` mutated post-construction in `withRole`, and `FdEpoch.claimOpen` is dead/contradictory code.

### Implementation Blueprint
1. Separate `isLiveForIo()` (requires live attached arena for memory-backed I/O) from `needsKernelClose()` (`value >= 0 && !lifecycle.closed && FdEpoch.isLive(value, lifecycle.generation)`), and gate `closeOwnedResource` on `!needsKernelClose()` so closing an arena before closing an `Owned` FD **always** dispatches `close(2)`.
2. Make `viewRole` a `private val` constructor parameter passed by `withRole`, and delete dead `FdEpoch.claimOpen`.
3. Add a unit test proving `arena.close()` followed by `ownedFd.close()` dispatches `native.close` once and leaves 0 live `FdEpoch` entries.

### Module Boundary & Parallel-Agent Guardrails
- Touch only `platform/src/main/kotlin/io/mazewall/platform/fd/FileDescriptor.kt` and `:platform` FD tests.
- Never edit frozen directories (`profiler-tier-e/`, `profiler/jvm-enricher/`, `profiler/hotspot-agentless/`, `sbob/core/`, `sbob/graalvm-feature/`, `sbob/cli/`, `sbob/gradle-plugin/`).
- Follow **Consult -> Build -> Update** on the owning `docs/architecture/*.md` spec and delete (`git rm`) this backlog issue file in the resolving commit.

### Focused Verification Gate
- Run `./gradlew :platform:test :platform:pitest` locally before opening/updating the module PR.

---
<!-- id: issue-20261225-021605-557-filedescriptor-attached-to-a-closed-nativearena-silently  file: issue-20261225-021605-557-filedescriptor-attached-to-a-closed-nativearena-silently.md -->
