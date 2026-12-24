# ADR-006: Asymmetric Directional UAPI Sealing

- **Status:** Accepted
- **Date:** 2026-12-24
- **Area:** Platform UAPI boundaries, FFM ingress/egress & Detekt enforcement

## Context

Linux kernel UAPIs carry integer tags, C bitmasks, and raw `errno` values across two fundamentally different directions. Treating inbound kernel/tracee/wire data as closed enums loses unknown future values or silently ignores unrecognized flag bits; leaving outbound builder parameters as raw `Int`/`Long` lets callers swap arguments or pass invalid flags. Meanwhile, over-sealing every single-use OS constant or creating a global closed `LinuxErrno` enum adds ceremony without safety.

## Decision

Adopt five **Asymmetric Directional UAPI Sealing** rules across Mazewall:

1. **Outbound (Mazewall → Kernel) is strictly closed.** Represent caller-supplied choices and flags with closed `sealed`/enum types and distinct bitmask types so arguments cannot be swapped at compile time.
2. **Inbound (Kernel / Tracee / Wire → Mazewall) is parse-once with fail-closed collapse.** Decode raw integers at FFM ingress into a sealed ADT (`Known | Unknown(raw)`) and collapse unknown values immediately with fail-closed semantics. Representative families: `SupervisedSyscall`, `UnixFileType`, `DecodedOpenFlags`, `PollReadiness`, `LandlockAbi`, `SocketFamily`/`SocketSemantics`, `WaitidChildStatus`, and operation-scoped `ErrnoOutcome`.
3. **Inbound bitmasks use positive allowlists only.** Validate raw masks with `(flags and allowed.inv()) == 0L`. Never decode known bits and silently ignore unknown or high bits.
4. **Zero `else ->` past the boundary on domain sealed types.** Exhaustive `when` expressions are enforced by `mazewall.NoElseOnSealedWhen` (covering `when (subject)` including nullable subjects and subjectless `is`-dispatch `when`) alongside Detekt's `ElseCaseInsteadOfExhaustiveWhen`.
5. **Simplification gate (anti-ceremony).** Seal a UAPI family only when `>= 2` call sites branch on it **or** a security allowlist invariant depends on it. Never introduce a global closed `LinuxErrno` enum; keep errno interpretation operation-scoped.

## Consequences

- New kernel flags, syscall numbers, or future ABI values cannot silently fall into a permissive default branch.
- Callers outside the FFM ingress boundary branch exhaustively on sealed domain ADTs without raw bit-twiddling or catch-all `else ->` arms.
- Single-use or non-branching OS constants remain lightweight, avoiding speculative wrapper proliferation.
- `mazewall.NoElseOnSealedWhen` runs at `severity: error` in `config/detekt/detekt.yml`, with only JDK FFM/ClassFile sealed hierarchies exempted in `ignoredSubjectTypes`.
