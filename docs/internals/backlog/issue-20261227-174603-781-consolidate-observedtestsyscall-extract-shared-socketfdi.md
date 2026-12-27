---
title: "Consolidate ObservedTestSyscall, extract shared SocketFdInspector, and replace ThrowingCallable"
severity: "LOW"
status: "open"
dependencies: []
component: "platform"
open_questions: false
---

# [LOW] Consolidate ObservedTestSyscall, extract shared SocketFdInspector, and replace ThrowingCallable

**Context:** `ObservedTestSyscall` (+ `ObservedTestSyscallOracleTest`) duplicates syscall metadata from `:platform`'s `Syscall`, socket FD inspection logic is duplicated across `FdDescriptorTable` / `TcpConservationSensor` / `SeqpacketSocket`, and `ThrowingCallable` duplicates `java.util.concurrent.Callable`.

**Needed:** Consolidate `ObservedTestSyscall` (+ `ObservedTestSyscallOracleTest`) into `:platform`'s `Syscall`, extract shared `SocketFdInspector` across `FdDescriptorTable`, `TcpConservationSensor`, and `SeqpacketSocket`, and replace redundant `ThrowingCallable` usages with `Callable`.

---
<!-- id: issue-20261227-174603-781-consolidate-observedtestsyscall-extract-shared-socketfdi  file: issue-20261227-174603-781-consolidate-observedtestsyscall-extract-shared-socketfdi.md -->
