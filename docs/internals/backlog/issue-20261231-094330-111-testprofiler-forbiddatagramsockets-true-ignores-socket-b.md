---
title: "TestProfiler: forbidDatagramSockets(true) ignores SOCKET/BIND for idle UDP sockets (Netty DnsNameResolver)"
severity: "MEDIUM"
status: "open"
dependencies: []
open_questions: false
---

# [MEDIUM] TestProfiler: forbidDatagramSockets(true) ignores SOCKET/BIND for idle UDP sockets (Netty DnsNameResolver)

**Context (Problem):** `IoBoundarySpec.Builder.forbidDatagramSockets(true)` does not flag idle or bound `SOCK_DGRAM` sockets that never call `connect`/`sendto`/`sendmsg`/`sendmmsg`.

**Evidence:**
- `testing/src/main/kotlin/io/mazewall/testing/internal/testing/IoBoundaryEffectRules.kt:79-85` restricts `DATAGRAM_CHECK_SYSCALLS` to `CONNECT`, `SENDTO`, `SENDMSG`, and `SENDMMSG` (used at lines `129` and `508`). `Syscall.SOCKET` and `Syscall.BIND` are already in `TestSyscallCatalog.NETWORK_SOCKET` (`testing/src/main/kotlin/io/mazewall/testing/internal/testing/TestSyscallCatalog.kt:30,33`), so the syscalls are catalogued but ignored by `evaluateDatagramSocket`.
- In Tier 2 OSS testing (`docs/internals/research/oss-bug-hunt-findings-tier1-tier2.md`), both Netty 4.1 (`r2dbc-postgresql:1.1.4.RELEASE`, `T2-1A`) and Netty 4.2 (`lettuce-core:7.9.0.RELEASE`, `T2-2C`) allocated lazy unconnected `udp6` `DnsNameResolver` sockets (`remote=0:0,st=07`) even for literal `127.0.0.1` connections. These slipped past both `forbidDatagramSockets(true)` and `forbidDnsLookups(true)` and were caught only by `forbidFdLeaks(true)`.

**Proposed Fix:**
- Decide whether `forbidDatagramSockets(true)` should also inspect `Syscall.SOCKET` (using the `type` argument masked for `SOCK_TYPE_MASK`) and `Syscall.BIND` (via `sockDomain`/`sockType` metadata) when `domain` is `AF_INET`/`AF_INET6`, OR document that `forbidDatagramSockets(true)` strictly forbids datagram traffic (`connect`/`send*`) and add an explicit option if needed.
- Verify no false positives occur for JDK internal `AF_UNIX`/`AF_NETLINK` sockets (already exempted at `IoBoundaryEffectRules.kt:510-512`) or `SOCK_STREAM` sockets.

**Acceptance Criteria:**
- Regression unit test and kernel test covering idle/bound `AF_INET`/`AF_INET6` `SOCK_DGRAM` allocation under `forbidDatagramSockets(true)`.
- Updated KDoc and `docs/architecture/proposal-testing-profiler.md` if semantics expand.

---
<!-- id: issue-20261231-094330-111-testprofiler-forbiddatagramsockets-true-ignores-socket-b  file: issue-20261231-094330-111-testprofiler-forbiddatagramsockets-true-ignores-socket-b.md -->
