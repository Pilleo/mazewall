# `TestProfiler` Target Strategy & Blind-Spot Routing

Status: research note (`last_verified: 2026-12-29`).

This note records where kernel-level `seccomp_unotify` testing (`TestProfiler`) provides unique evidence over bytecode agents, where it hits real kernel observability ceilings, and which peer tools should be recommended instead.

## Verified External Evidence

| Domain | Verified Reference | Why Kernel-Level Testing / Containment Matters |
| --- | --- | --- |
| **Native/NIO blocking blind spots** | `BlockHound#192` (`Files.readString(path)`), `BlockHound#270` (`FileChannel` operations) | Bytecode allowlists/blocklists lag behind new JDK APIs and miss native C/C++/Rust calls; `TestProfiler` traps Linux syscalls directly beneath any language/runtime frame. |
| **Async cancellation & pooled connection leaks** | `spring-framework#35774` (Kotlin R2DBC pool leaks on cancellation), `spring-data-redis#3371` (reactive connection leaks on cancelled acquisition), `launchbadge/sqlx#4467` (MySQL cancelling `begin()` leaves pooled connection in transaction) | Deterministic `seccomp_unotify` barriers (`withBarrier`) and post-scope orphan/FD-leak checks catch dirty pool state, concurrent FD reuse, and unawaited background I/O across real TCP sockets. |
| **Embedded native DB engines** | `CVE-2024-41672` (DuckDB `sniff_csv` bypassing `enable_external_access=false`, fixed in `1.1.0`), `CVE-2025-64429` (DuckDB encryption crypto flaws, fixed in `1.4.2`) | In-process SQL flags cannot substitute for OS-level containment. `builtin:org.duckdb:duckdb_jdbc` models JNI (`ACC_NATIVE`) and filesystem/network ceilings in `:sbob:core`; SQL-level `getenv()` requires process isolation (`MazewallProcess` / separate worker). |

## Real Observability Ceilings & Tool Routing

`ViolationDiagnostics` appends a `Tooling:` line strictly on the four real ceilings where `seccomp_unotify` cannot observe the full underlying execution:

1. **`CONTENDED_FUTEX_ON_NONBLOCKING_THREAD` / `FUTEX_CONTENTION_BUDGET_EXCEEDED`** — futex checks omit stack capture to avoid HotSpot safepoint deadlocks. Route to **async-profiler** lock profiling or **JFR** `jdk.JavaMonitorEnter` / `jdk.VirtualThreadPinned` for call-site attribution.
2. **`UNOBSERVABLE_IO_URING_BYPASS`** (`allowIoUring = false` default) — `seccomp_unotify` cannot inspect `io_uring` SQE/CQE ring buffers. Route to **eBPF `io_uring` tracepoints**, Layer 1 **`ScopedProfiler`**, or epoll/NIO transport in tests.
3. **`UNOBSERVABLE_FILE_BACKED_MMAP`** (`allowFileBackedMmap = false` default) — `seccomp_unotify` cannot observe subsequent page-fault I/O after `mmap(2)`. Route to **`perf`/eBPF page-fault tracing** or read/write syscalls in tests.
4. **Barrier timeout with 0 candidate syscalls** — when no syscalls reach the kernel (`observedCandidateSyscalls == 0`, `nonMatchingTargetWrites == 0`, `timedOut == true`), route pure in-memory JVM interleavings to **Lincheck** or **JCStress**.

## Environment Fallback Routing

When `TestProfiler` cannot install `SECCOMP_FILTER_FLAG_NEW_LISTENER` (`EBUSY`, `EPERM`, `EACCES`, `ENOSYS`) or runs off Linux:
- **Linux container without `USER_NOTIF`:** Layer 1 `ScopedProfiler`, `BlockHound`, `datasource-proxy`, JFR.
- **Non-Linux host:** `BlockHound`, `datasource-proxy`, `Lincheck`, JFR.
