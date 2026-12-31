# `TestProfiler` Target Strategy & Blind-Spot Routing

Status: research note (`last_verified: 2026-12-31`).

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

## Empirical 5-Pillar Comparison & v2 Hardening Measurements

Measured on Linux `7.3.8-x64v3-xanmod1` (`x86_64`, Landlock ABI `11`), glibc `2.44`, Oracle GraalVM `25.0.4.1.1+1-LTS`, and Yama `ptrace_scope=1` across Tracks A–F (121 forks) against `BlockHound 1.0.19.RELEASE`, JDK 25 JFR (`jdk.VirtualThreadPinned`, `jdk.JavaMonitorEnter`, `jdk.ThreadPark`), `datasource-proxy 1.11.2`, Layer 1 `ScopedProfiler`, `Lincheck 4.0`, and `Byteman 4.0.28.1`:

| Track | Peer Baselines | `TestProfiler` Verified Findings | Honest Trade-Offs |
| --- | --- | --- | --- |
| **A (Netty epoll) & B (Virtual Threads)** | `BlockHound`, JFR `VirtualThreadPinned` | Catches `Files.readString` (`BlockHound#192`), FFM `usleep`, SQLite JDBC, RocksDB JNI, and native `pthread_mutex` (`futex`) where `BlockHound` and JFR `VirtualThreadPinned` are blind | `BlockHound` catches pure-Java `Thread.sleep`; JFR catches FFM upcall `LockSupport.park` |
| **C (Transaction / I/O boundaries)** | `datasource-proxy`, Layer 1 `ScopedProfiler` | Catches external HTTP, DNS, disk writes, FD leaks, DB roundtrip budgets, and `REQUIRES_NEW` 2nd-socket checkouts (`MAX_ACTIVE_DB_SOCKETS_EXCEEDED`) | `datasource-proxy` sees SQL text and bind parameters |
| **D (Orphaned async I/O & FD sharing)** | `datasource-proxy` default / conn guard | Catches post-scope orphaned writes (including unwrapped touched FDs) and concurrent FD sharing across threads/VTs, while allowing sequential pool reuse (`D_LC7`: `PASS` at `99.2 ms`) | Unwrapped newly opened FDs outside scope attribution remain a caveat |
| **E (Deterministic I/O races via `withBarrier`)** | Naive stress, `Lincheck`, `Byteman` | `10/10` on both Java H2 TCP and native C TCP lost updates (vs. `0/10` naive stress, `1/10` `Byteman` on native C, and `Lincheck` unsupported on live I/O) | Pure in-memory interleavings with 0 syscalls route to `Lincheck` / `JCStress` |
| **F (Native lock contention via `assertContentionBudget`)** | JDK 25 JFR (`Monitor` / `Park`) | Catches RocksDB `LRUCache` (`19,368` futex waits, `+1,471.3 ms`) vs. lock-free `HyperClockCache` (`10` futex waits, `+1.6 ms`, **1,936× fewer waits**, **2.17× faster**) while JFR sees `0` events | Futex checks omit stack capture to avoid HotSpot safepoint deadlocks |

### v2 Before/After Delta & Stress Gate

| Case | Mode | Before v2 | After v2 | Stress Gate (20 runs) |
| --- | --- | --- | --- | --- |
| `C2_netty_epoll_echo_fp` | `testprofiler` | `PASS` (`270.0 ms`) | `PASS` (`241.6 ms`) | — |
| `V2_vt_clean_unmount_fp` | `testprofiler` | `PASS` (`107.0 ms`) | `PASS` (`72.1 ms`) | `20/20`, avg `66.0 ms`, max `88.8 ms`, `0` stalls |
| `C_IO5_requires_new_2nd_socket` | `testprofiler_io` | `PASS` (gap, `96.9 ms`) | `CAUGHT` `MAX_ACTIVE_DB_SOCKETS_EXCEEDED` (`60.5 ms`) | — |
| `D_LC6_shared_raw_socket_2vt` | `testprofiler_io` | `CAUGHT` (`10,441.0 ms`) | `CAUGHT` `CONCURRENT_FD_SHARING` (**`38.3 ms`**, 272× faster) | `20/20`, avg `44.6 ms`, max `63.8 ms`, `0` stalls |
| `D_LC7_pool_reuse_fp_caveat` | `testprofiler_io` | `CAUGHT` FP (`999.3 ms`) | `PASS` (`99.2 ms`) | — |
| `D_LC1_vt_carrier_switch_fp` | `testprofiler_io` | `CAUGHT` `FD_LEAK_DETECTED` (`6,264.1 ms`) | 1 rare stall in full matrix surfaced fail-closed as `INSPECTION_TIMEOUT` (`5,307.4 ms`, `0` `FD_LEAK_DETECTED`); `59/59` standalone `PASS` (tracked in open backlog) | `20/20`, avg `307.5 ms`, max `356.6 ms`, `0` stalls |

### Startup Prewarm & Citation Notes

- `TestInspectorPrewarm` preloads 426 classes in `dev/mazewall/profiler/(internal/testing|api)/*.class` (`89.94 ms` cold / `47.41 ms` warm).
- `Class.forName("sun.nio.ch.Poller", true, null)` initializes `MasterPoller` and its 10 `anon_inode:[eventpoll]` FDs before `TSYNC` without violating the ArchUnit virtual-thread ban.
- `JDK-8358890` covers obsoleting JVMTI `-XX:AllowRedefinitionToAddDeleteMethods` (not Loom virtual-thread I/O) and is excluded from `TestProfiler` target claims.

## Tier 1 & Tier 2 External OSS Bug-Hunting Targets & Recipes

> **Executed results (`last_verified: 2026-12-31`):** Tier 1 and Tier 2 recipes below were run live against unmodified Maven Central artifacts on Linux `6.18.65 x86_64` (OpenJDK `25.0.5.1`). See [OSS bug-hunt findings (Tier 1 & Tier 2) & Tier 3 plan](oss-bug-hunt-findings-tier1-tier2.md) for the Tier 1/Tier 2 bug table (7 reproduced bugs across `modelcontextprotocol/java-sdk`, `redis/lettuce`, and `google/conscrypt`), JFR blind spots (`duckdb_jdbc`, `aws-crt`, `conscrypt`), X-Ray matrix, severity triage, and zero-Mazewall proof. Tier 3 Targets 1–8 live findings, the 14-JAR `:sbob:core` X-Ray matrix, severity triage, and `2/2` zero-Mazewall comparison are recorded in [OSS bug-hunt findings (Tier 3: Targets 1–8 & X-Ray)](oss-bug-hunt-findings-tier3.md). Tier 4 Targets 1–9 live findings, the 10-JAR `:sbob:core` X-Ray matrix, severity triage, and `2/2` zero-Mazewall comparison are recorded in [OSS bug-hunt findings (Tier 4: Targets 1–9 & X-Ray)](oss-bug-hunt-findings-tier4.md). The recipe tables below remain as the reusable target-class catalog.

Existing observability ceilings remain unchanged: futex waits omit stacks, `io_uring` SQE/CQE and post-`mmap` page faults remain unobservable, and zero-syscall in-memory races belong in `Lincheck` / `JCStress`.

### Tier 1 — Highest Probability OS-Boundary Bug Classes

| Target Family | Candidate Upstream Projects | Recommended `TestProfiler` Recipe | Bug Class Targeted |
| --- | --- | --- | --- |
| **JDBC drivers** | `pgjdbc`, `mariadb-connector-j`, `clickhouse-java`, `mysql-connector-j`, `h2database` | `withFault(ECONNRESET / EPIPE / ETIMEDOUT / EMFILE)` + `SyscallMatchers.connectFromStack(...)` / `socketWriteFromStack(...)` + `IoBoundarySpec.forbidFdLeaks(true)` | Dropped sockets without `close()`, incomplete connect-failure cleanup, non-standard SQLState eviction gaps, and FD leaks under transient network faults |
| **Embedded FFM / C++ analytics** | `duckdb/duckdb-java` | `assertNonBlockingThreads` (JDK 25 FFM / C++ native VT carrier purity) + `assertContentionBudget` (`futex` budgets) + `withFault(ENOSPC / EIO)` + `forbidDiskIo` / `forbidExternalNetwork` | Native carrier stalls, hidden C++ mutex serialization (no JFR `JavaMonitorEnter`), `enable_external_access` bypasses, and partial-write durability bugs |
| **MCP / AI stdio transports** | `modelcontextprotocol/java-sdk`, Spring AI stdio transport | `inspectDescendantProcesses(true)` + `forbidOrphanedSubprocesses(true)` + `forbidLeakedExecFds(true)` + `withFault(EPIPE)` | Orphaned child/grandchild MCP servers surviving client close, non-`O_CLOEXEC` FD leaks across `execve`, and broken-pipe hang/leak paths |
| **Embedded storage engines** | `h2-mvstore`, Apache Lucene (`#14334`), MapDB, Chronicle Queue, EclipseStore, RocksDB JNI | `withFault(ENOSPC / EIO)` + `forbidFdLeaks(true)` (plus `allowFileBackedMmap(true)` only when intentionally exercising mmap engines) | Crash-consistency holes on disk-full/I/O errors, leaked segment/WAL FDs, and uncleaned `.tmp` files after failed `write`/`fdatasync` |

### Tier 2 — Cancellation & Native Event-Loop Targets

| Target Family | Candidate Upstream Projects | Recommended `TestProfiler` Recipe | Bug Class Targeted |
| --- | --- | --- | --- |
| **Reactive / async pools** | `r2dbc-pool`, `r2dbc-postgresql`, `redis/lettuce`, `spring-data-redis`, `jOOQ` R2DBC | `withBarrierControl` + `SyscallMatchers.connectFromStack(...)` / `socketWriteFromStack(...)` + `forbidFdLeaks(true)` | Mid-syscall cancellation leaving pooled connections dirty, leaked sockets, or unawaited background I/O (note: `BarrierControl` watchdog releases `ArrivedHeld` notifications cleanly rather than freezing tracees) |
| **Native TLS / crypto / NIO bindings** | `aws-crt-java`, `Conscrypt`, `netty-tcnative` | `assertNonBlockingThreads` (plus `includeUnboundMatchingThreads(true)` for event loops) | Native library blocking syscalls, non-`O_NONBLOCK` sockets, and hidden `futex` waits on Netty/Loom carriers invisible to bytecode agents |
