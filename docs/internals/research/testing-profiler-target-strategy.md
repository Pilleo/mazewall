# `TestProfiler` Target Strategy & Blind-Spot Routing

Status: research note (`last_verified: 2027-01-01`).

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

## Using `KernelHound` as a Security-Vulnerability Oracle

> **Updated (`last_verified: 2027-01-01`):** `TestProfiler` has graduated to `dev.mazewall:kernelhound` (`KernelHound`). Tiers 5–12 results live in [Tier 5](oss-bug-hunt-findings-tier5.md), [Tier 6](oss-bug-hunt-findings-tier6.md), [Tier 7](oss-bug-hunt-findings-tier7.md), [Tier 8](oss-bug-hunt-findings-tier8.md), [Tier 9](oss-bug-hunt-findings-tier9.md), [Tier 10](oss-bug-hunt-findings-tier10.md), [Tier 11](oss-bug-hunt-findings-tier11.md), and [Tier 12](oss-bug-hunt-findings-tier12.md).

`KernelHound` is **not** a memory-corruption fuzzer (use AFL++/Jazzer/ASan for that) or a static taint engine. Its practical security niche is acting as a **kernel-level Security Oracle** around adversarial inputs, tests, or fuzz harnesses — catching real OS-boundary exploit effects that bytecode agents and mocks miss:

1. **SSRF / XXE / OOB Exfiltration Oracle:** Combine `forbidExternalNetwork(true)`, `forbidDnsLookups(true)`, and `forbidUnixDomainSockets(true)` to verify adversarial XML/SVG/HTML/URL inputs trigger zero outbound TCP, UDP `:53`, or `/run/systemd/resolve` / `/var/run/nscd` lookups (`tika-core:4.3.0` in Tier 7 `T7-5A` ran `forbidExternalNetwork(true)`, `forbidDnsLookups(true)`, `forbidProcessExec(true)`, `forbidDiskWritesOnly(true)`, and `forbidFdLeaks(true)`).
2. **Zip-Slip / Path-Traversal / Arbitrary Write Oracle:** Combine `forbidDiskWritesOnly(true)` (with narrow `allowedReadWritePathPrefixes`) or `forbidDiskIo(true)` to catch escapes outside scratch dirs, ambient config reads (e.g., `sshd-core:2.21.0` reading `~/.ssh/config`), hidden cache writes (e.g., `pdfbox:3.0.8` scanning 415 paths / writing `.pdfbox.cache`), and — since PR [`#1061`](https://github.com/Pilleo/mazewall/pull/1061) — pre-existing dangling or live symlink escapes **on `openat`** (including 0-byte creations). PR [`#1063`](https://github.com/Pilleo/mazewall/pull/1063) extends this symlink guard to read-only `allowReadOnlyPaths(Path)` checks (`open*`, `newfstatat`, `statx`).
3. **Command-Injection / CWE-403 / Native-Load Oracle:** Combine `forbidProcessExec(true)`, `forbidLeakedExecFds(true)`, `forbidNativeLibraryLoads(true)`, and `forbidOrphanedSubprocesses(true)` (paired with `inspectDescendantProcesses(true)`) to catch unexpected `execve`, non-`O_CLOEXEC` FDs leaked across `execve`, grandchild timeout escapes (`nuprocess:4.0.0`, `zt-exec:1.13.0`), and non-`${java.home}/` native loads including executable `mmap(2)` (`jna*.tmp`, `/tmp/ffi* (deleted)`, `/tmp/jffi*.so` since PR `#1051`, `/tmp/SevenZipJBinding-*/lib7-Zip-JBinding.so` in Tier 11).
4. **Cross-Tenant State Bleed & DoS Oracle:** Combine `withBarrierControl`, `forbidConcurrentFdSharing(true)`, `forbidFdLeaks(true)`, `forbidOrphanedAsyncIo(true)`, and `withFault(ENOSPC/EIO/ECONNRESET/EPIPE)` to catch dirty pooled connections surviving cancellation, concurrent FD sharing, permanent FD leaks, and silent corruption.
5. **Static Pre-Screening Oracle (`:sbob:core` X-Ray):** Run `DependencyXrayScanner` first to highlight `ENV_AND_NET_EXFIL_PAIR`, `ENV_AND_EXEC_PAIR`, `CLINIT_OS_SINK`, `SHADED_OR_UNIDENTIFIED_ARTIFACT`, and `NATIVE_OR_FFI_CODE` JARs so dynamic `KernelHound` probes focus on the highest-risk surfaces.

*Harness hygiene lessons (Tiers 10–12):* Pre-start fixed daemon pools in in-JVM mock servers, send `Connection: close`, and poll `soTimeout` for client EOF so mock-server threads/keep-alive sockets never pollute `forbidThreadLeaks`/`forbidFdLeaks` (and snapshot `/proc/self/fd` counts **before** binding `ServerSocket` in standalone repros). Always attribute cross-wave thread leaks and crash stacks via `dependencyInsight` (e.g., `FailsafeDelayScheduler` belonged to `jetcd-core` → `failsafe:3.3.2`, not Hazelcast; `CleanerJava24Linker.freeDirectBuffer` required Curator's Netty `4.1.113` epoll + `jetcd`'s Netty `4.2.16` common skew), and wait past Netty's `1–2s` default shutdown quiet period before claiming permanent thread/FD leaks. For parallel classpath scanners (e.g., `ClassGraph`), note worker-thread `tid` attribution requires single-threaded scanning (`IoBoundarySpec` does not currently expose `includeUnboundThreads(true)`).

### Honest Tiers 3–12 Security / CWE Summary (Auth, SSRF, Archive, Availability & Isolation Bugs)

| Finding | CWE Class | Security / Operational Impact |
| --- | --- | --- |
| `thymeleaf:3.1.8.RELEASE` (Tier 12), `commons-digester3:3.2` (Tier 12, vendor-declined `ZSL-2026-6036`), `classgraph:6.0.4` (Tier 12, closed upstream), `storage-embedded:4.4.0` (Tier 12) | CWE-59 / CWE-22 / CWE-611 / CWE-918 | `FileTemplateResolver` passes raw unsanitized paths to `new File(path)` (symlink + `../` escape); `Digester()` enables XXE + SSRF by default; `ClassGraph` returns symlinked resources escaping root; EclipseStore follows symlink storage directories |
| `netty-transport-classes-epoll:4.1.113.Final` + `netty-common:4.2.16.Final` skew (Tier 12, JDK 25), `google-http-client:2.2.1` (`#2181` closed), `jersey-client:4.0.3`, `nimbus-jose-jwt:10.11.1`, `minio:9.0.4`, `trino-jdbc:484` (Tier 12) | CWE-401 / CWE-918 / CWE-404 | Cross-major Netty skew crashes `EpollEventLoop.cleanup()` in `CleanerJava24Linker.freeDirectBuffer` after `2s` quiet period, skipping `datagramPacketArray.release()` / `events.free()` (native buffer leak; FDs close first); HTTP/JWK/MinIO/Trino follow `302` cross-origin redirects (`google-http-client` and `jersey` strip `Authorization`) |
| `velocity-engine-core:2.5` (Tier 11, default / unfiled on GitHub), `freemarker:2.3.35` (Tier 11, documented default) | CWE-94 / CWE-59 | Default `UberspectImpl` and `UNRESTRICTED_RESOLVER` execute arbitrary OS commands (`execve`); Velocity `FileResourceLoader.isInside` uses lexical `.normalize()` only, bypassing symlinks outside the template root |
| `commons-configuration2:2.15.1` (Tier 11, unfiled on GitHub), `woodstox-core:7.3.0` (`#135` `CLOSED`), `htmlunit:5.10.0` (default) | CWE-611 / CWE-73 / CWE-200 / CWE-918 / CWE-59 | `XMLConfiguration` and `WstxInputFactory` expand XXE by default; `PropertiesConfiguration` expands `include` arbitrary local files; `FileHandler.save` follows dangling/live symlinks; `WebClient()` dispatches XHR SSRF GETs before CORS rejects the response and reads `file://` |
| `mariadb-java-client:4.0.0` (Tier 11, unfiled on GitHub), `log4j-core:2.26.1` (`#4638` `OPEN` P1), `artemis-core-client:2.58.0` (unfiled on GitHub) | CWE-775 / CWE-404 / CWE-59 | `StandardClient.<init>` omits `RuntimeException`, leaking client TCP sockets on truncated-v10 `NPE` and wrong-proto `IAE`; Log4j2 `SocketAppender` stopped mid-`connect()` leaves an open socket (`2/2` deterministic barrier repro); Artemis `clearThreadPools()` leaves 6 `activemq-client-remoting` threads and 36 `eventpoll`/`eventfd` FDs alive |
| `derby:10.17.1.0`, `hsqldb:2.7.4`, `reload4j:1.2.27`, `ojdbc11:23.26.3.0.0` (Tier 11) | CWE-59 / CWE-918 / CWE-73 | Derby `derby.log` / `SYSCS_EXPORT_TABLE`, HSQLDB `.lck`, and Reload4j `FileAppender` follow dangling symlinks (all caught live on `openat` by PR `#1061`); `ojdbc11` `ldap://` URLs initiate outbound TCP/LDAP JNDI connects |
| `swagger-parser:2.1.49` (Tier 10, `#2439` / `#2441` `OPEN`) | CWE-918 | `safelyResolveURL` / `PermittedUrlsChecker` is bypassed by HTTP `302` redirects on OAS3 (`RemoteUrl.urlToString` checks `i > 0` only and omits `setInstanceFollowRedirects(false)` on non-`TRUST_ALL` connections) and skipped on Swagger 2.0 remote `$ref`s |
| `xalan:2.7.3` (Tier 10, unfiled on GitHub), `dom4j:2.2.0` (`#201` `OPEN`), `jdom2:2.0.6.1` (default) | CWE-918 / CWE-200 / CWE-22 / CWE-611 / CWE-94 | Default `TransformerFactoryImpl`, `new SAXReader()`, and `SAXBuilder()` expose SSRF, LFI, XXE (plus arbitrary write and Java extension RCE on Xalan); Xalan `FEATURE_SECURE_PROCESSING=true` still allows `document()` SSRF and `file://` LFI |
| `jarchivelib:1.2.0`, `commons-io:2.22.0`, `logback:1.6.10` (Tier 10, `#1087` `OPEN`) | CWE-22 / CWE-59 / CWE-775 | `jarchivelib` allows Zip-Slip, Tar-Slip, and dangling-symlink writes; `commons-io` `writeStringToFile`/`copyDirectory` and `logback` `FileAppender` follow symlinks; `logback` leaks the open FD when an encoder footer throws |
| `redisson:4.9.0` (`#6467` `OPEN`), `maven-shared-utils:3.5.0` (unfiled on GitHub), `paho:1.2.5` (`#399`/`#850` `OPEN`), `zookeeper:3.10.0` (unfiled on GitHub), `fabric8:8.0.0` (unfiled on GitHub) (Tier 10) | CWE-833 / CWE-404 / CWE-400 / CWE-775 | `redisson` deadlocks event loop on `onDisconnect` → `shutdown()`; `maven-shared-utils` orphans grandchildren/`SIGTERM`-ignoring children; `paho` leaks FDs and non-daemon `MQTT Con` threads; `zookeeper` `close(1000)` blocks `2.8–4.9 s`; `fabric8` `Vertx5HttpClient.doClose()` discards close `Future`s |
| `mysql-connector-j:26.10.0` (Tier 10, opt-in) | CWE-73 / CWE-200 | Default `allowLoadLocalInfile=false` fails closed; opt-in `true` permits server-driven arbitrary local file exfiltration |
| `ant:1.10.18` (Tier 9, unfiled on GitHub) & `junrar:8.1.2` (Tier 9, `junrar/junrar#344` `OPEN`) | CWE-59 / CWE-22 | Pre-existing dangling leaf symlink bypasses `FileUtils.isLeadingPath` (`Expand`/`Untar`) and `LocalFolderExtractor.refuseWriteThroughSymlink`, creating arbitrary files outside the extraction directory |
| `Saxon-HE:13.1` (Tier 9, documented default) | CWE-918 / CWE-200 / CWE-22 / CWE-611 | Default `Processor(false)` enables HTTP SSRF, `file://` LFI, `xsl:result-document` writes outside scratch, and external DTD fetch unless `ResourceResolver` is restricted |
| `ant:1.10.18` `ExecuteWatchdog` (Tier 9, unfiled on GitHub) & `async-http-client:3.0.15` (Tier 9, related `#1412` `OPEN`) & `angus-mail:2.0.5` (Tier 9, default) | CWE-404 / CWE-400 | `ExecuteWatchdog` orphans spawned grandchildren past timeout (`rc=143`); `async-http-client` `close()` returns with 4 non-daemon Netty threads alive during `PT2S` quiet period; `angus-mail` defaults to infinite connect/read timeouts |
| `jsch:2.28.10` (Tier 8, `mwiede/jsch#1254` `OPEN`) | CWE-295 / CWE-299 | Accepts SSH host keys explicitly marked `@revoked` in `known_hosts` (`OK(0)`), defeating host-key revocation |
| `flying-saucer-pdf:10.9.0`, `openhtmltopdf-pdfbox:1.5.8`, `fop:2.12` (Tier 8, default behavior) | CWE-918 / CWE-200 | Default HTML/FO rendering resolves arbitrary `http://` and local `file://` URLs (plus DNS via nscd/resolv.conf on `flying-saucer`) unless callers override URI resolution |
| `zt-zip:1.18.4` (`#225` `OPEN`) & `plexus-archiver:4.16.1` (unfiled) (Tier 8) | CWE-706 / CWE-59 | `zt-zip` `Zips.process()` truncates source archive (`161 B → 22 B`) when destination aliases source; `plexus-archiver` leaves escaping symlinks on disk after rejecting traversal with `ArchiverException` |
| `jeromq:0.6.0` (`#1029` `OPEN`), `hivemq-mqtt-client:1.4.2` (`#756` `OPEN`), `sshj:0.50.0` (`#986` `OPEN`; related `#510` `OPEN`, `#1090` `CLOSED`) (Tier 8) | CWE-833 / CWE-404 / CWE-400 | `jeromq` deadlocks `ZContext.close()` & leaks pipes; `hivemq` leaves zombie reconnects, `+2` sockets, and non-daemon threads; `sshj` stalls `SFTPClient.close()` `30 s` ignoring `timeout = 3 s` and spawns 1 `sshj-Heartbeater` thread per client |
| `commons-net:3.13.0` (Tier 8, RFC 959 post-`CVE-2021-37533`) | CWE-918 (nuance) | Cross-IP PASV bounce is blocked (`3.9.0+`), but same-IP arbitrary-port redirection remains inherent to PASV (`sameIpTrapHits=1`) |
| `junixsocket-core:2.11.1` (Tier 4, unfiled) | CWE-775 / CWE-403 | Permanent `+2` `AF_UNIX` FD leak per `AFUNIXSocketPair.open()` (`EMFILE` DoS); `accept4` `ENOSYS` fallback omits `FD_CLOEXEC` |
| `commons-exec:1.6.0` & `zt-exec:1.13.0` (Tier 7, unfiled on GitHub) | CWE-404 / CWE-400 | `commons-exec` hangs `10–60 s` on pipe-holding grandchildren and returns false success on `SIGTERM`-ignoring children; `zt-exec` orphans grandchildren & `SIGTERM`-ignoring children past timeout |
| `nuprocess:4.0.0` (Tier 4, unfiled) | CWE-403 / CWE-404 | `destroy(true)` orphans grandchildren past timeout; `epoll_create(1024)` omits `EPOLL_CLOEXEC` (masked under glibc 2.34+ `addclosefrom_np`) |
| `mcp-spring-webflux:2.1.1` (Tier 5, unfiled) | CWE-400 / CWE-775 | Zero-backoff, uncapped SSE reconnect storm (`13` accepts in `500 ms`); cancelled handshake leaks `inboundSubscription` + 2 sockets |
| `amqp-client:5.39.0` (Tier 4, unfiled) | CWE-672 / CWE-404 | `AutorecoveringConnection` resurrects a closed connection (`isOpen: false → true`) after `close()`, bypassing teardown/revocation |
| `Testcontainers 2.0.5` (Tier 6, unfiled) & `sshd-core:2.21.0` (Tier 7, documented default — `#622`) | CWE-15 (Ambient Config) | Testcontainers ignores `-Ddocker.host` (`auto` falls back to `unix:///var/run/docker.sock`); SSHD reads `~/.ssh/config` by default despite explicit key/verifier overrides (disable with `HostConfigEntryResolver.EMPTY`) |
| `Agroal 3.3` (`AG-326`), `HikariCP 7.1.0` (`#2441`), `Jedis 8.1.0` (`#4722`/`#4873`) | CWE-362 / CWE-200 | Concurrent socket sharing or dirty-session pool return can mix wire frames or DB transaction/RLS state across tenants |
