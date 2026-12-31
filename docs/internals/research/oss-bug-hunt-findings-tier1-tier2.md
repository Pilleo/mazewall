# OSS Bug-Hunt Findings (Tier 1 & Tier 2) & Tier 3 Test Plan

Status: research note (`last_verified: 2026-12-31`).

This note records the live-reproduced Tier 1 and Tier 2 external OSS findings, JDK 25 JFR blind-spot measurements, `:sbob:core` X-Ray scans, honest severity triage, zero-Mazewall reproduction matrix, and the ranked Tier 3 next-batch test plan. Target-class recipes and observability ceilings remain documented in [`testing-profiler-target-strategy.md`](testing-profiler-target-strategy.md).

## 1. Scope, Environment & Methodology

- **Host environment:** Linux `6.18.65 x86_64` (no `CONFIG_SECURITY_LANDLOCK`), OpenJDK `25.0.5.1` (`25.0.5.1+2-1-24.04.1-Ubuntu`), Ubuntu glibc `2.39`, `SECCOMP_RET_USER_NOTIF` + `SECCOMP_FILTER_FLAG_TSYNC`, `cpus=4`.
- **Zero-publish harness:** Standalone Gradle `9.9.4` Kotlin/JUnit 5 project under gitignored `build/scratch/oss-hunt/harness/` running against unmodified Maven Central artifacts and shallow upstream source clones under `build/scratch/oss-hunt/repos/`. Wired via Gradle **composite build** (`includeBuild("/home/antigravity/Pilleo/mazewall")` substituting `io.mazewall:testing` → `:testing` and `io.mazewall:sbob-core` → `:sbob:core`); `mavenLocal()` removed and zero `publish*` tasks executed.
- **Note on upstream clones:** Shallow checkouts (`aws-crt-java@v0.50.4`, `conscrypt@2.10.0`, `lettuce@7.9.0.RELEASE`, `r2dbc-postgresql@v1.1.4.RELEASE`, `r2dbc-pool@v1.0.3.RELEASE`, `mcp-java-sdk`, `duckdb-java`, `pgjdbc`, `mariadb-connector-j`) were used solely to confirm exact `file:line` citations.

### Merged Mazewall PRs Supporting This Run

| Item | PR & Merge SHA | Notes & Live Harness Confirmation |
| --- | --- | --- |
| Wave 5 synergies & dogfooding | [`#1033`](https://github.com/Pilleo/mazewall/pull/1033) (`d6e705e1`, head `3fde21e9`) | Added descendant inspection, `BarrierControl`, Portals v5 two-domain checks, and self-dogfooding; 8/8 active CI lanes green |
| Opt-in Seccomp-BPF-only daemon mode | [`#1034`](https://github.com/Pilleo/mazewall/pull/1034) (`9a3337fc`, head `1373f553`) | Unlocks live `TestProfiler` on non-Landlock hosts via `-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true`; `PRE_EXEC_LANDLOCK` strictly preferred when `landlockAbi >= 1` |
| **M-1, M-2, M-3, M-4** stress-test gap fixes | [`#1035`](https://github.com/Pilleo/mazewall/pull/1035) (`9d3d2f73`, rebased head `f06971fe`; CI run `52940306337` 8/8 active checks pass) | Live composite-build verification ran on pre-rebase commit `71f11d6a` (see below) |

### Live Confirmations of M-1, M-2, M-3, and M-4 (`71f11d6a`)

- **M-1 + M-4 (`LiveStackFrameClassifier` + `SyscallMatchers.nonStdioWriteFromStack`):** `McpStdioHuntTest` `1C-modern` (`nonStdioWriteFromStack("io.modelcontextprotocol")`, `includeUnboundThreads(true)`, `requireMatched(true)`) resolved `mcp-stdio-client-writer` across 3 colliding `"mcp-stdio-clien"` threads while ignoring SLF4J `fd=2` stderr writes (`[mcp-stdio-client-stderr-2] INFO ... MCP server stderr: MCP_STDERR_PROBE`). **3/3** matching runs (2/2 consecutive runs with delayed stderr emission armed inside `withFault`): `req1` threw `McpResponseLostException` wrapping `IOException: Broken pipe`; `req2AfterEpipe` timed out after `500 ms`; `survivorsBeforeClose=[2187687]` / `[2188349]` and `survivorsAfterClose=[]`. *(Arming `nonStdioWriteFromStack` before `.start()` injects `EPIPE` into `posix_spawn`'s `jspawnhelper` pipe via `$Builder.spawn` because that pipe is `fd > 2`.)*
- **M-2 (`IoBoundaryEffectRules.isJdkSpawnHelperExec`):** `1D` (`forbidLeakedExecFds(true)` on `/bin/true`) passed with **0** Gradle/JDK JAR false positives; grandchild non-CLOEXEC check (`/bin/sh -c "exec 9>/dev/null; exec /bin/true"`) failed with `LEAKED_NON_CLOEXEC_FD_AT_EXEC` on `fd=9` (`/dev/null`, `kind=OTHER`).
- **M-3 (`NativeLibraryClassifier`):** `2E` (`DependencyXrayScanner.scanJar(duckdb_jdbc-2.0.1.0.jar)`) detected all **4** bundled native libraries (`libduckdb_java.so_linux_amd64`, `libduckdb_java.so_linux_arm64`, `libduckdb_java.so_macos_arm64`, `libduckdb_java.so_windows_amd64`).

---

## 2. Confirmed Tier 1 & Tier 2 External OSS Bugs

| # | Library & Version | Bug Summary | Exact Upstream `file:line` | Upstream Issue Status (Checked Live via `gh`) | Live Evidence & Repeatability |
| --- | --- | --- | --- | --- | --- |
| **1** | `modelcontextprotocol/java-sdk` `v2.2.1` | `StdioMcpClientTransport.close()` orphans grandchild wrapper processes **and** leaks 2 pipe FDs | `StdioMcpClientTransport.java:164-197` | Unfiled in our search (related: `#937` OPEN bounded child termination) | `ORPHANED_SUBPROCESS x1` (`/usr/bin/dash`) + `FD_LEAK_DETECTED x2` (`fd=103`, `fd=105`) — **3/3 runs** |
| **2** | `modelcontextprotocol/java-sdk` `v2.2.1` | Legacy `StdioClientTransport.closeGracefully()` orphans grandchild processes | `StdioClientTransport.java:400-444` | `#937` OPEN (bounded child termination) | `ORPHANED_SUBPROCESS x1` (`gcAlive=true`) — **2/2 runs** |
| **3** | `modelcontextprotocol/java-sdk` `v2.2.1` | Legacy `StdioClientTransport.closeGracefully()` hangs indefinitely on `SIGTERM`-ignoring servers | `StdioClientTransport.java:414-416` | `#635` OPEN (`closeGracefully()` timeout/fallback), `#937` OPEN | `Timeout on blocking read` after `2 s`, server left alive — **2/2 runs** |
| **4** | `modelcontextprotocol/java-sdk` `v2.2.1` | Legacy `StdioClientTransport` silently swallows `EPIPE` on `sendMessage()`, drops Reactor error, and leaves server running | `StdioClientTransport.java:260-269, 373-391` | Unfiled in our search | `sendMessage()` returned `Mono.empty()`, `Operators.onErrorDropped`, server alive — **2/2 runs** |
| **5** | `io.lettuce:lettuce-core` `7.9.0.RELEASE` | Interrupted `RedisClient.connect()` leaks live `ESTABLISHED` TCP sockets | `AbstractRedisClient.java:313-323, 335-345` | `redis/lettuce#4041` OPEN (`spring-projects/spring-data-redis#3485` closed/moved here) | `tcpEstab` grew `0 → 1 → 2 → 3` (`+1` live `tcp6` `ESTABLISHED` per interrupt) + lazy `udp6`, pinned until `client.shutdown()` — **3/3 runs (Epoll×2, NIO×1)** |
| **6** | `io.lettuce:lettuce-core` `7.9.0.RELEASE` | Deeper root cause: `connectAsync().cancel(true)` leaks live TCP sockets (unreachable dead cleanup code) | `AbstractRedisClient.java:386-387, 403-408, 436`; `DefaultConnectionFuture.java:312-313` | Deeper note on `redis/lettuce#4041` | `DefaultConnectionFuture` wraps derived `channelReadyFuture.thenApply(...)`; `cancel(true)` never propagates upstream, making lines `403-408` dead code (and `channel.close()` is never called if cancelled during `handshakeHandler.channelInitialized()`). `tcpEstab` grew `3 → 4` with `cancelled=true isDone=true isCancelled=true` — **3/3 runs (Epoll×2, NIO×1)** |
| **7** | `org.conscrypt:conscrypt-openjdk-uber` `2.10.0` | 3-layer `SSLEngine` pipe FD leak + missing `O_CLOEXEC` | `native_crypto.cc:9981,10000`; `app_data.h:136-143`; `netutil.cc:50-61`; `ConscryptEngine.java:368-406, 561-576, 1284-1288, 1604-1624` | `#891` OPEN (`Engine`-based `SSLSocket` does not need `AppData` FDs), `#984` OPEN (severe leak on failed connection), `#835` OPEN (memory leak with `setUseEngineSocketByDefault(true)`) | `createSSLEngine()` allocates `AppData::create()` via `pipe()` lacking `O_CLOEXEC` (`flags: 04000` / `01`). **5/5** runs leaked 2 `pipe:` FDs on `SSLEngine` handshake-write barrier cancel (vs `PlainSocketChannel` control `PASS` 2/2). See exact `repro7` drain nuance below. |

> **Conscrypt `repro7` nuance (`networkBio` drain state):** In zero-Mazewall testing (`repro7_conscryptSslEnginePipeLeakAndNoCloexec`), leaving `networkBio` unsent (no `wrap()`, matching `T2-4E`) keeps `pendingOutboundEncryptedBytes() > 0` (`isOutboundDone() == false`), so **both** non-`O_CLOEXEC` pipe FDs remain open after `closeOutbound()` **and** `closeInbound()` (`closeInboundErr=null`, `pipesAfterBoth=2`, `isInboundDone=true, isOutboundDone=false`). By contrast, calling a full `wrap()` that drains all `1479` ClientHello bytes empties `networkBio`: a half-close (`closeOutbound()` only) still retains `2` pipe FDs, while full close (`closeOutbound()` + `closeInbound()`) frees both (`pipesAfterBoth=[]`, `isInboundDone=true, isOutboundDone=true`).

### Minor / Behavioral Notes (Not Silent Failures)

- **`StdioMcpClientTransport` (`1C-modern`, `v2.2.1`):** No silent-`EPIPE` bug (`req1` throws `McpResponseLostException` wrapping `IOException: Broken pipe` **3/3 runs**). Minor half-open nuance at `StdioMcpClientTransport.java:249-253` (compare `readLoop()` EOF at `:306-308`): `write()`'s `onFailure` fails only the single exchange without setting `connected = false`, calling `failOpenExchanges(ex)`, or closing `this.out`, so `req2` after `EPIPE` hangs until timeout (`500 ms` in probe) instead of failing fast with `"The transport is closed"`.
- **`aws-crt:0.50.4` cold `<clinit>` (`T2-3A`):** No open upstream issue found in `awslabs/aws-crt-java` for `ldd`/`runProcess()` or `tlsContextNew` blocking CA read. Without `-Daws.crt.libc=glibc`, `CRT.java:214-249, 261-277` spawns `ldd` (missing `waitFor()`/`close()` in source) and probes 22 `PATH` dirs (`FORBID_PROCESS_EXEC=23` → **`0`** with `-Daws.crt.libc=glibc`). Unpacks `6.28 MB` `.so` to `/tmp` (`FORBID_DISK_IO=6402–6423`, `FORBID_NATIVE_LIBRARY_LOAD=29–32`, `FD_LEAK_DETECTED=2` for `/dev/random` & `/dev/urandom`). Post-EOF `ldd` pipe FDs did not stay open (`fdCount=87→89→postGC=89` identical in both; `newFds` were `/proc/<pid>/fd`).
- **`r2dbc-postgresql:1.1.4.RELEASE` (`T2-1A`):** `ReactorNettyClient.java:423` invokes `tcpClient.resolver(it -> it.roundRobinSelection(true))` on every `InetSocketAddress`, but `reactor-netty-core:1.1.22` deduplicates `NameResolverProvider` via `equals()`/`hashCode()`, keeping allocation bounded at 1 lazy `udp6` socket per event-loop thread (`udp6` moved `4 → 5` flat across `i0..i11` direct connects on `127.0.0.1`, then `→ 7` across 4 `reactor-tcp-epoll-*` threads), not unbounded per connection.
- **`lettuce-core:7.9.0.RELEASE` (`T2-2B`):** `ar=true` silently replayed `TAG_FAULT` and reconnected cleanly (`aligned=true`; `ECONNRESET`/`EPIPE` flagged 1× `FD_LEAK_DETECTED` from lazy `udp6` on reconnect event-loop thread). `PARTIAL_DROP` (`SO_LINGER=0` RST) did not reproduce `#4027`/`#4030` decoder desync, though `ar=false` briefly observed `openAfterDrop=true` before `channelInactive`.

### Kernel Blind Spots vs. JDK 25 JFR (`threshold=0ms`)

| Target & Probe | JFR Baseline | Mazewall Live Result |
| --- | --- | --- |
| `duckdb_jdbc:2.0.1.0` VT connect+query | `VirtualThreadPinned = 0`, `JavaMonitorEnter(org.duckdb) = 0` | **46–54** `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD` (`duckdb_jdbc_startup` reading `/sys`/`/proc/self/cgroup`/`cpu.max`) |
| `duckdb_jdbc:2.0.1.0` VT query-only | `VirtualThreadPinned = 0` | **7** `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD` (`duckdb_jdbc_execute_pending` `openat`, 3×`write`, `fsync` on `.wal`) |
| `duckdb_jdbc:2.0.1.0` C++ `futex` (4w / 8w write) | `JavaMonitorEnter(org.duckdb) = 0` | **31** waits (`2,258 ms` off-CPU, **99.3%**) / **62** waits (`6,615 ms` off-CPU, **99.6%**) |
| `aws-crt:0.50.4` `httpGet-only` C `futex` (4w / 8w) | `JavaMonitorEnter(all=0, aws-crt=0)` | **36–44** waits (`111–185 ms` / `116–190 ms` wall, **96–97%** off-CPU) / **79–82** waits (`232–319 ms` / `240–328 ms` wall, **97%** off-CPU) |
| `aws-crt:0.50.4` `tlsCtx-only` C `futex` (4w / 8w) | `JavaMonitorEnter = 0` | **3–8** waits (`196–262 ms`) / **8–10** waits (`773–824 ms`) |
| `aws-crt:0.50.4` VT `tlsCtx-only` (explicit CA PEM) | `VirtualThreadPinned = 0`, `JavaMonitorEnter = 0` | **564** `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD` (`TlsContext.tlsContextNew` reading `/etc/ssl/certs/ca-certificates.crt` = 47 syscalls/ctx) |
| `conscrypt:2.10.0` `tls-handshake` (4w / 8w) | `JavaMonitorEnter = 4` / `3` (`ClientSessionContext`/`AbstractSessionContext$1`) | **7–20** waits (`451–594 ms`) / **11–13** waits (`1,230–1,334 ms`) |
| `conscrypt:2.10.0` `crypto-no-rng` (Run 3) | `JavaMonitorEnter = 0` | **2** `FUTEX_WAIT`s (Run 2 saw `0`) |

### Clean Runtime Passes & `:sbob:core` X-Ray Matrix

- **Clean runtime passes:** `pgjdbc 42.7.15`, `mariadb-java-client 4.0.0` (`sslMode=disable`), `h2 2.6.260` (TCP + embedded MVStore `ENOSPC`/`EIO`), `duckdb_jdbc 2.0.1.0` (`enable_external_access=false` 10/10 + `ENOSPC`/`EIO` 4/4), `r2dbc-postgresql:1.1.4.RELEASE` (`T2-1B`–`1D`), `aws-crt:0.50.4` (`T2-3B` 18/18 faults/RST/barriers clean, `liveCrt=0`), `conscrypt:2.10.0` (`T2-4B` VT runs 2–3 clean; `SSLSocket` faults/RST/barriers clean; `PlainSocketChannel` control 2/2 clean).

| JAR | Bundled Native Libs | Key Effects / `clinit` / Risk Flags / Gaps |
| --- | --- | --- |
| `duckdb_jdbc-2.0.1.0.jar` | **4** (`libduckdb_java.so_{linux_amd64,linux_arm64,macos_arm64,windows_amd64}`) | `FS_READ`, `FS_WRITE_MUTATE`, `NATIVE_LIB_LOAD`; `CLINIT_OS_SINK`, `NATIVE_OR_FFI_CODE`; `NATIVE_CODE_OPAQUE` |
| `aws-crt-0.50.4.jar` | **12** | `PROCESS_EXEC`, `FS_READ`, `FS_WRITE_MUTATE`, `NATIVE_LIB_LOAD`; `clinit=[PROCESS_EXEC, FS_WRITE_MUTATE, NATIVE_LIB_LOAD]`; `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR` (witness: `AWS_CRT_ARCH` + `PROCESS_EXEC`, zero net effects), `NATIVE_OR_FFI_CODE` |
| `conscrypt-openjdk-uber-2.10.0.jar` | **5** | `NET_BIND_LISTEN`, `NET_CONNECT_TCP`, `FS_READ`, `FS_WRITE_MUTATE`, `NATIVE_LIB_LOAD`; `clinit=[FS_WRITE_MUTATE, NATIVE_LIB_LOAD]`; `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `NATIVE_OR_FFI_CODE`; reported as `module:org.conscrypt version=null` |
| `netty-transport-native-epoll-4.2.17.Final-linux-x86_64.jar` | **1** | `effects=[]`, `clinit=[]`; `NATIVE_OR_FFI_CODE`, `NATIVE_CODE_OPAQUE` |
| `r2dbc-postgresql-1.1.4.RELEASE.jar` | `0` | `NET_DATAGRAM`, `FS_READ`; `ENV_AND_NET_EXFIL_PAIR` |
| `r2dbc-pool-1.0.3.RELEASE.jar` | `0` | `JVM_ATTACH_JMX`; `riskFlags=[]` |
| `lettuce-core-7.9.0.RELEASE.jar` | `0` | `NET_DATAGRAM`, `FS_READ`; `riskFlags=[]` |
| `mcp-core-2.2.1.jar` | `0` | `PROCESS_EXEC`, `NET_CONNECT_TCP`; `ENV_AND_NET_EXFIL_PAIR`; `gaps=[REFLECTION_OR_DYNAMIC_DISPATCH, UNRESOLVED_ENV_OR_SYSPROP]` |

---

## 3. Honest Severity & Blast-Radius Evaluation ("How bad are these bugs really?")

- **High (production FD, memory, or process exhaustion):**
  - **Lettuce `#4041` + `connectAsync().cancel(true)` dead-code leak (`7.9.0.RELEASE`):** Every timeout or cancellation pins a live `ESTABLISHED` TCP socket (plus server-side connection) until `client.shutdown()`. Worse, fixing only `getConnection()` without propagating cancel upstream in `initializeChannelAsync` leaves the `connectAsync().cancel(true)` leak intact.
  - **Conscrypt `SSLEngine` 3-layer pipe leak + missing `O_CLOEXEC` (`2.10.0`, `#891`/`#984`):** Allocates 2 pipe FDs per engine (even though memory-BIO engines do not need `AppData` emergency FDs), trapping both until deprecated `finalize()` whenever `networkBio` is unflushed or half-closed. *NUANCE:* JDK `ProcessBuilder` (`jspawnhelper`) strips FDs `> 2` before exec, so the missing `O_CLOEXEC` flag leaks only into direct `execve`/`posix_spawn` callers that bypass `jspawnhelper`.
  - **MCP `v2.2.1` `StdioMcpClientTransport.close()` orphan grandchild + 2 leaked pipe FDs:** Affects standard `npx`/`uvx` launcher wrapper patterns in long-lived AI agent hosts, accumulating both orphaned subprocesses and pipe FDs across reconnects.
- **Medium (availability, error-handling, or hidden performance traps):**
  - **MCP legacy `closeGracefully()` `SIGTERM` hang (`#635`/`#937`):** Blocks shutdown indefinitely when a child traps or ignores `SIGTERM`.
  - **MCP legacy `EPIPE` silent swallow:** Converts broken-pipe failures into `Mono.empty()` + dropped Reactor error while leaving the child process alive.
  - **`aws-crt:0.50.4` VT blocking CA-bundle read + native `futex`:** `564` blocking file syscalls (`47` per `ClientTlsContext`, JFR `0`) even when an explicit CA PEM is provided, plus `96–97%` off-CPU native `futex` waits invisible to JFR.
  - **`duckdb_jdbc:2.0.1.0` VT blocking + C++ `futex`:** `46–54` startup and `7` `.wal` blocking file syscalls on VT carriers plus `99.3%`–`99.6%` off-CPU C++ `futex` waits, all invisible to JFR.
- **Low / Operational Hygiene:**
  - **MCP legacy orphan grandchild:** Same grandchild defect as modern transport, but on the deprecated API path.
  - **MCP modern half-open `EPIPE`:** Surfaces `req1` properly; only `req2` waits until timeout instead of failing fast with `"The transport is closed"`.
  - **`aws-crt:0.50.4` cold `<clinit>` `ldd` spawn:** Avoidable with `-Daws.crt.libc=glibc`, and post-EOF `ldd` pipe FDs did not stay open despite missing `close()`/`waitFor()`.
  - **`r2dbc-postgresql:1.1.4.RELEASE` lazy `udp6` allocation:** Bounded at 1 `udp6` socket per event-loop thread thanks to `NameResolverProvider` deduplication in `reactor-netty-core:1.1.22`.

---

## 4. Empirical With vs. Without Mazewall Matrix

All zero-Mazewall reproducers (`ZeroMazewallReproTest.kt`, `LettuceZeroMazewallReproTest.kt`; `rg "io\.mazewall|TestProfiler"` = `0` matches) passed **2/2 consecutive `--rerun` runs** across `:test`, `:lettuceTest` (epoll), and `:lettuceNioTest` (nio) (10/10 tests each run, exit `0`, zero `publish*` tasks).

| Category | Reproducers & Exact Zero-Mazewall Outcome (2/2 Runs) | Assessment |
| --- | --- | --- |
| **Easy in pure Java + Linux `/proc` once you know where to look** | `repro1` MCP modern (`grandchildPid isAlive=true`, `/proc/self/fd 119→122→121`, `leakedPipesAfterClose=2`); `repro2` MCP legacy (`grandchildPid isAlive=true`, `leakedPipesAfterClose=0`); `repro3` MCP legacy `SIGTERM` (`closeGracefully().block(2s)` timed out, `aliveByPid=true`); `repro5` Lettuce `connect()` interrupt (both `epoll`/`nio`: `ESTABLISHED 0→1`, `leakedSocketOpen=true`, cleared on shutdown); `repro6` Lettuce `connectAsync().cancel(true)` (stalling server received `22` bytes, `cancelled=true`, `serverSockStillOpen=true`, `ESTABLISHED 0→1`); `repro7` Conscrypt `SSLEngine` (`/proc/self/fdinfo` `flags=04000`/`01`, unsent `networkBio` traps `2` pipes across both closes; drained `wrap()` frees both on full close and retains `2` on half-close) | Straightforward **after** discovery; Mazewall caught them systematically without target-specific probes (`forbidOrphanedSubprocesses`, `forbidFdLeaks`, `withBarrierControl`). |
| **Requires rigged/custom server without Mazewall** | `repro4` MCP legacy `EPIPE` required a rigged stdin-closing server (`/bin/sh -c 'exec 0<&-; exec sleep 60'`) to yield `sameAsMonoEmpty=true`, `droppedCount=1`, `serverAlive=true` | Mazewall injects `withFault(EPIPE)` against an **unmodified** server; the same applies to arbitrary mid-syscall faults and deterministic barrier races without sleeps or custom fault servers. |
| **Blind / impossible in pure Java or JFR** | `repro_jfrBlindSpot_duckdbAndAwsCrt` (JDK 25 JFR `threshold=0ms`): DuckDB VT (`VirtualThreadPinned=0`, `JavaMonitorEnter(org.duckdb)=0`, `FileRead/Write(.wal)=0`), DuckDB 4w write (`VirtualThreadPinned=0`, `JavaMonitorEnter(org.duckdb)=0`, `.wal=0`), `aws-crt` VT `ClientTlsContext` (`VirtualThreadPinned=0`, `JavaMonitorEnter(aws.crt)=0`, `FileRead(ca-certificates.crt)=0`), `aws-crt` 4w `httpGet` (`VirtualThreadPinned=0`, `JavaMonitorEnter=0`, `FileRead=0`) | Native C/C++ `futex` waits, `.wal` and `ca-certificates.crt` blocking file I/O, and cold `<clinit>` `execve("ldd")` are completely invisible to JFR/pure JUnit (requiring `PATH`-poisoning a fake `ldd` or external `strace` without Mazewall). |

---

## 5. Mazewall Follow-Up Observations from Tier 2

Three actionable items are filed in the hot backlog:

1. **`[MEDIUM]`** [`issue-20261231-094330-111-testprofiler-forbiddatagramsockets-true-ignores-socket-b.md`](../backlog/issue-20261231-094330-111-testprofiler-forbiddatagramsockets-true-ignores-socket-b.md) — `forbidDatagramSockets(true)` checks only `CONNECT`/`SENDTO`/`SENDMSG`/`SENDMMSG` (`IoBoundaryEffectRules.kt:79-85`), letting idle Netty `udp6` `DnsNameResolver` sockets slip past.
2. **`[LOW]`** [`issue-20261231-094335-777-sbob-core-xrayartifactanalyzer-flags-env-and-net-exfil-p.md`](../backlog/issue-20261231-094335-777-sbob-core-xrayartifactanalyzer-flags-env-and-net-exfil-p.md) — `XrayArtifactAnalyzer.kt:466-477` emits `ENV_AND_NET_EXFIL_PAIR` on `env + PROCESS_EXEC` with zero network effects (also notes `conscrypt-openjdk-uber` resolving as `module:org.conscrypt version=null`).
3. **`[LOW]`** [`issue-20261231-094342-112-testprofiler-forbid-native-library-load-fails-closed-on.md`](../backlog/issue-20261231-094342-112-testprofiler-forbid-native-library-load-fails-closed-on.md) — `FORBID_NATIVE_LIBRARY_LOAD` fails closed on JDK `bin/../lib/libdl.so.2` RPATH segments (`IoBoundaryEffectRules.kt:573-582`).

Other non-issue observations (kernel/OS mechanics or harness notes):
- **Async Netty stack matchers:** `connectFromStack` / `socketWriteFromStack` miss caller packages on Netty epoll threads (use port-based `connectToPort` / `socketWriteToPort`).
- **Linux 15-char `comm` truncation on non-stack-aware matchers:** arrival `threadName` shows `reactor-tcp-epo` / `lettuce-epollEv` / `lettuce-nioEven` on port-based matchers (vs full JVM thread name when stack capture runs).
- **Parent `SECCOMP_FILTER_FLAG_NEW_LISTENER` inheritance (`EBUSY`):** spawning a child JVM that calls `TestProfiler` from inside an already-profiled parent fails with `EBUSY (16)` (kernel constraint; run cold probes in child JVMs before parent installs seccomp).
- **Incidental non-fatal CI log on PR `#1035` (`52934883095`):** `NativeArenaSuiteLeakListener detected 1 live descendant process(es): pid=22767` during `:testing:freshJvmTest` (job passed).

---

## 6. Tier 3 Next-Batch OSS Test Plan

All 15 candidates across 6 families were checked against the live Maven Central mirror (`maven-central.storage-download.googleapis.com/maven2`) and GitHub releases/issues/HEAD source as of `2026-12-31`.

### Ranked Top 8 Targets

| # | Maven Coordinate & Release Date | JDK 25 / Linux `x86_64` & Classpath Partition | `TestProfiler` + `:sbob:core` X-Ray Recipe | Verified Open Upstream Issues / HEAD Hits | Effort / Signal |
| --- | --- | --- | --- | --- | --- |
| **1** | `dev.langchain4j:langchain4j-mcp:1.26.0-beta36` (`2026-12-30`; pulls `langchain4j:1.26.0`, `jackson-annotations:2.23`, `langchain4j-http-client-jdk:1.26.0`) | Default `test` (JDK `java.net.http`, zero Netty conflict; align Jackson 2.x with `mcp-json-jackson2`) | `inspectDescendantProcesses(true)` + `forbidOrphanedSubprocesses(true)` + `forbidLeakedExecFds(true)` + `forbidFdLeaks(true)` + `orphanWindow(200ms)` + `withFault(EPIPE)` (`SIGTERM`-trapping + grandchild wrapper). **X-Ray:** `JVM_EFFECT_PROCESS_EXEC` + `ENV_AND_NET_EXFIL_PAIR` | **HEAD `StdioMcpTransport.java:173-175`:** calls only `processToStop.destroy()` (no `waitFor`, `destroyForcibly()`, or `descendants()` teardown). Open `#7943` (expired session timeout), `#3322` (init timeout) | **Low** / **Very High** |
| **2** | `com.zaxxer:HikariCP:7.1.0` (`2026-06-14`; `slf4j-api` only) | Default `test` (VT-friendly `ReentrantLock`, zero conflicts; reuses `MockDbServersMain` + `pgjdbc`/`h2`/`mariadb`) | `forbidConcurrentFdSharing(true)` racing double `close()`; `withBarrierControl(connectFromStack)` during `HikariDataSource.close()` + `forbidFdLeaks`/`forbidOrphanedAsyncIo`; `withFault(EPIPE/ECONNRESET/ETIMEDOUT)` on `aliveBypassWindowMs` & non-`08xxx` SQLState; `assertContentionBudget(workers=8)` on `ConcurrentBag` | 4 open 7.x bugs: `#2441` (concurrent `ProxyConnection.close()` double-return), `#2423` (interrupted `close()` leaks pool threads + late PG socket), `#2440` (`PoolEntry.connection` shutdown race), `#2453` (`close()` during lazy start leaks pool) | **Low** / **Very High** |
| **3** | `org.springframework.data:spring-data-redis:4.2.1` (`2026-12-18`; targets `lettuce:7.8.0.RELEASE`, `netty:4.2.17.Final`, Spring 7.x) | **Isolated `lettuceTest`** (Netty 4.2 conflicts with `r2dbc-postgresql` Netty 4.1 in default `test`). Declare optional `reactor-core`, `commons-pool2` + existing `lettuce-core:7.9.0.RELEASE` & `MockRedisServerMain` | `withBarrierControl(connectFromStack)` cancelling `Mono` mid-acquire + `forbidFdLeaks`/`forbidOrphanedAsyncIo`; `withFault(ECONNRESET/ETIMEDOUT)` on `UNSUBSCRIBE` write then retry `ReactiveSubscription.cancel()`; `assertNonBlockingThreads(includeUnboundMatchingThreads=true)` | `#3371` OPEN (`AsyncConnect` closes late conn without releasing to pool), `#3517` OPEN (retry `cancel()` skips `UNSUBSCRIBE`), `#3482` OPEN (`JedisConnectionFactory.start()` pool leak). *(`#3485` closed/not-planned → `redis/lettuce#4041`)* | **Low** / **Very High** |
| **4** | `com.clickhouse:clickhouse-jdbc:0.11.3` (`2026-12-01`; unshaded pulls `httpclient5:5.6.4`, `zstd-jni:1.5.7-23:cloud`, `guava:33.7.2-jre`, `asm:9.7`; also `:all` 13.4 MB fat JAR) | Default `test` (`--enable-native-access=ALL-UNNAMED` covers `zstd-jni`; align `guava` to `-jre`; isolate if testing `httpclient5:5.7`). Plain HTTP/1.1 mock (~50 LOC) | `withBarrierControl` / slow HTTP mock + `setQueryTimeout(1)` (`async=true`/`false`) + `forbidFdLeaks`/`forbidOrphanedAsyncIo` + `withFault(ECONNRESET/EPIPE)`. **X-Ray A/B:** unshaded vs `:all` fat JAR (`SHADED_OR_UNATTRIBUTED_BLOCKED` + embedded `.so`s) | `#3540` OPEN (`jdbc-v2` `async=true`: `setQueryTimeout` leaks pooled HTTP conn), `#3570` OPEN (`async=false`: `isValid`/`ping` hang), `#2976` OPEN (R2DBC cancel leaks HTTP conns), `#3092` OPEN (`socket_keepalive` broken in shaded JAR) | **Low** / **Very High** |
| **5** | `io.grpc:grpc-netty-shaded:1.86.0` (`2026-11-24`; relocates Netty 4.2 under `io.grpc.netty.shaded.*`) | Default `test` (zero Netty conflict; force `guava:33.7.2-jre` or isolate; `--enable-native-access=ALL-UNNAMED` covers JDK 25 `loadLibrary`). In-process loopback `NettyServerBuilder` | **X-Ray:** `CLINIT_OS_SINK` + `NATIVE_OR_FFI_CODE` + shaded `epoll`/`tcnative` `.so`s. **Runtime:** `withBarrierControl(connectFromStack/socketWriteFromStack)` cancelling `BlockingClientCall`/`ClientCall` + `forbidFdLeaks`/`forbidOrphanedAsyncIo` + `withFault(ECONNRESET/EPIPE)`; `assertNonBlockingThreads` (`grpc-(nio|default)-worker-*`) | `#13199` OPEN (`NettyChannelBuilder.<clinit>` eagerly loads native epoll `.so`), `#12355` OPEN (`BlockingClientCall.cancel` leaks pending reads), `#13034` OPEN (`RetriableStream` leaked on `cancel()`/`start()` race), `#12612` OPEN (JDK 25 `loadLibrary` warning) | **Low** / **Very High** |
| **6** | `org.apache.lucene:lucene-core:10.6.1` (`2026-12-08`; 0 transitive deps) | Default `test` (local temp dir only; `--enable-native-access` covers Panama `madvise` FFM downcalls) | `withFault(ENOSPC/EIO)` on `fileWriteFromStack` (`NIOFSDirectory` `IndexWriter.commit`/`ConcurrentMergeScheduler`) + `forbidFdLeaks`/`forbidOrphanedAsyncIo`; confirm `MMapDirectory` trips `UNOBSERVABLE_FILE_BACKED_MMAP` under default `allowFileBackedMmap(false)`. **X-Ray:** multi-release `JVM_EFFECT_FFI_DOWNCALL` | `#17181` OPEN (open FDs spiking `>4,000` in `TestMixedDocValuesUpdates`), `#15068` OPEN (`MMapDirectory` retaining 1000s of maps), `#15262` OPEN (retained FDs after index deletion). *(`#14334` closed.)* | **Low** / **High** |
| **7** | `com.squareup.okhttp3:okhttp:5.5.1` (`2026-10-22`; `okio:3.18.1`, `kotlin-stdlib:2.1.21`) | Default `test` (5.x uses `ReentrantLock`, zero Netty conflict; Gradle aligns `kotlin-stdlib` to `2.4.21`; reuses `MockHttpTlsServerMain`) | `withBarrierControl` on `fileWriteFromStack`/`socketWriteFromStack` interrupting mid-body disk `Cache` read + `withFault(ENOSPC/EIO)` + `forbidFdLeaks`; `withBarrierControl(connectFromStack)` cancelling `RealCall.cancel()`; `TaskRunner` recovery under `withFault(EAGAIN)` | `#9856` OPEN (5.x regression: interrupting mid-body commits truncated response to `Cache`), `#9908` OPEN (`TaskRunner` stops creating threads after thread exhaustion), `#9904` OPEN (HTTP/2 window race with 2 writers) | **Low** / **High** |
| **8** | `org.apache.kafka:kafka-clients:4.4.0` (`2026-10-14`; JNI deps: `zstd-jni:1.5.7-17`, `lz4-java:1.11.2`, `snappy-java:1.1.10.7`) | Default `test` (`--enable-native-access=ALL-UNNAMED` covers all 3 JNI codecs; zero Netty conflict; needs ~150–200 LOC minimal binary TCP mock for `ApiVersions`/`Metadata`/`Produce`) | `withBarrierControl(socketWriteFromStack)` / `withFault(ECONNRESET/ETIMEDOUT/EPIPE)` + `KafkaProducer.close(Duration.ofMillis(200))` + `forbidFdLeaks`/`forbidOrphanedAsyncIo`; `assertNonBlockingThreads` with `zstd-jni`/`snappy-java`. **X-Ray:** 3 default runtime JNI `.so` archives | Jira-backed; open PRs `#23926` (`KAFKA-9998`: bound I/O join in `close(timeout)`), `#24688` (`KAFKA-21603`: `Sender` busy-poll), `#23857` (`KAFKA-21132`: bound TX abort in `close()`) | **Medium–High** / **Very High** |

### #9 Bonus & Remaining 6 Evaluated Candidates

| Coordinate & Release Date | Disposition & Verified Notes |
| --- | --- |
| `org.apache.httpcomponents.client5:httpclient5:5.7` (`2026-12-16`; `httpcore5`, `httpcore5-h2`) | **Best #9 bonus (Low effort / High signal):** reuses `MockHttpTlsServerMain`. Open `#3358` (`responseTimeout` ignored on idle HTTP/2 conn) and `#3313` (async connect skips next address after TLS failure); tests `CloseableHttpAsyncClient` `IOReactor` under `assertNonBlockingThreads` + `withBarrierControl(connectFromStack)`. Aligns over `clickhouse-jdbc:0.11.3`'s `5.6.4` if co-located. |
| `com.mysql:mysql-connector-j:26.10.0` (`2026-10-20`; `protobuf-java:4.36.1`) | Strong open `#144` (`NativeProtocol.sendCommand` NPE masking `CommunicationsException` during HikariCP `isValid()`) and `#138` (connect timeout gap), but Medium–High mock effort (MySQL auth/`COM_PING` wire protocol). |
| `org.xerial:sqlite-jdbc:3.55.0.0` (`2026-12-09`) | Already dogfooded for VT blocking; untapped Tier 3 angle: `withFault(ENOSPC/EIO)` + `forbidFdLeaks`, `#1530` (`SQLITE_BUSY` autoCommit desync), `#1136` (Loom), and X-Ray native-lib audit (Low-effort bonus). |
| `org.rocksdb:rocksdbjni:11.14.0` (`2026-12-03`; use `:linux64` 33 MB vs default 96 MB) | Already dogfooded for `LRUCache` vs `HyperClockCache` `futex`; untapped Tier 3 angle: `withFault(ENOSPC/EIO)` + `forbidFdLeaks` and X-Ray native-lib audit (Low-effort bonus). |
| `org.apache.commons:commons-exec:1.6.0` (`2025-12-02`) | Confirmed in HEAD (`ExecuteWatchdog.java:319`) to call only `Process.destroy()` (same SIGTERM-ignore + grandchild orphan defect as `langchain4j-mcp`); lower ecosystem priority than `langchain4j-mcp`. |
| `org.zeroturnaround:zt-exec:1.13.0` (`2026-07-10`) | Confirmed in HEAD (`DestroyProcessStopper`) to call only `Process.destroy()`, plus `#60` (`StreamPumper`); lower priority than `langchain4j-mcp`. |
| `io.netty:netty-tcnative-boringssl-static:2.0.87.Final` (`2026-12-07`; `:linux-x86_64` 1.6 MB) | Low incremental runtime novelty after Tier 2 `aws-crt` & `conscrypt`, but zero-effort bonus in `lettuceTest` (Netty 4.2 + `SslProvider.OPENSSL`). Open `#934` confirmed live in `2.0.87.Final` POM (default artifact still pulls all 5 OS classifiers duplicated). |

### Harness Classpath Partitioning (`build/scratch/oss-hunt/harness/build.gradle.kts`)

- **Default `test` sourceSet (Netty 4.1 via `r2dbc-postgresql`):** `langchain4j-mcp:1.26.0-beta36`, `HikariCP:7.1.0`, `clickhouse-jdbc:0.11.3`, `grpc-netty-shaded:1.86.0` (force `guava:33.7.2-jre`), `lucene-core:10.6.1`, `okhttp:5.5.1`, `kafka-clients:4.4.0` (+ optional `httpclient5:5.7` aligned over ClickHouse's `5.6.4`).
- **Isolated `lettuceTest` sourceSet (Netty `4.2.17.Final` + `lettuce-core:7.9.0.RELEASE`):** `spring-data-redis:4.2.1` + `reactor-core` + `commons-pool2` (+ optional `netty-tcnative-boringssl-static:2.0.87.Final:linux-x86_64` with transitive platform classifiers excluded).
