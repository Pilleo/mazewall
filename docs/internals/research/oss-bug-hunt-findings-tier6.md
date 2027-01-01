# OSS Bug-Hunt Findings (Tier 6: RocksDB JNI, Vert.x 5, Testcontainers, Arrow, Netty `io_uring`, Native Libs & `:sbob:core` X-Ray)

Status: research note (`last_verified: 2027-01-01`).

This note records live-reproduced Tier 6 findings across six native/runtime-heavy JVM ecosystems using the graduated `dev.mazewall:kernelhound` API (zero `@OptIn(MazewallExperimental::class)`) and `dev.mazewall:sbob-core` (`DependencyXrayScanner` at `-Xmx512m`), paired with `2/2` zero-Mazewall reproductions and read-only upstream issue checks. Earlier tiers live in [`oss-bug-hunt-findings-tier1-tier2.md`](oss-bug-hunt-findings-tier1-tier2.md), [`oss-bug-hunt-findings-tier3.md`](oss-bug-hunt-findings-tier3.md), [`oss-bug-hunt-findings-tier4.md`](oss-bug-hunt-findings-tier4.md), and [`oss-bug-hunt-findings-tier5.md`](oss-bug-hunt-findings-tier5.md); target-class recipes and observability ceilings remain in [`testing-profiler-target-strategy.md`](testing-profiler-target-strategy.md).

## 1. Scope, Environment & Methodology

- **Host environment:** Linux `6.18.65 x86_64` (`#1-DevBox SMP PREEMPT_DYNAMIC @1795419406`), OpenJDK `25.0.5.1` (`25.0.5.1+2-1-24.04.1-Ubuntu`), Ubuntu glibc `2.39`, `nproc=4`. No `CONFIG_SECURITY_LANDLOCK` (`ENOSYS`, tests pass `-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true`), no Yama (`EINVAL`), and **`io_uring_setup(2)` is live** (Netty `IoUring.isAvailable() == true`, 20/20 probed features enabled).
- **Zero-publish composite harness:** Standalone Gradle harness under gitignored `build/scratch/oss-hunt/harness/`, substituting `dev.mazewall:kernelhound` → `:kernelhound` and `dev.mazewall:sbob-core` → `:sbob:core` via `includeBuild("/home/antigravity/Pilleo/mazewall")`; resolves **62** pure Tier 6 runtime JARs (`tier6DepsOnly`, excluding Mazewall/`kernelhound`/`sbob`/JUnit) via `GoogleMavenCentralMirror`. `mavenLocal()` is absent and zero `publish*` tasks were executed.
- **Zero-opt-in API proof:** `compileTier6TestKotlin` removed the global `-opt-in=...MazewallExperimental` flag and compiled all 8 Tier 6 `.kt` files (7 Mazewall-using test files + `Tier6ZeroMazewallReproTest.kt`) with **zero** `@OptIn(MazewallExperimental::class)` annotations across graduated `KernelHound` / `ScopedProfiler` APIs and `DependencyXrayScanner`.
- **Key resolved runtime artifacts** (`build/scratch/oss-hunt/harness/build/tier6-runtime-jars.txt`, 62 JARs; `org.lz4:lz4-java` did not appear transitively so only `at.yawk.lz4:lz4-java:1.17.1` resolved):
  - Wave 6A: `org.rocksdb:rocksdbjni:11.14.0` (`96.52 MB`), `io.vertx:vertx-core:5.2.5` (`2.00 MB`), `io.vertx:vertx-web-client:5.2.5` (`0.10 MB`).
  - Wave 6B: `org.testcontainers:testcontainers:2.0.5` (`16.97 MB`), `com.github.docker-java:docker-java-transport-httpclient5:3.7.1` (`0.02 MB`), `docker-java-transport-zerodep:3.7.1` (`2.20 MB`), `org.apache.httpcomponents.client5:httpclient5:5.5.1` (`0.91 MB`), `org.apache.arrow:arrow-vector:20.0.0` (`1.55 MB`), `arrow-compression:20.0.0` (`0.02 MB`), `arrow-memory-netty:20.0.0` (`0.01 MB`), `arrow-memory-netty-buffer-patch:20.0.0` (`0.03 MB`), `com.github.luben:zstd-jni:1.5.7-26` (`6.21 MB`).
  - Wave 6C: `io.netty:netty-transport-native-io_uring:4.2.22.Final` + `linux-x86_64` (`0.04 MB`), `netty-transport-native-epoll:4.2.22.Final` + `linux-x86_64` (`0.04 MB`), `netty-common:4.2.22.Final` (`0.88 MB`), `net.java.dev.jna:jna:5.19.1` (`1.86 MB`), `at.yawk.lz4:lz4-java:1.17.1` (`0.98 MB`), `com.aayushatharva.brotli4j:brotli4j:1.24.0` (`0.05 MB`), `native-linux-x86_64:1.24.0` (`0.42 MB`).
  - Test-only (excluded from the 62 runtime JARs): `org.junit:junit-bom:6.1.3`, `org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0`, `dev.mazewall:kernelhound`, `dev.mazewall:sbob-core`.
- **Test flag & guard notes:** `tier6Wave6bTest` passes `-Dio.netty.noUnsafe=false` solely to bypass the JDK 25 Arrow `20.0.0` + Netty `4.2.22.Final` crash reproduced cleanly without that flag in `Tier6ZeroMazewallReproTest`. After an initial draft `T6-3B` run fell through to `unix:///var/run/docker.sock` (because Testcontainers ignores `-Ddocker.host`), all `Run 1` / `Run 2` probes below guard strictly on the loopback mock URI and never touch `/var/run/docker.sock`.
- **Upstream citations & external filing:** All upstream checks used read-only `/opt/antigravity/bin/gh` queries; bytecode/archive mechanics cite `javap` / `jar tf` against cached Maven Central JARs (no pinned upstream `file:line` claims). **Zero external GitHub issues, comments, or PRs were filed.**
- **Evidence provenance (separate XML dirs, zero overwrites; Run 2 intact on disk under `build/scratch/oss-hunt/harness/build/test-results/`, showing file completion mtimes):**
  - `tier6Wave6aTest/` (`6/6` pass, mtime `2027-01-01T00:15:21Z`): `Tier6RocksDbHuntTest.xml` (`4/4`), `Tier6VertxHuntTest.xml` (`2/2`).
  - `tier6Wave6bTest/` (`5/5` pass, mtime `2027-01-01T00:15:51Z`): `Tier6ArrowHuntTest.xml` (`3/3`), `Tier6TestcontainersHuntTest.xml` (`2/2`).
  - `tier6Wave6cTest/` (`5/5` pass, mtime `2027-01-01T00:16:19Z`): `Tier6NativeLibsHuntTest.xml` (`3/3`), `Tier6NettyIoUringHuntTest.xml` (`2/2`).
  - `tier6XrayTest/` (`1/1` pass, mtime `2027-01-01T00:17:12Z`): `Tier6XrayHuntTest.xml`.
  - `tier6ZeroMazewallTest/` (`6/6` pass, mtime `2027-01-01T00:17:44Z`): `Tier6ZeroMazewallReproTest.xml`.

---

## 2. Live Wave 6A / 6B / 6C Probe Results (`2/2` Verified)

All probes below ran twice (`Run 1` and `Run 2`, `--rerun`) on `master` `865cae16`. Where `Run 1` and `Run 2` match verbatim, a single value is shown.

| Probe | Target & Mechanism | Status | Exact Live Output (Run 1 / Run 2) & Primitive | `javap` / Upstream Audit (read-only) |
| --- | --- | --- | --- | --- |
| **T6-1A** | RocksDB `11.14.0` cold load & mmap footprint | **MEASURED (2/2)** | `totalViolations=1736` (`forbidNativeLibraryLoad=9`, `unobservableFileBackedMmap=1`, `forbidDiskWrite=1726`), `libMapsCount=5`, `defaultDbFileMaps=0`, `mmapDbFileMaps=1`. Extracts `/tmp/librocksdbjni*.so`; `setAllowMmapReads(true)` maps `000009.sst` (`r--s`) and triggers `UNOBSERVABLE_FILE_BACKED_MMAP` on `000001.dbtmp`. | Expected / Hygiene (default `RocksDB.open` creates `0` DB file mmaps). |
| **T6-1B** | RocksDB `11.14.0` JNI blocking I/O on VT & FJP carriers | **REPRO (2/2)** | `VT=7`, `FJP=7` (`BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD`): `fallocate`/`write` on `.log` plus **`openat`/`read(/sys/devices/system/cpu/online)` inside `RocksDB.flush()`** on `ForkJoinPool-1-worker-4` and `ForkJoinPool-rocksdb-worker-1`. | **UNFILED / NEW** (`facebook/rocksdb`: 0 hits for `sys/devices/system/cpu/online`). |
| **T6-1C** | RocksDB `11.14.0` native C++ `futex` vs JFR monitors (4 workers) | **MEASURED (2/2)** | `sync=false, iters=200`: R1 `kernelFutexWaits=1190`, `wallMs=368.5`, `cpuMs=73.7`, `estOffCpuMs=294.8`, `jfrMonitorEnters=1(rocksdb=0)`, `jfrMonitorWaits=0` (`0.012ms`); R2 `kernelFutexWaits=1221`, `wallMs=360.5`, `cpuMs=68.6`, `estOffCpuMs=291.9`, `jfrMonitorEnters=1(rocksdb=0)`, `jfrMonitorWaits=0` (`2.605ms`). `sync=true, iters=25`: R1 `futex=119`, `wall=595.4ms`, `cpu=15.9ms`, `jfr=0/0`; R2 `futex=162`, `wall=651.2ms`, `cpu=16.9ms`, `jfr=0/1` (`1.878ms`). | Expected native C++ lock behavior; **invisible** to JFR Java monitor events (`rocksdb=0` across all 4 runs). |
| **T6-1D** | RocksDB `11.14.0` `ENOSPC` fault & close hygiene | **REPRO (2/2)** | `seedCommitted=true`, `injected=3` (`fallocate`/`write` on `000008.log`, `write` on `LOG`); sticky `IOError: ... No space left on device` on `put`, `flush`, and post-fault `put`. Read-only reopen `OK`, `preservedSeeds=5/5`, `boomPresent=false`, `fdsBefore=0 -> fdsDuring=7 -> fdsAfterClose=0`, `boundaryViolations=0`. | **UNFILED / NEW** (`facebook/rocksdb`: 0 hits for `ENOSPC sticky`; RocksDB C++ pthreads are unattached so `Thread.getAllStackTraces()` sees `0`). |
| **T6-2A** | Vert.x `5.2.5` event-loop purity & `VIRTUAL_THREAD` model | **REPRO (2/2)** | `cleanGetViolations=0`, `asyncFsViolations=0`, `blockingFsViolations=3` (`BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD` on `vert.x-eventloop-thread-1`: `newfstatat` in `FileResolverImpl.resolveFile2`, `openat`, `pread64`); `vtVerticleThread='vert.x-virtual-thread-0'(isVirtual=true)`, `vtViolations=3` (`openat`, `read` ×2 on `ForkJoinPool-1-worker-*`). | Expected / Hygiene (async `WebClient` and `readFile` stay clean; sync FS and blocking VT calls caught). |
| **T6-2B** | Vert.x `5.2.5` `WebClient` cancel / drop / `ECONNRESET` / close | **REPRO (2/2)** | `scopedEffects=2`, `scopedTcpBytes=145`, `cancelOutcome=[ERR:TimeoutException:null; explicitReset=OK]` (logs `SEVERE: Stream reset: 0` ×2 and `SEVERE: Connection reset`), `dropOutcome=[ERR:SocketException:Connection reset]`, `econnresetInjected=1`, `faultOutcome=[ERR:HttpClosedException:Connection was closed]`, `postFaultOk=[OK(200:ok-7)]`, `socketsBefore=4 -> socketsAfterClose=4`, `vertxThreads=0 -> 0`, `boundaryViolations=1({UNOBSERVABLE_FILE_BACKED_MMAP=1})` (nested `ScopedProfiler` `.jfr` chunk mmap). | **UNFILED / NEW** (`eclipse-vertx/vert.x`: no matching open issue for `"Stream reset: 0"` on `reset()` after partial response headers). |
| **T6-3A** | `docker-java` `3.7.1` `httpclient5` vs `zerodep` over `AF_UNIX` mock | **REPRO (2/2)** | Both: `pingCode=200`, `streamFirstChunk='{"event":"tick"}'`, `streamCloseErr=null`, `nbViolations=0`, `econnresetInjected=1` (`write(ECONNRESET)`), `faultOutcome=[UNEXPECTED_OK(200)]`, `recoverCode=200`. `httpclient5`: `FORBID_UNIX_DOMAIN_SOCKET=4` (`/var/run/nscd/socket` ×2 + `docker.sock` ×2). `zerodep`: `FORBID_UNIX_DOMAIN_SOCKET=2` (`docker.sock` ×2). | `jar tf` confirms `zerodep` shades `httpclient5`'s `DefaultHttpRequestRetryStrategy` (transparently retrying idempotent `GET /_ping`). **UNFILED / NEW** (`docker-java#2682` covers `POST` `NoHttpResponseException`). |
| **T6-3B** | Testcontainers `2.0.5` cold startup & `docker.host` sysprop | **REPRO (2/2)** | `defaultAutoSysPropApplicable=false`, `defaultAutoResolvedUri=unix:///var/run/docker.sock`, `ryukImage=testcontainers/ryuk:latest`, **`isApplicable=false`**, `transportUri=tcp://127.0.0.1:<port>`, `clientInfo='mock-tcp-docker/27.0.0'`, `probeError=null`, `totalViolations=8({FORBID_EXTERNAL_NETWORK=8})` (loopback mock only), `execs=0`, `unix=0`, `dns=0`, `0` disk writes / FD leaks. | `javap`: `EnvironmentAndSystemPropertyClientProviderStrategy` ignores `System.getProperties()` via `getEnvVarOrUserProperty`, while `DefaultDockerClientConfig` applies system property overrides — **UNFILED / NEW** (see `#3612`/`#4289`/`#7967`/`#8060` closed, `#5837` open). |
| **T6-4A** | Arrow `20.0.0` + `CommonsCompressionFactory` JNI (`-Dio.netty.noUnsafe=false`) | **MEASURED (2/2)** | `zstdRows=4000`, `lz4Rows=4000`, `coldViolations=9({FORBID_NATIVE_LIBRARY_LOAD=9})`, `maps=9` (`/tmp/libzstd-jni-1.5.7-26*.so (deleted)` + `/tmp/liblz4-java-*.so`), `vtViolations=28`, `fjpViolations=26` (`BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD`). | Expected / Hygiene (default JDK 25 crash without flag is tracked below in §5; **KNOWN** `apache/arrow-java#728`, `#123`). |
| **T6-4B** | Arrow `20.0.0` `ENOSPC` mid-`writeBatch` & allocator/FD check | **REPRO (2/2)** | `enospcInjected=1`, `writeErr=IOException:No space left on device`, `closeErr=null`, `allocatedAfterWrite=655360`, `allocatedAfterClose=0`, **`partialExists=true`, `partialBytes=474`**, `openFdsAfterClose=0`, `boundaryViolations=0`. | Clean off-heap/FD cleanup on `close()` in `finally`; truncated `474`-byte IPC file left on disk. |
| **T6-4C** | Arrow `20.0.0` Zstd/LZ4 JNI `futex` vs JFR (4 workers) | **MEASURED (2/2)** | `ZSTD`: R1 `futex=16`, `wall=70.4ms`, `cpu=33.6ms`, `offCpu=36.9ms`, `jfr=1/0 (3.436ms)`; R2 `futex=10`, `wall=57.3ms`, `cpu=28.6ms`, `offCpu=28.8ms`, `jfr=2/0 (1.381ms)`. `LZ4_FRAME`: R1 `futex=1`, `wall=30.9ms`, `cpu=17.6ms`, `offCpu=13.4ms`, `jfr=1/0 (0.001ms)`; R2 `futex=1`, `wall=29.4ms`, `cpu=18.6ms`, `offCpu=10.8ms`, `jfr=0/1 (0.367ms)`. | Expected JNI compression baseline. |
| **T6-5A** | Live Netty `4.2.22.Final` `io_uring` under `KernelHound` & `ScopedProfiler` | **PASS (2/2)** | `IoUring.isAvailable()=true` (20/20 probed features enabled), `Epoll.isAvailable()=true`. R1: `ioBoundaryViolations=34(ioUringBypass=30)`, `nbViolations=32(ioUringBypass=28)`, `scopedEffects=3(ioUringActivity=2, +1 TcpTransfer bytesDelta=11)`. R2: `ioBoundaryViolations=34(ioUringBypass=30)`, `nbViolations=33(ioUringBypass=29)`, `scopedEffects=2(ioUringActivity=2)` (`fd=144`, `fd=146`, `PRE_EXISTING_FD`). | Proves live fail-closed `UNOBSERVABLE_IO_URING_BYPASS` and `SbobEffect.IoUringActivity` detection on real Netty 4.2 `io_uring`. |
| **T6-5B** | Netty `4.2.22.Final` `IoUringIoHandler` vs `EpollIoHandler` lifecycle | **PASS (2/2)** | `io_uring` (`allowIoUring(true)`): `totalViolations=4({UNOBSERVABLE_FILE_BACKED_MMAP=4})` on `anon_inode:[io_uring]`, `newInterestingFdsAfterShutdown=0`, `0` `SOCK_DGRAM` probes. `epoll`: `totalViolations=0`, `newInterestingFdsAfterShutdown=0`, `0` `SOCK_DGRAM` probes. *(Native `.so` already loaded by `T6-5A` in same JVM.)* | Clean shutdown FD hygiene; `allowIoUring(true)` + default `allowFileBackedMmap(false)` interaction filed in §6. |
| **T6-6A** | JNA `5.19.1`, `lz4-java:1.17.1`, `brotli4j:1.24.0` cold loads & hygiene | **REPRO (2/2)** | **JNA:** `callbackCalls=3`, `totalViolations=140({FORBID_DISK_WRITE=138, UNOBSERVABLE_FILE_BACKED_MMAP=1, FD_LEAK_DETECTED=1})`, `jnaMaps=3`, `execTmpMaps=4` (1 `jna*.tmp (deleted)`, 1 `libbrotli.so`, 1 `liblz4-java-*.so`, 1 `/tmp/ffizIOvnm (deleted)` — `fd=144` leaked past scope close!), **`FORBID_NATIVE_LIBRARY_LOAD=0`**, `vtViolations=1` (`clock_nanosleep` for `libc.usleep(10_000)`). **LZ4:** `roundTripOk=true`, `totalViolations=58({FORBID_DISK_WRITE=54, FORBID_NATIVE_LIBRARY_LOAD=4})`, `lz4Maps=5`, `tempResidue=1`. **Brotli4j:** `available=true`, `loadViolations=93({FORBID_DISK_WRITE=90, FORBID_NATIVE_LIBRARY_LOAD=3})`, `maps=3`, `tempResidue=1`, `nbViolations=0`, R1 `futex=5` / R2 `futex=2`, `enospcInjected=2`, `closeErr=IOException:No space left on device`, `partialExists=true(0B)`, `openFdsAfterClose=0`, `enospcBoundaryViolations=0`. | Post-exit `/tmp` check clean after graceful exit, though `SIGKILL` would orphan `rocksdbjni`, `lz4-java`, and `brotli4j` extractions (no immediate unlink). **UNFILED / NEW** across `jna`, `lz4-java`, `Brotli4j` read-only searches (no matching issues). |

*Note on `T6-3A` `nscd` ordering:* `httpclient5` ran before `zerodep` in the same JVM, so glibc NSS caching may explain why only `httpclient5` triggered `/var/run/nscd/socket` (`×2`).

---

## 3. `:sbob:core` 62-JAR X-Ray Scan at `-Xmx512m` (`Tier6XrayHuntTest`)

`DependencyXrayScanner.scanJar(...)` scanned all **62** resolved Tier 6 runtime JARs under `-Xmx512m` with **0 failures** and **0 `PARTIAL_UNVERIFIED`** results (all 62 emitted `COMPLETE_WITH_STATIC_LIMITATIONS`):

- **Run 1:** `elapsedMs=45235`, `peakSampledHeapMB=387.5`, `endHeapMB=28.9`.
- **Run 2 (XML on disk):** `elapsedMs=45163`, `peakSampledHeapMB=387.2`, `endHeapMB=29.7`.
- **Identical aggregate counts (2/2):** `shadedOrJarId=4`, `nullVersion=4`, `nativeOrFfi=15`, `envAndNetExfil=4`, `envAndExec=4`, `envAndBoth=3`, `clinitOsSink=12`, `dynamicClassDefine=2`.
- **ENV-RISK JARs (5):** `jna-5.19.1.jar`, `netty-common-4.2.22.Final.jar`, `netty-resolver-dns-4.2.22.Final.jar`, `rocksdbjni-11.14.0.jar`, `testcontainers-2.0.5.jar`.

| JAR (size) | Run 1 / Run 2 Time | Run 1 / Run 2 `heapAfter` | `nativeLibs` | Notable Flags / Gaps |
| --- | --- | --- | --- | --- |
| `rocksdbjni-11.14.0.jar` (`96.52 MB`) | `3002ms` / `3113ms` | `46.8 MB` / `55.0 MB` | `15` | `CLINIT_OS_SINK`, `NATIVE_OR_FFI_CODE`, `ENV_AND_EXEC_PAIR`; `SHADED_OR_UNIDENTIFIED_ARTIFACT` |
| `testcontainers-2.0.5.jar` (`16.97 MB`) | `17136ms` / `16877ms` | `360.5 MB` / `387.2 MB` | `0` | `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `DYNAMIC_CLASS_DEFINE`, `ENV_AND_EXEC_PAIR`; `SHADED_OR_UNIDENTIFIED_ARTIFACT` |
| `vertx-core-5.2.5.jar` (`2.00 MB`) | `4695ms` / `4498ms` | `104.2 MB` / `137.7 MB` | `0` | `DYNAMIC_CLASS_DEFINE` |
| `arrow-vector-20.0.0.jar` (`1.55 MB`) | `3169ms` / `3232ms` | `142.5 MB` / `117.1 MB` | `0` | `REFLECTION_OR_DYNAMIC_DISPATCH` |
| `docker-java-transport-zerodep-3.7.1.jar` (`2.20 MB`) | `2116ms` / `2192ms` | `88.7 MB` / `102.7 MB` | `0` | `SHADED_OR_UNIDENTIFIED_ARTIFACT` (shades `httpclient5`) |
| `zstd-jni-1.5.7-26.jar` (`6.21 MB`) | `274ms` / `279ms` | `28.9 MB` / `29.7 MB` | `18` | `CLINIT_OS_SINK`, `NATIVE_OR_FFI_CODE` |
| `jna-5.19.1.jar` (`1.86 MB`) | `338ms` / `299ms` | `37.0 MB` / `43.0 MB` | `25` | `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `NATIVE_OR_FFI_CODE`, `ENV_AND_EXEC_PAIR` |
| `lz4-java-1.17.1.jar` (`0.98 MB`) | `226ms` / `179ms` | `36.9 MB` / `41.6 MB` | `9` | `CLINIT_OS_SINK`, `NATIVE_OR_FFI_CODE` |
| `brotli4j-1.24.0.jar` (`0.05 MB`) | `69ms` / `75ms` | `—` / `32.6 MB` | `0` | `CLINIT_OS_SINK`, `NATIVE_OR_FFI_CODE` |
| `native-linux-x86_64-1.24.0.jar` (`0.42 MB`) | `26ms` / `27ms` | `—` / `22.7 MB` | `1` | `NATIVE_OR_FFI_CODE` |
| `netty-transport-native-io_uring-4.2.22.Final-linux-x86_64.jar` (`0.04 MB`) | `13ms` / `13ms` | `—` / `22.7 MB` | `1` | `NATIVE_OR_FFI_CODE` |
| `netty-transport-native-epoll-4.2.22.Final-linux-x86_64.jar` (`0.04 MB`) | `12ms` / `12ms` | `—` / `22.7 MB` | `1` | `NATIVE_OR_FFI_CODE` |

PR `#1043`'s streaming archive scanner handled the `96.52 MB` `rocksdbjni-11.14.0.jar` in `3.0–3.1 s` with only `46.8–55.0 MB` post-scan heap; the largest heap spike was `testcontainers-2.0.5.jar` (`360.5–387.2 MB` of `512.0 MB`), still comfortably under the cap.

---

## 4. Honest Severity & Blast-Radius Evaluation

- **High:**
  - **Arrow `20.0.0` + Netty `4.2.22.Final` + JDK 25 default `RootAllocator` crash (`apache/arrow-java#728`, `#123`):** `PoolArena.<clinit>` sees `io.netty.noUnsafe=true` by default on Java 25+, returning `PooledDirectByteBuf` instead of `PooledUnsafeDirectByteBuf` and throwing `UnsupportedOperationException` in `PooledByteBufAllocatorL$InnerAllocator.newDirectBufferL`. Affects out-of-the-box JDK 25 Arrow adopters unless `-Dio.netty.noUnsafe=false` is set.
- **Medium:**
  - **Testcontainers `2.0.5` `EnvironmentAndSystemPropertyClientProviderStrategy` contradiction (`T6-3B`):** `isApplicable()` returns `false` while `DefaultDockerClientConfig` still resolves `DOCKER_HOST` system property overrides (`tcp://127.0.0.1:<port>`), and `auto` mode falls through to `unix:///var/run/docker.sock`.
  - **RocksDB `11.14.0` sticky `ENOSPC` `IOError` & hidden `flush()` `/sys/devices/system/cpu/online` read (`T6-1B`, `T6-1D`):** Prior committed keys survive read-only reopen (`5/5`), but subsequent `put`/`flush` fail persistently after `ENOSPC`, and `RocksDB.flush()` executes blocking disk I/O (`openat`/`read`) on VT/FJP carriers invisible to BlockHound/JFR (`1,190–1,221` kernel `futex` waits vs `0` RocksDB JFR monitor events).
  - **Mazewall `FORBID_NATIVE_LIBRARY_LOAD` misses non-`.so` extracted libraries (`T6-6A` JNA):** `SHARED_LIBRARY_BASENAME_REGEX` only matches `*.so` / `*.so.<digits>*`, so JNA's `dlopen()` of `~/.cache/JNA/temp/jna*.tmp` emits `0` `FORBID_NATIVE_LIBRARY_LOAD` violations (filed in §6).
- **Low / Operational Hygiene:**
  - **Arrow `20.0.0` `ENOSPC` partial file (`T6-4B`):** Leaves a `474`-byte truncated `.arrow` file on disk, though `RootAllocator` (`655360 -> 0`) and FDs (`0`) clean up cleanly on `close()`.
  - **Vert.x `5.2.5` `HttpClientRequest.reset()` after headers (`T6-2B`):** Logs `SEVERE: Stream reset: 0` twice + `SEVERE: Connection reset`, though pool sockets (`4 -> 4`) and threads (`0 -> 0`) clean up cleanly.
  - **`docker-java` `3.7.1` shaded `httpclient5` retry & `nscd` probe (`T6-3A`):** Both transports retry idempotent `GET /_ping` transparently on `write(ECONNRESET)`; `httpclient5` probed `/var/run/nscd/socket`.
  - **JNA `5.19.1` `/tmp/ffi* (deleted)` FD & non-unlinked `/tmp` extractions (`T6-6A`, `T6-1A`):** JNA keeps an `r-xp` `/tmp/ffi* (deleted)` closure FD open across scope close; `rocksdbjni`, `lz4-java`, and `brotli4j` keep extracted `.so` files in `/tmp` until graceful JVM exit (unlike `zstd-jni`).
  - **Clean passes:** Netty `4.2.22.Final` `EpollIoHandler` (`0` violations, `0` leaked FDs), `IoUringIoHandler` shutdown FD hygiene (`0` leaked FDs, `0` `SOCK_DGRAM` probes), Vert.x 5 async GET / async `readFile` (`0` violations), and `brotli4j` `ENOSPC` FD cleanup (`0` open FDs).

---

## 5. Zero-Mazewall Comparison (`Tier6ZeroMazewallReproTest`, `2/2`)

`Tier6ZeroMazewallReproTest` verified `0` Mazewall/`kernelhound`/`sbob` entries on `java.class.path` (`Class.forName("dev.mazewall.kernelhound.api.KernelHound")` fails). On-disk XML (`2027-01-01T00:17:43Z`, `6/6` pass):

| Test Method | Zero-Mazewall Output (Run 2 XML; Run 1 delta noted) | Class | Notes vs. Mazewall |
| --- | --- | --- | --- |
| `repro_arrow20_netty42_jdk25_defaultUnsafeCrash` | `hasUnsafe=false`, `cause=UnsupportedOperationException: sun.misc.Unsafe: unavailable (io.netty.noUnsafe=true by default on Java 25+)` | **Easy** | Reproduces out of the box without Mazewall. |
| `repro_testcontainers2_syspropMismatchWithoutDockerSock` | `lowerSysProp(applicable=false, uri=unix:///var/run/docker.sock)`, `upperSysProp(applicable=false, uri=tcp://127.0.0.1:23750)` | **Easy** | Reproduces directly via strategy APIs without Mazewall. |
| `repro_rocksdb11_jfrBlindSpotAndMmap` | R2 `wallMs=46.4`, `totalCpuMs=43.0`, `totalJfrMonitorEvents=3`, `rocksdbJfrEvents=0`, `sstMmaps=1` *(R1: `wall=38.8ms`, `cpu=32.7ms`, `jfr=5`, `rocksdb=0`)* | **Coarse / Invisible** | `/proc/self/maps` shows the `.sst` mmap, but native C++ `futex` wait counts (`1,190–1,221`) and `flush()` `/sys/devices/system/cpu/online` reads require kernel visibility. |
| `repro_jna5_lz4_brotli4j_nativeMappingsAndFfiFd` | `jnaExec=1`, `ffiExec=1`, `ffiOpenFds=1([/tmp/ffiUexltW (deleted)])`, `lz4OnDisk=1`, `brotliOnDisk=1` | **Coarse** | Steady-state mappings/FDs appear in `/proc`, but cold extraction writes and `ENOSPC` cleanup require kernel visibility. |
| `repro_netty42_ioUringLiveFd` | `echoed=zero-uring`, `activeIoUringFds=2` | **Invisible** | Live `io_uring_setup`/`io_uring_enter` bypass enforcement requires `KernelHound` / `ScopedProfiler`. |

*Not given standalone zero-Mazewall methods:* `docker-java` `/var/run/nscd/socket` + `write(ECONNRESET)` retry, RocksDB `ENOSPC` sticky error, Arrow `ENOSPC` `474`-byte partial file, and Vert.x 5 blocking carrier / `Stream reset: 0` (all **Coarse** or **Invisible without kernel visibility**).

---

## 6. Follow-Up Status & Newly Filed Backlog Issues

Two actionable Mazewall gaps surfaced by Tier 6 were originally filed as hot-backlog issues (no production code changes in PR 6; zero external upstream filings) and are now resolved and removed from `HEAD` on branch `fix/kernelhound-native-mmap-and-iouring`:

1. **[MEDIUM]** `issue-20270101-001932-524-kernelhound-forbid-native-library-load-misses-non-so-ext` *(resolved & deleted)* — `test_mmap` now traps all file-backed `fd >= 0` `mmap(2)` calls including `PROT_EXEC`, `FORBID_NATIVE_LIBRARY_LOAD` rejects executable file-backed `mmap(2)` outside `${java.home}/` (including `jna*.tmp`, `/tmp/ffi*`, and deleted/unlinked or `/memfd:*` mappings), and `BlindSpotRules.isReadOnlyRuntimeMapping` reuses `IoBoundaryEffectRules.isSharedLibraryPath` without `..` traversal.
2. **[LOW]** `issue-20270101-001934-995-kernelhound-allowiouring-true-still-reports-unobservable` *(resolved & deleted)* — `allowIoUring(true)` now exempts `anon_inode:[io_uring]` ring-buffer `mmap(2)` calls from `UNOBSERVABLE_FILE_BACKED_MMAP` across `IoBoundaryEvaluator` and `NonBlockingPurityEvaluator`, and `IoBoundaryEffectRules.isSharedWriteDiskMmap` skips `anon_inode:[io_uring]` so `forbidDiskWritesOnly(true)` does not emit false `FORBID_DISK_WRITE` violations.

Minor observations retained as research notes only (no backlog issue filed):
- Nesting `ScopedProfiler.capture` inside `KernelHound.assertIoBoundary(allowFileBackedMmap = false)` flags `ScopedProfiler`'s own `.jfr` chunk file mmap (`UNOBSERVABLE_FILE_BACKED_MMAP=1`, `T6-2B`).
- `T6-3A` `AF_UNIX` `/_ping` under `assertNonBlockingThreads` reported `nbViolations=0`; verified via `javap` as genuine JDK 25 Loom `SocketChannel` non-blocking behavior (`O_NONBLOCK=true`) and locked in by unit and fresh-JVM kernel regression tests (`NonBlockingPurityEvaluatorTest` and `TestProfilerJvmEffectParityKernelTest`).
- `KernelViolation.threadName` shows 15-char truncated `/proc/<tid>/comm` (`multiThreadIoEv`) on some `io_uring_enter` events vs. the full JVM name (`multiThreadIoEventLoopGroup-4-1`) on stack-matched events (`T6-5A`).
