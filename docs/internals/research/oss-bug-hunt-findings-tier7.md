# OSS Bug-Hunt Findings (Tier 7: Subprocess/PTY, SSHD, LMDB/MVStore, R2DBC, PDFBox/Tika/BoringSSL, Ktor/Jetty & `:sbob:core` X-Ray)

Status: research note (`last_verified: 2027-01-01`).

This note records live-reproduced `2/2` Tier 7 security-focused findings across six new JVM/native ecosystems using graduated zero-`@OptIn` `dev.mazewall:kernelhound` (on `master` `714c11ed`, containing merged PR [`#1051`](https://github.com/Pilleo/mazewall/pull/1051)) and `dev.mazewall:sbob-core` (`DependencyXrayScanner` at `-Xmx512m`), paired with `2/2` zero-Mazewall reproductions and read-only upstream audits. Earlier tiers live in [`oss-bug-hunt-findings-tier1-tier2.md`](oss-bug-hunt-findings-tier1-tier2.md), [`oss-bug-hunt-findings-tier3.md`](oss-bug-hunt-findings-tier3.md), [`oss-bug-hunt-findings-tier4.md`](oss-bug-hunt-findings-tier4.md), [`oss-bug-hunt-findings-tier5.md`](oss-bug-hunt-findings-tier5.md), and [`oss-bug-hunt-findings-tier6.md`](oss-bug-hunt-findings-tier6.md); the 5-oracle security-hunting guide lives in [`testing-profiler-target-strategy.md`](testing-profiler-target-strategy.md).

---

## 1. Executive Findings Triage (At a Glance)

*(Standard report format for Tier 7+ — real issues separated from clean controls below.)*

| # | Library & Version | Category | How Big (Severity & Blast Radius) | Known or New? | Related Upstream Issues | What Actually Breaks |
| --- | --- | --- | --- | --- | --- | --- |
| **1** | `commons-exec:1.6.0` | **Bug + Availability (DoS / CWE-404)** | **High** — hung worker threads (`10–60 s+`, scales with child lifetime) and **silent false success** on timed-out commands | **New / Unfiled on GitHub** *(uses Apache Jira `EXEC`; no matching GitHub PRs or indexed Jira issue found — verify Jira directly before filing)* | None found | `ExecuteWatchdog.timeoutOccured` calls `Process.destroy()` (`SIGTERM`) only (no `destroyForcibly()`, no process group): pipe-holding grandchildren stall teardown until exit, and `SIGTERM`-ignoring children return `execError=[NONE]` even though `watchdog.killedProcess() == true`. |
| **2** | `zt-exec:1.13.0` | **Bug + Availability (DoS / CWE-404)** | **High** — permanent background CPU/memory/PID leak after every timed-out shell or `SIGTERM`-ignoring job | **New / Unfiled** | None found in `zeroturnaround/zt-exec` | `timeout(800ms)` throws `TimeoutException` promptly (`1.14–1.25 s`), **but orphans both grandchildren and `SIGTERM`-ignoring children** (`ORPHANED_SUBPROCESS=2`). |
| **3** | `lmdbjava:0.10.0` | **Compatibility Bug + Performance (Blind Spot)** | **Medium-High** — **hard crash on default JDK 25** without 2 internal JVM flags; `97.2%` off-CPU native lock contention | **Known (Closed upstream; still broken in `0.10.0`)** | `lmdbjava#205`, `#259`, `#286`, `#324` (*1.0.0 Roadmap: FFM and API Changes*, all `CLOSED`) | Crashes on default JDK 25 without both `--add-opens=java.base/java.nio=ALL-UNNAMED` and `--add-exports=java.base/sun.nio.ch=ALL-UNNAMED`. Native `pthread_mutex` contention (`151–161` kernel `futex` waits, `97.2%` off-CPU) reports `jfrLmdbEvents=0`. |
| **4** | `sshd-core:2.21.0` (`sshd-common`) — NIO2 blocking | **Performance (Event-Loop Stall)** | **Medium** — blocks NIO2 I/O reactor threads under slow/NFS/loaded disk | **New / Unfiled** | None found in `apache/mina-sshd` | `RootedFileSystemProvider.newFileSystem` calls blocking `statx` (`Files.isDirectory`) directly on `sshd-SshServer-nio2-thread-*`. |
| **5** | `sshd-core:2.21.0` — `~/.ssh/config` read | **Security (Ambient Config Footgun / CWE-15)** | **Medium** — host `~/.ssh/config` (`ProxyJump`, `IdentityFile`, host rewrites) applies despite explicit key & verifier overrides | **Documented Default (NOT an unknown bug)** | `apache/mina-sshd#622`, `docs/internals.md` (`DefaultConfigFileHostEntryResolver`) | Default `SshClient` silently reads `~/.ssh/config` unless callers explicitly set `setHostConfigEntryResolver(HostConfigEntryResolver.EMPTY)`. |
| **6** | `sshd-core:2.21.0` — JDK 25 `Ed25519` | **Compatibility Bug** | **Low-Medium** — fails handshakes on Ed25519 keys on bare JDK 25 without optional EdDSA/BC JAR | **Related to Known (Closed)** | `apache/mina-sshd#852` (`CLOSED`, *without provider - Failed*) | Throws `SshException: no resolved signatures available` on JDK 25 unless an optional EdDSA provider is added. |
| **7** | `r2dbc-pool:1.0.3.RELEASE` + `r2dbc-postgresql:1.1.4.RELEASE` | **Bug (Possible FD Leak)** | **Medium (Unconfirmed)** — `1` socket FD remained open `200 ms` after `disposeLater().block(3s)` following mid-connect cancel | **Unfiled Candidate** *(needs standalone zero-Mazewall check to separate async close lag from a true leak)* | Related `OPEN`: `r2dbc-pool#233` (dirty tx return), `r2dbc-pool#239` (cancel during rollback never releases conn) | Mid-tx cancel rollback succeeded cleanly (`1:I`, no cross-tenant bleed) and `ECONNRESET` eviction was clean, but `1` socket FD lingered past disposal. |
| **8** | `pdfbox:3.0.8` | **Performance + Operational Hygiene** | **Low** — slow cold start + writes `~/.pdfbox.cache` (`15,126 B`) into `$HOME` (fails on read-only containers) | **Known / Expected Behavior** | Apache PDFBox font cache (`-Dpdfbox.fontcache`) | Rendering even a built-in Standard-14 `HELVETICA` PDF triggers `53,392` disk syscalls across `415` unique disk paths (`358` font/cache hits) unless font cache is redirected/customized. |

### Clean Controls & Passing Security Oracles (No Bugs Found)

- **`tika-core:4.3.0`** — Security-Oracle **PASS** (`trapHits=0`, XXE stripped by `commons-secure-xml:1.1.1` `FallbackIgnoreEntityResolver2`, entity bomb capped at `2,500` expansions).
- **`pty4j:0.14.0`** — **CLEAN** PTY process-group kill & `0` CWE-403 `LEAKED_NON_CLOEXEC_FD_AT_EXEC` leaks *(also proved PR `#1051` live on JNA `jna*.tmp` `mmap`)*.
- **`h2-mvstore:2.6.260`** — **CLEAN** safe durability panic-close on `ENOSPC`/`EIO` (`10/10` rows survived; related open `h2database#3421`, `#4142`).
- **`netty-tcnative-boringssl-static:2.0.87.Final`** — **CLEAN** TLS 1.3 Epoll + `ECONNRESET` recovery + release *(performance blind-spot note: `101–106` native `futex` waits vs `0` OpenSSL JFR events; also proved PR `#1051` `mmap`)*.
- **`jetty-client:12.1.16`** — **CLEAN** across abort, `ECONNRESET`, selector purity, and shutdown.
- **`ktor-client-cio-jvm:3.6.3`** — **CLEAN** across cancel, `ECONNRESET`, and close *(zero-Mazewall verified `added={}`; `1/3` flaky Mazewall `INSPECTION_TIMEOUT` linked to open [`issue-20261229-023930-174`](../backlog/issue-20261229-023930-174-testprofiler-rare-5-s-inspection-stall-in-vt-carrier-swi.md))*.

---

## 2. Scope, Environment & Methodology

- **Host environment:** Linux `6.18.65 x86_64`, OpenJDK `25.0.5.1` (`25.0.5.1+2-1-24.04.1-Ubuntu`), Ubuntu glibc `2.39`, `nproc=4`. No Landlock (`ENOSYS`; `-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true`), no Yama (`EINVAL`), `io_uring_setup(2)` live.
- **Zero-publish composite harness:** Gitignored `build/scratch/oss-hunt/harness/` substituting `dev.mazewall:kernelhound` → `:kernelhound` and `dev.mazewall:sbob-core` → `:sbob:core`; resolves **91** pure Tier 7 runtime JARs (`tier7DepsOnly`, excluding Mazewall/`kernelhound`/`sbob`/JUnit) via `GoogleMavenCentralMirror`. Zero `mavenLocal()`, zero `publish*`, zero external GitHub mutations.
- **Zero-`@OptIn` API proof:** `compileTier7TestKotlin` omits `-opt-in=...MazewallExperimental` and compiles all 8 Tier 7 `.kt` files with zero `@OptIn` annotations across graduated `KernelHound` APIs and `DependencyXrayScanner`.
- **Key resolved runtime artifacts** (`build/scratch/oss-hunt/harness/build/tier7-runtime-jars.txt`, 91 JARs):
  - Wave 7A: `org.jetbrains.pty4j:pty4j:0.14.0` (`2.68 MB`, pulls `net.java.dev.jna:jna:5.19.1`), `org.apache.commons:commons-exec:1.6.0` (`0.07 MB`), `org.zeroturnaround:zt-exec:1.13.0` (`0.06 MB`), `org.apache.sshd:sshd-core:2.21.0` (`0.93 MB`), `sshd-sftp:2.21.0` (`0.38 MB`), `sshd-common:2.21.0` (`0.93 MB`).
  - Wave 7B: `org.lmdbjava:lmdbjava:0.10.0` (`0.16 MB`, pulls `org.lmdbjava:native:0.9.38-2`, `com.github.jnr:jnr-ffi:2.3.7`, `jffi:1.4.7`), `com.h2database:h2-mvstore:2.6.260` (`0.36 MB`), `io.r2dbc:r2dbc-pool:1.0.3.RELEASE` (`0.05 MB`), `org.postgresql:r2dbc-postgresql:1.1.4.RELEASE` (`0.64 MB`, pulls `reactor-netty-core:1.1.22`, `reactor-core:3.5.20`, and Netty `4.1.112.Final`).
  - Wave 7C: `org.apache.pdfbox:pdfbox:3.0.8` (`1.97 MB`, `fontbox:3.0.8`, `pdfbox-io:3.0.8`), `org.apache.tika:tika-core:4.3.0` (`0.82 MB`, pulls `commons-secure-xml:1.1.1`), `io.netty:netty-tcnative-boringssl-static:2.0.87.Final` + `linux-x86_64` (`1.56 MB`), `io.ktor:ktor-client-cio-jvm:3.6.3` (`0.14 MB`, `kotlinx-coroutines-core-jvm:1.11.0`), `org.eclipse.jetty:jetty-client:12.1.16` (`0.36 MB`).
- **JDK 25 module flags:** Only `tier7Wave7bTest` and `tier7ZeroMazewallTest` require **both** `--add-opens=java.base/java.nio=ALL-UNNAMED` and `--add-exports=java.base/sun.nio.ch=ALL-UNNAMED` (for `lmdbjava:0.10.0`); Waves 7A, 7C, and X-Ray use only `--enable-native-access=ALL-UNNAMED`. `T7-5B` exercised Netty `4.1.112.Final` Epoll (pulled transitively by `r2dbc-postgresql`).
- **Upstream citations & external filing:** All upstream checks used read-only `/opt/antigravity/bin/gh`; internal mechanics cite `javap` / `jar tf` on cached Maven Central JARs. **Zero external issues, comments, or PRs were filed.**
- **Evidence provenance (separate XML dirs, Run 2 intact under `build/scratch/oss-hunt/harness/build/test-results/`, showing XML `timestamp`):**
  - `tier7Wave7aTest/`: `Tier7SshdHuntTest.xml` (`2/2`, `01:31:47Z`), `Tier7SubprocessPtyHuntTest.xml` (`2/2`, `01:31:57Z`).
  - `tier7Wave7bTest/`: `Tier7R2dbcHuntTest.xml` (`2/2`, `01:32:30Z`), `Tier7StorageHuntTest.xml` (`2/2`, `01:32:41Z`).
  - `tier7Wave7cTest/`: `Tier7AsyncHttpHuntTest.xml` (`2/2`, `01:32:53Z`), `Tier7ParsersAndTlsHuntTest.xml` (`2/2`, `01:33:05Z`).
  - `tier7XrayTest/`: `Tier7XrayHuntTest.xml` (`1/1`, `01:33:57Z`).
  - `tier7ZeroMazewallTest/`: `Tier7ZeroMazewallReproTest.xml` (`9/9`, `01:34:23Z`).

---

## 3. Live Wave 7A / 7B / 7C Probe Results (`2/2` Verified)

Where `Run 1` and `Run 2` match verbatim, a single value is shown.

| Probe | Target & Mechanism | Status | Exact Live Output (Run 1 / Run 2) | `javap` / Upstream Audit (read-only) |
| --- | --- | --- | --- | --- |
| **T7-1A** | `pty4j:0.14.0` + `jna:5.19.1` cold load, CWE-403, grandchild | **PASS (2/2)** | Cold: `totalViolations=174({FORBID_DISK_WRITE=141, FORBID_NATIVE_LIBRARY_LOAD=32, UNOBSERVABLE_FILE_BACKED_MMAP=1})`, `execTmpMaps=2` (`jna*.tmp (deleted)` + `libpty.so`). **PR #1051 live proof:** `FORBID_NATIVE_LIBRARY_LOAD` on `mmap` rejects `/home/antigravity/.cache/JNA/temp/jna8061642230025266402.tmp`. Grandchild (`trap '' HUP`): `gcAliveAfterDestroy=false`, `LEAKED_NON_CLOEXEC_FD_AT_EXEC=0`, `FD_LEAK_DETECTED=0`, `ORPHANED_SUBPROCESS=0`. | Clean PTY process-group kill & FD hygiene. *(Initial raw `ptmxPipeFdsAfter=2` came from lazy KernelHound daemon pipes; zero-Mazewall verified `3 -> 3`.)* |
| **T7-1B** | `commons-exec:1.6.0` & `zt-exec:1.13.0` (`800ms` watchdog vs `sleep 10`) | **REPRO (2/2)** | **`commons-exec` grandchild:** R1 `10488ms` / R2 `10479ms` (13.1× overshoot; separate exploratory `sleep 60` run: `60441ms`), `ExecuteException: 143`, `alive=false`. **`commons-exec` `trap '' TERM`:** R1 `10351ms` / R2 `10362ms` (separate exploratory `sleep 60` run: `60349ms`), `watchdog.killedProcess()=true`, **`execError=[NONE]`** (silent false success). **`zt-exec` grandchild:** R1 `1250ms` / R2 `1237ms`, `TimeoutException`, **`alive=true`**, **`ORPHANED_SUBPROCESS=2`**. **`zt-exec` `trap '' TERM`:** R1 `1141ms` / R2 `1146ms`, `TimeoutException`, **`alive=true`**, **`ORPHANED_SUBPROCESS=2`**. | `javap`: `ExecuteWatchdog.timeoutOccured` invokes `Process.destroy()` only (no `destroyForcibly()`, no process group). `commons-exec` uses Apache Jira `EXEC` (no matching GitHub PRs or indexed Jira hits; verify Jira before filing); `zt-exec`: **UNFILED / NEW** (no matching issues). |
| **T7-2A** | `sshd-core:2.21.0` + `sshd-sftp:2.21.0` cold init oracle (`EC secp256r1`) | **REPRO (2/2)** | `sftpUploaded=true`, `totalViolations=9({FORBID_DISK_IO=1, FORBID_EXTERNAL_NETWORK=8})` (loopback only), `sshOrDnsFileHits=1`: **reads `/home/antigravity/.ssh/config`** even with explicit `keyIdentityProvider` & `serverKeyVerifier`. `0` DNS, `0` `execve`. | **Documented Default (Security Footgun)** (`apache/mina-sshd#622`, `docs/internals.md` `DefaultConfigFileHostEntryResolver`; disable via `HostConfigEntryResolver.EMPTY`). JDK 25 `Ed25519` without provider fails with `SshException` (related closed `#852`). |
| **T7-2B** | `sshd-core:2.21.0` + `sshd-sftp:2.21.0` cancel, `ENOSPC`, NIO2 purity | **REPRO (2/2)** | `barrierArrivals=1`, `enospcInjected=1`, `SftpException:General failure`, `filesAfterEnospc=[]`, `sockets=4->3`, `sshdThreadsAfterStop=0`; R1 `boundaryViolations=2({FD_LEAK_DETECTED=2})` (unawaited `close(true)`) / R2 `0`. **`nio2BlockingViolations=1`**: `statx` on `sshd-SshServer[...]-nio2-thread-*` via `RootedFileSystemProvider.newFileSystem -> IoUtils.ensureDirectory -> Files.isDirectory`. | `javap` confirms blocking `statx` in `sshd-common:2.21.0`. **UNFILED / NEW** (`apache/mina-sshd`). |
| **T7-3A** | `lmdbjava:0.10.0` (`native:0.9.38-2`, `jnr-ffi:2.3.7`) cold, faults, `futex`, VT | **REPRO (2/2)** | Cold: `totalViolations=146({FORBID_DISK_WRITE=132, FORBID_NATIVE_LIBRARY_LOAD=11, UNOBSERVABLE_FILE_BACKED_MMAP=3})`, `fdLeak=0`. **PR #1051 live proof:** `FORBID_NATIVE_LIBRARY_LOAD` on `mmap` rejects `/tmp/lmdbjava-native-library-*.so` and `/tmp/jffi*.so` *(with `(deleted)` appearing on the `/proc/self/maps` `EXEC-MAP` entry for `/tmp/jffi*.so (deleted)`)*. `ENOSPC`/`EIO`: `injected=1`, `survived=5/5`, `fdsAfterClose=0`. **Contention:** R1 `futex=161`, `wall=2331.5ms`, `cpu=64.5ms` (97.2% off-CPU); R2 `futex=151`, `wall=2233.5ms`, `cpu=62.0ms` (97.2% off-CPU) vs **`jfrLmdbEvents=0`**. VT: `6` `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD` (`pwrite64` ×5, `fdatasync`). | **KNOWN** (`lmdbjava#205`, `#259`, `#286`, `#324` closed; `0.10.0` still crashes on default JDK 25 flags). |
| **T7-3B** | `h2-mvstore:2.6.260` `ENOSPC`/`EIO` & VT carrier | **CLEAN (2/2)** | `ENOSPC`/`EIO` on `commit()` & `compactOnly-ENOSPC`: `injected=1`, throws `MVStoreException`, panic-closes cleanly (`Map data(2) is closed`), `reopen=[OK]`, `survived=10/10`, `fdsAfterClose=0`, `boundaryViolations=0`. VT: `1` `pwrite64` `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD`. | Safe durability panic-close (related open `#3421`, `#4142`). |
| **T7-4A** | `r2dbc-pool:1.0.3.RELEASE` + `r2dbc-postgresql:1.1.4.RELEASE` cancel & tx bleed | **REPRO (2/2)** | `pgConns=1`, `barrierArrivals=1`, `txBeforeCancel='1:T'`, `PG-STMT: BEGIN -> SELECT TX -> ROLLBACK -> SELECT TX`, `nextBorrowerTxState='1:I'` (no cross-tenant bleed). **`boundaryViolations=1({FD_LEAK_DETECTED=1})`** even after `pool.disposeLater().block(3s)` + `200ms`. | Related open `r2dbc-pool#233` (dirty tx return), `#239` (cancel during rollback never releases conn); mid-connect cancel socket FD lag is an **UNFILED / NEW** candidate pending standalone zero-Mazewall repro. |
| **T7-4B** | `r2dbc-pool` + `r2dbc-postgresql` `ECONNRESET` eviction & `reactor-tcp-*` | **CLEAN (2/2)** | `econnresetInjected=1`, `PostgresConnectionClosedException`, `postFaultOutcome=[OK:2:I]`, `connsAfterRecovery=2`, `reactorTcpViolations=0`. | Clean eviction & event-loop purity. |
| **T7-5A** | `tika-core:4.3.0` + `pdfbox:3.0.8` Security Oracle | **PASS / MEASURED (2/2)** | **Tika:** `trapHits=0`, XXE `PARSED_NO_ERROR` (silently stripped by `commons-secure-xml:1.1.1` `FallbackIgnoreEntityResolver2`), entity bomb rejected at `2500` expansions, `oracleViolations=0`. **PDFBox:** `malformed=[IOException]`, `cacheFiles=[.pdfbox.cache(15126B)]`, **`FORBID_DISK_IO=53392`** (`415` unique paths, `358` font/cache hits even for Standard-14 `HELVETICA`). `enospcInjected=0` (`byte[]` stayed in memory). | Apache Jira projects; PDFBox cache path controllable via `pdfbox.fontcache`. |
| **T7-5B** | `netty-tcnative-boringssl-static:2.0.87.Final` + Netty `4.1.112.Final` Epoll | **PASS (2/2)** | Cold: `openSslAvailable=true`, `totalViolations=571({FORBID_DISK_WRITE=555, FORBID_NATIVE_LIBRARY_LOAD=16})` (incl. `mmap` on `libnetty_tcnative*.so` and `librt.so.1`). TLS 1.3: `epollViolations=0`, `econnresetInjected=1`, `recoveryEcho='recovered-tls'`, `releaseViolations=0`. Contention: R1 `futex=101` / R2 `futex=106`, `estOffCpu=542.7–564.6ms`, `jfrTotalMonitor=123`, **`jfrOpenSslEvents=0`**. | Clean TLS 1.3 & release hygiene; native BoringSSL locks invisible to JFR. |
| **T7-6A** | `ktor-client-cio-jvm:3.6.3` cancel, `ECONNRESET`, close | **PASS (2/2; 1 Mazewall flake)** | R1a & R2: `barrierArrivals=1`, `midConnectCancelled=true`, `chunkedCancelled=true`, `econnresetInjected=1`, `recoveryOutcome=[OK:ok-3]`, `ktorThreadsAfter=[]`, `boundaryViolations=0`, `defaultDispatcherViolations=0`. *(R1b hit flaky Mazewall `INSPECTION_TIMEOUT=2`; §7. Raw `+1` socket `fd=166` is daemon/harness socket — zero-Mazewall verified `added={}`.)* | Clean (`ktorio/ktor#1986` closed). |
| **T7-6B** | `jetty-client:12.1.16` abort, `ECONNRESET`, close | **CLEAN (2/2)** | `barrierArrivals=1`, `midConnectAborted=true`, `midChunkAborted=true`, `econnresetInjected=1`, `EofException`, `recoveryOutcome=[OK:200:ok-3]`, `sockets=4->4`, `jettyThreadsAfter=[]`, `boundaryViolations=0`, `jettySelectorViolations=0`. | Clean across all checks. |

---

## 4. `:sbob:core` 91-JAR X-Ray Scan at `-Xmx512m` (`Tier7XrayHuntTest`)

`DependencyXrayScanner.scanJar(...)` scanned all **91** Tier 7 runtime JARs under `-Xmx512m` with **0 failures** and **0 `PARTIAL_UNVERIFIED`** results (all 91 emitted `COMPLETE_WITH_STATIC_LIMITATIONS`):

- **Run 1:** `elapsedMs=24517`, `peakSampledHeapMB=157.6`, `endHeapMB=33.6`.
- **Run 2 (XML on disk):** `elapsedMs=24993`, `peakSampledHeapMB=169.2`, `endHeapMB=33.7`.
- **Identical aggregate counts (2/2):** `shadedOrJarId=2`, `nullVersion=2`, `nativeOrFfi=13`, `envAndNetExfil=6`, `envAndExec=6`, `envAndBoth=3`, `clinitOsSink=13`, `dynamicClassDefine=2`.
- **ENV-RISK JARs (9):** `commons-exec-1.6.0.jar`, `jetty-util-12.1.16.jar`, `jna-5.19.1.jar`, `netty-common-4.1.112.Final.jar`, `netty-resolver-dns-4.1.112.Final.jar`, `pty4j-0.14.0.jar`, `r2dbc-postgresql-1.1.4.RELEASE.jar`, `sshd-core-2.21.0.jar`, `zt-exec-1.13.0.jar`.

| JAR (size) | Run 2 Time / `heapAfter` | `nativeLibs` | Notable Flags / Gaps |
| --- | --- | --- | --- |
| `pty4j-0.14.0.jar` (`2.68 MB`) | `173ms` / `39.7 MB` | `17` | `jar:pty4j` (`nullVersion`), `CLINIT_OS_SINK`, `NATIVE_OR_FFI_CODE`, `ENV_AND_EXEC_PAIR`; `SHADED_OR_UNIDENTIFIED_ARTIFACT` (no `pom.properties`) |
| `netty-common-4.1.112.Final.jar` | — | — | `module:io.netty.common` (`nullVersion`), `SHADED_OR_UNIDENTIFIED_ARTIFACT` (shades `org.jctools:jctools-core`) |
| `jna-5.19.1.jar` (`1.86 MB`) | `360ms` / `25.6 MB` | `25` | `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `NATIVE_OR_FFI_CODE`, `ENV_AND_EXEC_PAIR` |
| `jffi-1.4.7-native.jar` (`1.06 MB`) | `53ms` / `26.7 MB` | `23` | `NATIVE_OR_FFI_CODE`; `jnr-ffi-2.3.7.jar` flags `DYNAMIC_CLASS_DEFINE` |
| `netty-tcnative-boringssl-static-2.0.87.Final-linux-x86_64.jar` (`1.56 MB`) | `66ms` / `22.7 MB` | `1` | `NATIVE_OR_FFI_CODE` |
| `sshd-core-2.21.0.jar` (`0.93 MB`) | `900ms` / `84.3 MB` | `0` | `ENV_AND_NET_EXFIL_PAIR`, `ENV_AND_EXEC_PAIR` |
| `r2dbc-postgresql-1.1.4.RELEASE.jar` (`0.64 MB`) | `536ms` / `135.7 MB` | `0` | `ENV_AND_NET_EXFIL_PAIR` |
| `tika-core-4.3.0.jar` (`0.82 MB`) | `659ms` / `85.8 MB` | `0` | `CLINIT_OS_SINK`, `DYNAMIC_CLASS_DEFINE` |
| `pdfbox-3.0.8.jar` (`1.97 MB`) | `1134ms` / `93.5 MB` | `0` | `CLINIT_OS_SINK` |
| `commons-exec-1.6.0.jar` / `zt-exec-1.13.0.jar` | `116ms` (`34.6 MB`) / `40ms` (`33.7 MB`) | `0` | `ENV_AND_EXEC_PAIR` |

---

## 5. Honest Security / CWE & Severity Evaluation

- **High (Availability / Timeout Escape — CWE-404 / CWE-400):**
  - **`commons-exec:1.6.0` (`T7-1B`, unfiled on GitHub; verify Apache Jira `EXEC`):** `ExecuteWatchdog.timeoutOccured` invokes `Process.destroy()` (`SIGTERM`) only — hangs `10.4–60.4 s` against pipe-holding grandchildren and returns **silent success (`execError=[NONE]`)** on `SIGTERM`-ignoring children despite `watchdog.killedProcess()=true`.
  - **`zt-exec:1.13.0` (`T7-1B`, unfiled):** `timeout(800ms)` throws `TimeoutException` promptly (`1.14–1.25 s`), **but orphans both grandchildren and `SIGTERM`-ignoring children (`ORPHANED_SUBPROCESS=2`)** past execution timeouts.
- **Medium:**
  - **`lmdbjava:0.10.0` JDK 25 dual-module crash & JFR-blind `futex` (`T7-3A`, known `#205`/`#259`/`#286`/`#324`):** Crashes without both `--add-opens=java.base/java.nio=ALL-UNNAMED` and `--add-exports=java.base/sun.nio.ch=ALL-UNNAMED`; native `pthread_mutex` contention (`151–161` waits, `97.2%` off-CPU) reports `jfrLmdbEvents=0`.
  - **`sshd-core:2.21.0` NIO2 blocking `statx` (`T7-2B`, unfiled) & cold `~/.ssh/config` read (`T7-2A`, documented default — `#622`):** `RootedFileSystemProvider.newFileSystem` calls blocking `statx` on NIO2 worker threads. Reading `/home/antigravity/.ssh/config` despite explicit key/verifier overrides is a documented default (**CWE-15** ambient config footgun); disable with `setHostConfigEntryResolver(HostConfigEntryResolver.EMPTY)`.
  - **`r2dbc-pool:1.0.3.RELEASE` mid-connect cancel `FD_LEAK_DETECTED` (`T7-4A`, unfiled candidate):** `1` socket FD remained open after `disposeLater().block(3s)` + `200ms` (needs standalone zero-Mazewall repro to separate async close lag from a true leak); transaction rollback itself succeeded (`1:I`).
- **Low / Operational Hygiene & Clean Security-Oracle Passes:**
  - **`pdfbox:3.0.8` (`T7-5A`):** `53,392` `FORBID_DISK_IO` events (`358` font/cache hits) + writes `.pdfbox.cache` (`15,126 B`) even for Standard-14 `HELVETICA`; redirect via `-Dpdfbox.fontcache`.
  - **Clean passes:** See §1 *Clean Controls & Passing Security Oracles* (`tika-core:4.3.0`, `pty4j:0.14.0`, `h2-mvstore:2.6.260`, `netty-tcnative-boringssl-static:2.0.87.Final`, `ktor-client-cio-jvm:3.6.3`, `jetty-client:12.1.16`).

---

## 6. Zero-Mazewall Comparison (`Tier7ZeroMazewallReproTest`, `2/2`)

`Tier7ZeroMazewallReproTest` verified `0` Mazewall/`kernelhound`/`sbob` JARs on `java.class.path` (`Class.forName("dev.mazewall.kernelhound.api.KernelHound")` fails). On-disk XML (`01:34:23Z`, `9/9` pass):

| Test Method | Zero-Mazewall Output (Run 2 XML; R1 delta noted) | Class | Notes vs. Mazewall |
| --- | --- | --- | --- |
| `repro_lmdbjava010_jdk25_dualModuleCrash` | Default `rc=1` (`InaccessibleObjectException`); `--add-opens` only `rc=1` (`IllegalAccessError`) | **Easy** | Reproduces out of the box without Mazewall. |
| `repro_commonsExec16_watchdogHangAndFalseSuccess` | Grandchild `10017ms` (`ExecuteException: 143`); `sigtermIgnore` `10008ms`, `err=[NONE]` | **Easy** | Reproduces directly with shell + watchdog. |
| `repro_ztExec113_timeoutOrphansGrandchildAndSigtermChild` | Both `timedOut=true`, `alive=true` | **Coarse** | Needs manual PID files; `KernelHound` catches automatically via `ORPHANED_SUBPROCESS`. |
| `repro_pty4j014_coldNativeJnaTmpAndPipeCount` | `out='zero-pty-ok'`, `jnaExec=1`, `libptyExec=1`, `pipes=3->3` | **Invisible** (policy) / **Easy** (`/proc` maps) | Runtime `mmap(PROT_EXEC)` blocking requires `KernelHound` (PR `#1051`). |
| `repro_sshd221_ed25519WithoutEddsaFails` | `SshException: getKexProposal() no resolved signatures available` | **Easy** | Reproduces directly on JDK 25 without EdDSA provider. |
| `repro_pdfbox308_coldFontCacheCreation` | `cacheFiles=[.pdfbox.cache(15126B)]` | **Coarse / Invisible** | Cache file is easy; `53,392` `/usr/share/fonts` syscalls need kernel visibility. |
| `repro_ktorCio363_closeSocketDelta` | `before=3, afterClientClose=3(added={}), afterServerClose=2(added={})` | **Control** | Proves `Ktor CIO` did not leak `fd=166`. |
| `repro_lmdbjava010_jfrBlindSpot` | R2 `wall=578.4ms`, `cpu=63.2ms`, `jfrTotalMonitor=1`, `jfrLmdbEvents=0` *(R1: `601.8ms`, `58.2ms`, `1`, `0`)* | **Invisible** | JFR sees `0` LMDB events vs `151–161` kernel `futex` waits (`97.2%` off-CPU). |

---

## 7. Mazewall Follow-Up Notes

- **PR [`#1051`](https://github.com/Pilleo/mazewall/pull/1051) live-verified:** `FORBID_NATIVE_LIBRARY_LOAD` caught executable `mmap(2)` on JNA `jna*.tmp` (`T7-1A`), `/tmp/lmdbjava-native-library-*.so` + `/tmp/jffi*.so` (`T7-3A`; `(deleted)` appears on the `/proc/self/maps` `EXEC-MAP` entry for `/tmp/jffi*.so (deleted)`), and `libnetty_tcnative*.so` + `librt.so.1` (`T7-5B`).
- **Existing open backlog [`issue-20261229-023930-174`](../backlog/issue-20261229-023930-174-testprofiler-rare-5-s-inspection-stall-in-vt-carrier-swi.md) (`INSPECTION_TIMEOUT`):** Observed once (`1/3` runs, Run 1b) in `T7-6A` (`Ktor CIO`): 2 `syscall=read` (`nr=0`, `tid=2561591`) notifications exceeded the 5 s daemon deadline (did not recur in Run 1a or Run 2). No duplicate issue filed.
- **Harness hygiene note:** Initial Run 1a created `/home/antigravity/.pdfbox.cache` (`15,126 B`) before redirecting `-Dpdfbox.fontcache` to `@TempDir`.
