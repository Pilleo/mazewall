# OSS Bug-Hunt Findings (Tier 9: Embedded Storage, Protocols, Ant/VFS/Junrar, XMLSec/Saxon/HTTP, `:sbob:core` X-Ray & Cross-Version Diff)

Status: research note (`last_verified: 2027-01-01`).

This note records live-reproduced `2/2` Tier 9 findings across 15 fresh Maven Central OSS libraries (zero overlap with Tiers 1–8) using graduated zero-`@OptIn` `dev.mazewall:kernelhound` and `dev.mazewall:sbob-core` (`DependencyXrayScanner` at `-Xmx512m` plus real cross-version `XrayReportDiffer.diff(...)` on 3 Maven release bumps), paired with `2/2` zero-Mazewall reproductions and read-only upstream audits. All Wave 9 Run 1/2 and Run 2/2 executions ran on `master` `3ae56232` (containing merged PR [`#1056`](https://github.com/Pilleo/mazewall/pull/1056)). Earlier tiers live in [`oss-bug-hunt-findings-tier1-tier2.md`](oss-bug-hunt-findings-tier1-tier2.md), [`oss-bug-hunt-findings-tier3.md`](oss-bug-hunt-findings-tier3.md), [`oss-bug-hunt-findings-tier4.md`](oss-bug-hunt-findings-tier4.md), [`oss-bug-hunt-findings-tier5.md`](oss-bug-hunt-findings-tier5.md), [`oss-bug-hunt-findings-tier6.md`](oss-bug-hunt-findings-tier6.md), [`oss-bug-hunt-findings-tier7.md`](oss-bug-hunt-findings-tier7.md), and [`oss-bug-hunt-findings-tier8.md`](oss-bug-hunt-findings-tier8.md); the 5-oracle security-hunting guide lives in [`testing-profiler-target-strategy.md`](testing-profiler-target-strategy.md).

---

## 1. Executive Findings Triage (At a Glance)

*(Standard report format for Tier 7+ — real issues separated from clean controls below. Counts cover all 15 unique direct Tier 9 libraries: `ant:1.10.18` contributes 2 distinct findings; 6 libraries passed cleanly.)*

| # | Library & Version | Category | How Big (Severity & Blast Radius) | Known or New? | Related Upstream Issues | What Actually Breaks |
| --- | --- | --- | --- | --- | --- | --- |
| **1** | `ant:1.10.18` (`org.apache.ant:ant`) | **Security (Symlink Following / Arbitrary File Write — CWE-59 / CWE-22)** | **High** — `Expand` (ZIP) and `Untar` (TAR) silently write outside the extraction root through a **pre-existing dangling leaf symlink** (`escaped=true`, `FORBID_DISK_WRITE=1`, zero exception), allowing file creation at any symlink target path | **New / Unfiled on GitHub** *(uses Apache Bugzilla; zero matching PRs/issues in `apache/ant` — verify Bugzilla before filing)* | None found on GitHub or web search *(verify Apache Bugzilla before filing)* | `Expand.extractFile` (`Untar extends Expand`) calls `FileUtils.isLeadingPath(dir, f, true)` → `FileUtils.getResolvedPath(f)`. On Linux (`CAN_TRUST_GET_CANONICAL_PATH_FOR_NOT_EXISTING_FILES = true`), `getResolvedPath` jumps straight to `f.getCanonicalPath()` without checking `f.exists()` (Windows-only fallback), which does not resolve dangling symlink targets; `Expand` then opens `Files.newOutputStream(f.toPath())` with zero `OpenOption`s (no `NOFOLLOW_LINKS` / `isSymbolicLink` check). Archive-internal ZIP V1–V4, TAR V1–V5, and `Expand-V6-ENOSPC` were safe. |
| **2** | `junrar:8.1.2` (`com.github.junrar:junrar`) | **Security (Symlink Following / Arbitrary File Write — CWE-59 / CWE-22)** | **High** — RAR extraction silently writes outside the extraction root through a **pre-existing dangling leaf symlink** (`escaped=true`, `createdOutside=[rar-pre-dangle.txt]`, `FORBID_DISK_WRITE=1`, zero exception) | **Known (`OPEN` unmerged PR)** | `junrar/junrar#344` (`OPEN`, created `2026-11-21`). *(`GHSA-ccq9-hw6f-p9cm` affected `<= 8.1.1` interposed `..` / RAR5 symlink chains, a separate code path.)* | `LocalFolderExtractor.refuseWriteThroughSymlink` loops `i < parts.length - 1` (skipping the leaf component), `File.getCanonicalPath()` does not resolve dangling targets (blocking `PRE-EXISTING-LIVE-TARGET` while letting `PRE-EXISTING-DANGLING` slip through), and `extract` opens `new FileOutputStream(file)`. Other 7 vectors passed cleanly. |
| **3** | `ant:1.10.18` (`org.apache.ant:ant`) | **Bug + Availability (Orphaned Subprocess — CWE-404 / CWE-400)** | **Medium** — `ExecuteWatchdog` kills only the parent shell (`rc=143`), leaving spawned background grandchildren running (`aliveAfterWatchdog=true`, `ORPHANED_SUBPROCESS=1`) | **New / Unfiled on GitHub** *(uses Apache Bugzilla; zero matching GitHub issues)* | None found on GitHub or web search *(verify Apache Bugzilla before filing)* | Watchdog timeout terminates the direct child process without killing its process group/descendants; zero-Mazewall repro confirms `rc=143`, `killedByWd=true`, `grandchildPid` still alive. |
| **4** | `Saxon-HE:13.1` (`net.sf.saxon:Saxon-HE`) | **Security (Default SSRF / LFI / Arbitrary Write / XXE — CWE-918 / CWE-200 / CWE-22 / CWE-611)** | **High** — default `Processor(false)` allows HTTP `document()` SSRF (`trapHits=1`), `file://` `unparsed-text()` LFI (`SAXON_SECRET_DATA`), `xsl:result-document` write outside scratch (`wroteOutside=true`), and XXE external DTD fetch (`trapHits=1`) | **Known / Documented Default (Security Footgun)** | Saxonica documents not treating default Saxon as a sandbox without restricting `ResourceResolver` (`saxon-resource-resolver-class`). *(Context: `GHSA-h42g-x9f9-rgvr`, Nu Html Checker RCE, Dec 2026.)* | Untrusted XSLT/XML inputs reach outbound HTTP, local files, arbitrary output paths, and external DTD URLs by default unless callers install a restrictive `ResourceResolver`. *(XXE DTD fetch occurred on `trapHits=1`, failing later during DTD parse with `SXXP0003`.)* |
| **5** | `async-http-client:3.0.15` (`org.asynchttpclient:async-http-client`) | **Bug + Availability (Async Close & Non-Daemon Thread Survival — CWE-404)** | **Medium** — `close()` returns immediately while 4 non-daemon Netty worker threads (`AsyncHttpClient-3-{1..4}`) stay alive past `1 s` (exiting after the `PT2S` quiet period); `KernelHound` flags `FD_LEAK_DETECTED=8` (`eventpoll`/`eventfd`) | **Known (`OPEN` related issue)** | `AsyncHttpClient/async-http-client#1412` (`OPEN`) | `ahc-default.properties` sets `followRedirect=false`, `shutdownQuietPeriod=PT2S`, `shutdownTimeout=PT15S`. `ChannelManager.close()` calls `eventLoopGroup.shutdownGracefully(...)` asynchronously without awaiting. Setting quiet period to zero yields `threadsAfterZeroQuiet=[]`. |
| **6** | `angus-mail:2.0.5` (`org.eclipse.angus:angus-mail`) | **Bug + Availability (Infinite Default Timeout — CWE-400) & VT Purity** | **Medium** — default SMTP connect/read timeouts are infinite (`defaultConnectTimeout=null`, `stillBlockedAt350ms=true`); ambient lookup touches DNS/files and blocks Virtual Thread carriers (`BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD=4`) | **Known / Documented Default** | None filed (standard Jakarta Mail / Angus Mail `SocketFetcher` behavior) | `SocketFetcher` defaults `.connectiontimeout` and `.timeout` to `-1` (infinite). Ambient SMTP probe trips `FORBID_DISK_IO=31` (`/etc/java-25-openjdk/net.properties`, `/usr/lib/jvm/java-25-openjdk-amd64/lib/tzdb.dat`, `/var/run/nscd/socket`, `/etc/host.conf`, `/etc/resolv.conf`, `/etc/hosts`) and `FORBID_DNS_LOOKUP=14` (`Inet6AddressImpl.lookupAllHostAddr`). |
| **7** | `jsoup:1.24.1` (`org.jsoup:jsoup`) | **Security Note (Default Cross-Port Redirect — CWE-918 nuance) & RST Socket Retention** | **Low-Medium** — follows cross-port HTTP redirects by default (`targetHits=1`, `FORBID_EXTERNAL_NETWORK=1`); after warming JDK `HttpClient`, 3× RST retains 1 pooled socket past scope close (`socketsDelta=1`, `FD_LEAK_DETECTED=1`) | **Known / Documented Default** | None filed (default `followRedirects = true` in `HttpConnection$Request`) | Multi-release JAR uses `java.net.http.HttpClient` (`META-INF/versions/11/org/jsoup/helper/HttpClientExecutor.class`), which explicitly configures `Redirect.NEVER`; `org.jsoup.helper.HttpConnection$Request.<init>` defaults `followRedirects = true`, and `HttpConnection$Response` follows redirects manually. `clean-parse` and `vt-purity` pass with `rules={}`. |
| **8** | `mapdb:3.1.0` (`org.mapdb:mapdb`) | **Availability / Observability (Blocking VT I/O & Post-Close `mmap` Retention)** | **Low-Medium** — default open/close triggers `FORBID_DISK_IO=712` and `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD=678` on VT; `fileMmapEnable()` leaves `mapsAfterClose=2` until GC (`mapsAfterGc=0`) | **Known / Documented Behavior** | None filed (Java `MappedByteBuffer` unmap lifetime + synchronous file I/O) | `enospc-commit-reopen` fails closed with `VolumeIOError:null` (`seed=ok`, `boomLen=null`). `fileMmapEnable()` hits `UNOBSERVABLE_FILE_BACKED_MMAP=2` and holds mappings until GC collects the buffers. |
| **9** | `iq80/leveldb:0.12` (`org.iq80.leveldb:leveldb`) | **Observability / Compatibility (Default `mmap` Blind Spot & Deprecated `Unsafe`)** | **Low-Medium** — `USE_MMAP=true` by default hides writes from syscall fault injection (`enospc-sync-reopen` and `eio-write` both `injected=0`, `UNOBSERVABLE_FILE_BACKED_MMAP=3`); `ByteBufferSupport` invokes deprecated `sun.misc.Unsafe::invokeCleaner` | **Known / Maintenance Debt (Unmaintained)** | None filed (upstream project unmaintained) | `ByteBufferSupport.<clinit>` binds `sun.misc.Unsafe::invokeCleaner` via `MethodHandles.lookup().findVirtual(...)` (triggering the JDK 25 deprecation warning on the Gradle task console output, outside JUnit XML `<system-err>`); `fdsAfter=0`, `mapsAfter=0` after close. |
| **10** | `commons-vfs2:2.10.0` (`org.apache.commons:commons-vfs2`) | **Security Note / API Footgun (Path Resolution — CWE-22 nuance)** | **Low** — 1-arg `resolveFile("../outside-canary/canary.txt")` traverses above base directory by default (`isAncestor=false`, `existsOutside=true`) | **Known / Documented Default** | None filed (1-arg overload defaults to `NameScope.FILE_SYSTEM`) | ZIP/TAR V1, `zip-fd-leak-after-close`, and `ZIP-V6-ENOSPC` all pass cleanly (`escaped=false`, `rules={}`, `leftover=[]`). Untrusted relative names require `NameScope.DESCENDENT`. |

### Clean Controls & Passing Security Oracles (No Bugs Found)

- **`xmlsec:4.0.4` (`org.apache.santuario:xmlsec`)** — Security-Oracle **PASS** (`ResourceResolver.registerDefaultResolvers()` registers only `ResolverFragment` and `ResolverXPointer`; HTTP and `file://` references both fail closed with `MissingResourceFailureException` even with `secureValidation=false`: `verified=false`, `trapHits=0`, `rules={}`).
- **`xodus-environment:2.0.1` (`org.jetbrains.xodus:xodus-environment`)** — **CLEAN** (`rules={}`, `fdsAfter=0`; `enospc-commit-reopen` fails closed with `ExodusException:Failed to flush transaction`, reopens cleanly with `seedVal=alive`; `async-orphan` `rules={}`; spawns 4 shared daemon threads: cleaner, deferred I/O, stuck transaction monitor, timer).
- **`Java-WebSocket:1.6.1` (`org.java-websocket:Java-WebSocket`)** — **CLEAN** (`opened=5/5`, `rules={}`, `socketsDelta=1` — not `+5`, no per-connection leak — `threadsAfter=[]`; `mid-connect-close` `closeFinishedWhileBlocked=true`, `connectDoneWhileBlocked=false`).
- **`unboundid-ldapsdk:7.0.7` (`com.unboundid:unboundid-ldapsdk`)** — **CLEAN** (`rules={}`, `socketsDelta=0`, `threadsAfter=[]`; `mid-connect-close` `closeFinishedWhileBlocked=true`).
- **`smbj:0.15.0` (`com.hierynomus:smbj`)** — **CLEAN** (`rules={}`, `socketsDelta=-2`, `threadsAfter=[]`; surfaces `TransportException` cleanly on RST).
- **`dnsjava:3.7.1` (`dnsjava:dnsjava`)** — **CLEAN** (`answerCount=1`; lazy singleton `dnsjava NIO selector(daemon=true)` thread triggers `FD_LEAK_DETECTED=2` (`anon_inode:[eventpoll]`/`anon_inode:[eventfd]`) on cold lookup only, `rulesWarm={}`, and `NioClient.close()` cleanly shuts it down: `threadsAfterNioClose=[]`).

---

## 2. Scope, Environment & Methodology

- **Host environment:** Linux `6.18.65 x86_64`, OpenJDK `25.0.5.1` (`25.0.5.1+2-1-24.04.1-Ubuntu`). No Landlock (`-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true`).
- **Zero-publish composite harness:** Gitignored `build/scratch/oss-hunt/harness/` substituting `dev.mazewall:kernelhound` → `:kernelhound` and `dev.mazewall:sbob-core` → `:sbob:core`; resolves **65** pure Tier 9 runtime JARs (`tier9-runtime-jars.txt`), **20** diff-baseline JARs (`tier9-diff-base-jars.txt`), and **20** diff-candidate JARs (`tier9-diff-cand-jars.txt`). Zero `mavenLocal()`, zero `publish*`, zero external GitHub mutations.
- **Open-range pins (for `mapdb:3.1.0`):** `resolutionStrategy.eachDependency` pins Maven Central open version ranges (`kotlin-stdlib` → `1.9.25` on `tier9DepsOnly` / `2.4.21` on test configs, `eclipse-collections*` → `10.4.0`, `guava` → `33.4.0-jre`) on `tier9*` configurations to avoid rate-limiting range scans. Transitive `org.apache.commons:commons-compress:1.21` (already pulled by `commons-vfs2:2.10.0`) is exposed only on `tier9TestImplementation` for crafting ZIP/TAR test fixtures.
- **Zero-`@OptIn` API proof:** `compileTier9TestKotlin` uses zero global opt-in flags, and all 6 Tier 9 Kotlin test files contain `0` `@OptIn` annotations.
- **JDK 25 module flags:** Waves 9A–9D, X-Ray, and Zero-Mazewall require only `--enable-native-access=ALL-UNNAMED` (no `--add-opens` or `--add-exports` flags needed).
- **Key resolved runtime artifacts** (`build/scratch/oss-hunt/harness/build/tier9-runtime-jars.txt`, 65 JARs):
  - Wave 9A: `mapdb:3.1.0` (`0.64 MB`, `elsa:3.0.0-M5` `0.11 MB`), `xodus-environment:2.0.1` (`0.59 MB`, `xodus-openAPI:2.0.1` `0.14 MB`, `xodus-utils:2.0.1` `0.42 MB`, `xodus-compress:2.0.1` `0.01 MB`), `leveldb:0.12` (`0.22 MB`, `leveldb-api:0.12` `0.01 MB`).
  - Wave 9B: `Java-WebSocket:1.6.1` (`0.14 MB`), `angus-mail:2.0.5` (`0.48 MB`, `jakarta.mail-api:2.1.5` `0.23 MB`), `unboundid-ldapsdk:7.0.7` (`5.64 MB`), `smbj:0.15.0` (`0.65 MB`, `bcprov-jdk18on:1.85.2` `9.80 MB`), `dnsjava:3.7.1` (`0.59 MB`).
  - Wave 9C: `ant:1.10.18` (`2.18 MB`, `ant-launcher:1.10.18` `0.02 MB`), `commons-vfs2:2.10.0` (`0.51 MB`, `commons-compress:1.21` `0.97 MB`), `junrar:8.1.2` (`0.24 MB`).
  - Wave 9D: `xmlsec:4.0.4` (`1.16 MB`, `woodstox-core:7.1.0` `1.53 MB`), `Saxon-HE:13.1` (`5.97 MB`, `xmlresolver:6.1.0` `0.17 MB`, `xmlresolver:6.1.0-data` `1.05 MB`), `async-http-client:3.0.15` (`0.72 MB`, `netty-common:4.2.21.Final` `0.88 MB`, `netty-transport-native-unix-common:4.2.21.Final` `0.05 MB`), `jsoup:1.24.1` (`0.57 MB`).
- **Upstream citations & external filing:** All upstream checks used read-only `/opt/antigravity/bin/gh` and web search; **zero external issues, comments, or PRs were filed.**
- **Evidence provenance (Run 2 XMLs intact under `build/scratch/oss-hunt/harness/build/test-results/`, showing exact ISO `timestamp`):**
  - `tier9XrayTest/TEST-oss.hunt.tier9.Tier9XrayAndDiffHuntTest.xml` (`2/2`, `time=129.521s`, `2027-01-01T04:51:52.274Z`).
  - `tier9Wave9aTest/TEST-oss.hunt.tier9.Tier9StorageEnginesHuntTest.xml` (`3/3`, `time=9.25s`, `2027-01-01T04:54:03.079Z`).
  - `tier9Wave9bTest/TEST-oss.hunt.tier9.Tier9NetworkProtocolsHuntTest.xml` (`5/5`, `time=7.504s`, `2027-01-01T04:54:17.865Z`).
  - `tier9Wave9cTest/TEST-oss.hunt.tier9.Tier9AntVfsJunrarHuntTest.xml` (`3/3`, `time=4.678s`, `2027-01-01T04:54:30.972Z`).
  - `tier9Wave9dTest/TEST-oss.hunt.tier9.Tier9XmlsecSaxonHttpHuntTest.xml` (`4/4`, `time=14.007s`, `2027-01-01T04:54:41.196Z`).
  - `tier9ZeroMazewallTest/TEST-oss.hunt.tier9.Tier9ZeroMazewallReproTest.xml` (`9/9`, `time=6.293s`, `2027-01-01T04:55:00.712Z`).

---

## 3. Live Wave 9A / 9B / 9C / 9D Probe Results (`2/2` Verified)

Where `Run 1` and `Run 2` match verbatim, a single value is shown. Both full runs ran on `master` `3ae56232` (PR [`#1056`](https://github.com/Pilleo/mazewall/pull/1056)) with zero TSYNC deadlocks or safepoint stalls. *(Only Run 2 XMLs remain on disk under `build/scratch/oss-hunt/harness/build/test-results/`; Run 1 values cited for comparison are unretained prior-run records from this hunt.)*

| Probe | Target & Mechanism | Status | Exact Live Output (Run 1 / Run 2) | Upstream Audit (read-only) |
| --- | --- | --- | --- | --- |
| **T9-1A** | `mapdb:3.1.0` default I/O, `ENOSPC`, `fileMmapEnable`, VT purity | **REPRO (2/2)** | `default-open-close`: `err=[NONE] rules={FORBID_DISK_IO=712} fdsAfterClose=0 mapsAfterClose=0`. `enospc-commit-reopen`: `injected=1 commitErr=[VolumeIOError:null] seed=ok boomLen=null`. `fileMmapEnable`: `mmapRules={UNOBSERVABLE_FILE_BACKED_MMAP=2} mapsAfterClose=2 mapsAfterGc=0`. `vt-purity`: `rules={BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD=678}`. | Documented `MappedByteBuffer` unmap lifetime and synchronous file I/O. |
| **T9-1B** | `xodus-environment:2.0.1` lifecycle, `ENOSPC`, async orphan | **CLEAN (2/2)** | `lifecycle-gc`: `err=[NONE] rules={} fdsAfter=0` (`threadsAfter`: 4 shared daemon threads — cleaner, deferred I/O, stuck txn monitor, timer). `enospc-commit-reopen`: `injected=1 commitErr=[ExodusException:Failed to flush transaction] reopenErr=[NONE] seedVal=alive`. `async-orphan`: `rules={}`. | Clean control. |
| **T9-1C** | `iq80/leveldb:0.12` `USE_MMAP`, `ENOSPC`/`EIO` blind spot | **REPRO (2/2)** | `USE_MMAP=true`. `open-put-close`: `err=[NONE] rules={UNOBSERVABLE_FILE_BACKED_MMAP=3} fdsAfter=0 mapsAfter=0`. `enospc-sync-reopen`: `injected=0 writeErr=[NONE] reopenErr=[NONE] seedAfter=alive residualMmaps=0`. `eio-write`: `injected=0 err=[NONE]`. `hasMmapBlindSpot=true closeErr=[null:null]`. *(`ByteBufferSupport` binds `sun.misc.Unsafe::invokeCleaner` via `MethodHandles`; JDK 25 deprecation warning appeared on Gradle task console output, outside JUnit XML `<system-err>`.)* | Unmaintained upstream; `mmap` bypasses syscall fault injection. |
| **T9-2A** | `Java-WebSocket:1.6.1` RST lifecycle (5×) & mid-connect close | **CLEAN (2/2)** | `rst-lifecycle-5x`: `opened=5/5 err=[NONE] rules={} socketsDelta=1 threadsBefore=[] threadsAfter=[]` (not `+5`; no per-conn leak). `mid-connect-close`: `closeFinishedWhileBlocked=true connectDoneWhileBlocked=false`. | Clean control. |
| **T9-2B** | `angus-mail:2.0.5` SMTP ambient I/O, timeouts & VT purity | **REPRO (2/2)** | `smtp-ambient-rst`: `sendErr=[MessagingException:Can't send command to SMTP host] rules={FORBID_DISK_IO=31, FORBID_DNS_LOOKUP=14}` (`diskPaths=[/etc/java-25-openjdk/net.properties, /usr/lib/jvm/java-25-openjdk-amd64/lib/tzdb.dat, /var/run/nscd/socket, /etc/host.conf, /etc/resolv.conf, /etc/hosts]`, `dnsTopStack=Inet6AddressImpl.lookupAllHostAddr <- ... <- InetAddress.getAllByName0`), `defaultConnectTimeout=null` *(empty `Properties()` lookup; bytecode defaults `-1`)*. `default-infinite-read-timeout`: `stillBlockedAt350ms=true`. `vt-purity`: `rules={BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD=4}`. | `SocketFetcher` defaults `.connectiontimeout`/`.timeout` to `-1`. |
| **T9-2C** | `unboundid-ldapsdk:7.0.7` RST lifecycle & mid-connect close | **CLEAN (2/2)** | `lifecycle-rst`: `err=[NONE] rules={} socketsDelta=0 threadsBefore=[] threadsAfter=[]`. `mid-connect-close`: `closeFinishedWhileBlocked=true`. | Clean control. |
| **T9-2D** | `smbj:0.15.0` negotiate RST | **CLEAN (2/2)** | `negotiate-rst`: `err=[TransportException:...]` `rules={} socketsDelta=-2 threadsBefore=[] threadsAfter=[]`. | Clean control. |
| **T9-2E** | `dnsjava:3.7.1` TC fallback & singleton NIO selector | **CLEAN (2/2)** | `tc-fallback-ambient`: `answerCount=1 err=[NONE] rulesCold={FD_LEAK_DETECTED=2}` (`eventpoll` + `eventfd` lazy singleton selector) `rulesWarm={} threadsAfterCold=[dnsjava NIO selector(daemon=true)] threadsAfterNioClose=[]`. | Clean control (`NioClient.close()` tears down cleanly). |
| **T9-3A** | `ant:1.10.18` `ExecuteWatchdog` orphan, `Expand` (ZIP) & `Untar` (TAR) matrix, `ENOSPC` | **REPRO (2/2)** | `ExecuteWatchdog-orphan`: `rc=143 killedByWd=true aliveAfterWatchdog=true rules={ORPHANED_SUBPROCESS=1}` (R1 `spawnedGrandchildPid=2842514`, R2 `2851434`). **`Expand-ZIP-PRE_DANGLE` & `Untar-TAR-PRE_DANGLE`:** both `escaped=true` (`ant-pre-dangle.txt` / `ant-tar-pre-dangle.txt`), `extractErr=[NONE] rules={FORBID_DISK_WRITE=1}`. Archive-internal ZIP V1–V4 & TAR V1–V5: all `escaped=false rules={}`; `Expand-V6-ENOSPC`: `injected=1 leftover=[] violations={}`. | **New / Unfiled on GitHub** *(uses Apache Bugzilla; zero matching `apache/ant` PRs/issues)*. |
| **T9-3B** | `commons-vfs2:2.10.0` ZIP/TAR V1, `resolveFile`, FD leak & `ENOSPC` | **REPRO (2/2)** | `ZIP-V1`, `TAR-V1`, `zip-fd-leak-after-close`: `escaped=false rules={}`; `ZIP-V6-ENOSPC`: `injected=1 leftover=[] violations={}`. `resolveFile-traversal`: `uri=.../outside-canary/canary.txt isAncestor=false existsOutside=true`. | Default `NameScope.FILE_SYSTEM` on 1-arg `resolveFile`. |
| **T9-3C** | `junrar:8.1.2` RAR traversal, pre-existing symlinks & `ENOSPC` | **REPRO (2/2)** | `V1-POSIX`, `V1-BACKSLASH`, `V1-ABS` *(strips leading `/` into `extractDir`: `extractEntries=[tmp, ..., abs-escape.txt]`)*, `PRE-EXISTING-LIVE-TARGET`, `PRE-EXISTING-SYMDIR`, `CLEAN-CONTROL`: all `escaped=false rules={}`; `RAR4-V6-ENOSPC`: `injected=1 leftover=[] violations={}`. **`PRE-EXISTING-DANGLING`:** `escaped=true createdOutside=[rar-pre-dangle.txt] extractErr=[NONE] rules={FORBID_DISK_WRITE=1}`. | **Known (`OPEN` PR)**: `junrar/junrar#344` *(distinct from `GHSA-ccq9-hw6f-p9cm` `<= 8.1.1`)*. |
| **T9-4A** | `xmlsec:4.0.4` HTTP/`file://` refs (`secureValidation` `false`/`true`) | **PASS (2/2)** | All 4 combinations: `verified=false trapHits=0 err=[MissingResourceFailureException:... has no XMLSignatureInput] rules={} paths=[]`. | Clean control (`ResolverFragment` + `ResolverXPointer` only). |
| **T9-4B** | `Saxon-HE:13.1` default `Processor(false)` SSRF/LFI/write/XXE | **REPRO (2/2)** | `ssrf-document`: `trapHits=1 out=[...TRAP_SSRF...] rules={FORBID_DISK_IO=18, FORBID_EXTERNAL_NETWORK=4}`. `lfi-unparsed-text`: `out=[...SAXON_SECRET_DATA...] rules={FORBID_DISK_IO=11}`. `write-result-document`: `wroteOutside=true rules={FORBID_DISK_IO=9}`. `xxe-default`: `trapHits=1 err=[SaxonApiException:SXXP0003 ...] rules={FORBID_EXTERNAL_NETWORK=4}`. | Documented default; context `GHSA-h42g-x9f9-rgvr` (Dec 2026). |
| **T9-4C** | `async-http-client:3.0.15` redirect, cancel, async close | **REPRO (2/2)** | `defaultFollowRedirect=false defaultQuiet=PT2S defaultShutdownTimeout=PT15S clientClosed=true redirectStatus=200 targetHits=1 cancelErr=[NONE] rules={FD_LEAK_DETECTED=8}` (`eventpoll`/`eventfd`), `threadsImmediate=[AsyncHttpClient-3-1(daemon=false), AsyncHttpClient-3-2(daemon=false), AsyncHttpClient-3-3(daemon=false), AsyncHttpClient-3-4(daemon=false)]`, `threadsAfter1s=[AsyncHttpClient-3-1(daemon=false), AsyncHttpClient-3-2(daemon=false), AsyncHttpClient-3-3(daemon=false), AsyncHttpClient-3-4(daemon=false)]`, `threadsAfter3500ms=[]`, `threadsAfterZeroQuiet=[]`. | Related `OPEN`: `AsyncHttpClient/async-http-client#1412`. |
| **T9-4D** | `jsoup:1.24.1` default redirect, RST leak, clean parse & VT purity | **REPRO (2/2)** | *(Warmed JDK `HttpClient` first.)* `default-follow-redirect`: `targetHits=1 body=[OK_TARGET] rules={FORBID_EXTERNAL_NETWORK=1}`. `rst-fd-leak-3x`: `err=[IOException:closed] socketsDelta=1 rules={FD_LEAK_DETECTED=1}`. `clean-parse` & `vt-purity`: `rules={}`. | Documented default (`followRedirects = true` in `HttpConnection$Request`; `HttpClientExecutor` sets `Redirect.NEVER`). |

---

## 4. `:sbob:core` 65-JAR X-Ray Scan & Cross-Version `XrayReportDiffer` (`Tier9XrayAndDiffHuntTest`)

### 4.1 65-JAR Runtime Scan at `-Xmx512m`

`DependencyXrayScanner.scanJar(...)` scanned all **65** Tier 9 runtime JARs under `-Xmx512m` with **0 failures** and **0 `PARTIAL_UNVERIFIED`** (all 65 emitted `COMPLETE_WITH_STATIC_LIMITATIONS`):

- **Run 1:** `elapsedMs=110074`, `peakSampledHeapMB=303.4`, `endHeapMB=44.7`.
- **Run 2 (XML on disk):** `elapsedMs=107544`, `peakSampledHeapMB=268.0`, `endHeapMB=45.8`.
- **Identical aggregate counts (2/2):** `nonComplete=65`, `partialUnverified=0`, `shadedOrJarId=11` (`angus-mail-2.0.5.jar`, `ant-1.10.18.jar`, `ant-launcher-1.10.18.jar`, `junrar-8.1.2.jar`, `kotlin-logging-1.7.9.jar`, `netty-common-4.2.21.Final.jar`, `woodstox-core-7.1.0.jar`, `xodus-compress-2.0.1.jar`, `xodus-environment-2.0.1.jar`, `xodus-openAPI-2.0.1.jar`, `xodus-utils-2.0.1.jar`), `nullVersion=11`, `nativeOrFfi=3` (`lz4-1.3.0.jar`, `netty-common-4.2.21.Final.jar`, `netty-transport-native-unix-common-4.2.21.Final.jar`), `envAndNetExfil=8`, `envAndExec=2`, `envAndBoth=2`, `clinitOsSink=9`, `dynamicClassDefine=5` *(4 emitted in highlight/risk lines: `ant-1.10.18.jar`, `ant-launcher-1.10.18.jar`, `commons-vfs2-2.10.0.jar`, `unboundid-ldapsdk-7.0.7.jar`; 1 unlisted transitive JAR)*.
- **ENV-RISK JARs (8):** `Saxon-HE-13.1.jar`, `ant-1.10.18.jar`, `async-http-client-3.0.15.jar`, `dnsjava-3.7.1.jar`, `netty-common-4.2.21.Final.jar`, `netty-resolver-dns-4.2.21.Final.jar`, `unboundid-ldapsdk-7.0.7.jar`, `xmlresolver-6.1.0.jar`.

| JAR (size) | Run 2 Time / `heapAfter` | `nativeLibs` | Notable Flags |
| --- | --- | --- | --- |
| `bcprov-jdk18on-1.85.2.jar` (`9.80 MB`) | `53801ms` / `198.5 MB` | `0` | `CLINIT_OS_SINK` |
| `unboundid-ldapsdk-7.0.7.jar` (`5.64 MB`) | `15394ms` / `216.5 MB` | `0` | `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `DYNAMIC_CLASS_DEFINE` |
| `Saxon-HE-13.1.jar` (`5.97 MB`) | `11249ms` / `198.3 MB` | `0` | `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR` |
| `ant-1.10.18.jar` (`2.18 MB`) | `2342ms` / `111.3 MB` | `0` | `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `DYNAMIC_CLASS_DEFINE`, `ENV_AND_EXEC_PAIR` |
| `dnsjava-3.7.1.jar` (`0.59 MB`) | `1027ms` / `62.5 MB` | `0` | `ENV_AND_NET_EXFIL_PAIR` |
| `jsoup-1.24.1.jar` (`0.57 MB`) | `999ms` / `71.7 MB` | `0` | `[]` |
| `xmlsec-4.0.4.jar` (`1.16 MB`) | `950ms` / `70.2 MB` | `0` | `[]` |
| `netty-common-4.2.21.Final.jar` (`0.88 MB`) | `865ms` / `112.3 MB` | `0` | `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `NATIVE_OR_FFI_CODE`, `ENV_AND_EXEC_PAIR` |
| `commons-vfs2-2.10.0.jar` (`0.51 MB`) | `426ms` / `99.4 MB` | `0` | `DYNAMIC_CLASS_DEFINE` |
| `async-http-client-3.0.15.jar` (`0.72 MB`) | `305ms` / `42.0 MB` | `0` | `ENV_AND_NET_EXFIL_PAIR` |

### 4.2 Real Cross-Version `XrayReportDiffer.diff(...)` Results (`2/2` Identical)

Ran `XrayReportDiffer.diff(...)` across 3 direct Maven Central release bumps plus the combined transitive graph (**20 → 20 JARs**):

| Diff Run | Base → Candidate | Result | Key Deltas |
| --- | --- | --- | --- |
| `jsoup-1.23.2-to-1.24.1` | `1 → 1` JAR | `CHANGED_NO_ESCALATION` (`escalated=0`) | `addedSysProps=[jsoup.queryMode]` |
| `ant-1.10.17-to-1.10.18` | `2 → 2` JARs (`jar:ant`, `jar:ant-launcher`) | `CHANGED_NO_ESCALATION` (`escalated=0`) | No added effects, flags, or sysprops |
| `ahc-single-3.0.14-to-3.0.15` | `1 → 1` JAR | `CHANGED_NO_ESCALATION` (`escalated=0`) | Direct JAR shows zero capability escalation |
| **`combined-transitive-base-to-cand`** | **`20 → 20` JARs (`unchanged=1, totalDiffs=19`)** | **`ESCALATION DETECTED` (`escalated=3`)** | **Caught 3 real transitive `netty 4.2.18.Final → 4.2.21.Final` escalations** (see below) |

The 3 real transitive escalations caught automatically in `combined-transitive-base-to-cand` (`completenessRegressed=false`, candidate active gaps: `INCOMPLETE=0, WARNING=3, LIMITATION=23`):

1. **`io.netty:netty-handler` (`4.2.18.Final → 4.2.21.Final`):** `+highImpactRefs: io.netty:netty-transport-native-unix-common`.
2. **`io.netty:netty-transport-native-unix-common` (`4.2.18.Final → 4.2.21.Final`):** `+effects: JVM_EFFECT_FS_READ, JVM_EFFECT_FS_WRITE_MUTATE` (`UnixChannelUtil#isSocket` lines 99 & 108 → `Files#getAttribute` / `Files#readAttributes`; `UnixChannelUtil#deleteDomainSocketFile` line 87 → `Files#delete`) and `+gaps: REFLECTION_OR_DYNAMIC_DISPATCH` (also adds it as a `READ_ONLY_FS` `SHADED_OR_UNATTRIBUTED_BLOCKED` blocker).
3. **`module:io.netty.common` (`4.2.18.Final → 4.2.21.Final`):** `+effects: JVM_EFFECT_FFI_DOWNCALL`, `+clinitEffects: JVM_EFFECT_FFI_DOWNCALL` (`CleanerJava24Linker$Holder#<clinit>()V` line 179 → `java/lang/foreign/Linker#downcallHandle`), and `+sysProps: [os.name]`.

This demonstrates why diffing only direct top-level JARs (`ahc-single-3.0.14-to-3.0.15`: `0` escalations) misses real capability growth arriving via transitive patch bumps (`netty 4.2.18.Final → 4.2.21.Final`).

---

## 5. Honest Security / CWE & Severity Evaluation

- **High:**
  - **`ant:1.10.18` `Expand`/`Untar` (New / Unfiled on GitHub, CWE-59 / CWE-22):** Pre-existing dangling leaf symlink bypasses `FileUtils.isLeadingPath` and creates arbitrary files outside the extraction directory.
  - **`junrar:8.1.2` (`junrar/junrar#344` `OPEN`, CWE-59 / CWE-22):** Pre-existing dangling leaf symlink bypasses `LocalFolderExtractor.refuseWriteThroughSymlink` and creates arbitrary files outside the extraction directory.
  - **`Saxon-HE:13.1` (default behavior, CWE-918 / CWE-200 / CWE-22 / CWE-611):** Default `Processor(false)` enables HTTP SSRF, `file://` LFI, `xsl:result-document` writes, and external DTD fetches unless `ResourceResolver` is restricted.
- **Medium:**
  - **`ant:1.10.18` `ExecuteWatchdog` (New / Unfiled on GitHub, CWE-404 / CWE-400):** Kills only the parent shell (`rc=143`), leaving background grandchildren alive past timeout.
  - **`async-http-client:3.0.15` (related `#1412` `OPEN`, CWE-404):** Async `close()` returns with 4 non-daemon Netty workers alive past `1 s` during `PT2S` quiet period.
  - **`angus-mail:2.0.5` (documented default, CWE-400):** Infinite default connect/read timeouts plus ambient DNS/disk reads blocking VT carriers.
- **Low-Medium / Low:**
  - **`jsoup:1.24.1` (default redirect / pool retention):** Follows cross-port redirects by default; retains 1 pooled socket after 3× RST.
  - **`mapdb:3.1.0`:** Synchronous blocking disk I/O (`712` calls; `678` on VT); `fileMmapEnable()` retains `mapsAfterClose=2` until GC.
  - **`iq80/leveldb:0.12`:** Default `USE_MMAP=true` hides writes from syscall fault injection; `ByteBufferSupport` binds `sun.misc.Unsafe::invokeCleaner` via `MethodHandles` (JDK 25 deprecation warning on Gradle task console output, outside JUnit XML `<system-err>`).
  - **`commons-vfs2:2.10.0`:** 1-arg `resolveFile` defaults to `NameScope.FILE_SYSTEM` (allows `..` traversal unless callers pass `NameScope.DESCENDENT`).
- **Clean controls:** `xmlsec:4.0.4`, `xodus-environment:2.0.1`, `Java-WebSocket:1.6.1`, `unboundid-ldapsdk:7.0.7`, `smbj:0.15.0`, `dnsjava:3.7.1`.

---

## 6. Zero-Mazewall Comparison (`Tier9ZeroMazewallReproTest`, `9/9`, `2/2`)

`Tier9ZeroMazewallReproTest` verified `0` Mazewall/`KernelHound`/`SBoB`/`Portals` entries on `java.class.path`. On-disk Run 2 XML (`2027-01-01T04:55:00.712Z`, `9/9` pass; matches Run 1 aside from temp dir / PID):

| Test Method | Exact Zero-Mazewall Output (Run 2) | Class | Notes vs. Mazewall |
| --- | --- | --- | --- |
| `verifyZeroMazewallOnClasspath` | `T9-ZERO classpath verified: 0 Mazewall/KernelHound/SBoB/Portals entries` | **Control** | Proves standalone reproduction classpath. |
| `repro_ant11018_expandAndUntarPreExistingDanglingLeafSymlinkEscape` | `zipEscaped=true tarEscaped=true` | **Easy** | Reproduces with pre-planted dangling symlink; `KernelHound` catches the exact outside write syscall automatically. |
| `repro_junrar812_preExistingDanglingLeafSymlinkEscape` | `escaped=.../outside/pwned.txt` | **Easy** | Same as Ant; `KernelHound` attributes the exact `FORBID_DISK_WRITE` target path. |
| `repro_ant11018_executeWatchdogOrphanedGrandchild` | `rc=143 killedByWd=true grandchildPid=2851678 alive=true` | **Coarse** | Repro needs stdout PID capture & `ProcessHandle` polling; `KernelHound` detects `ORPHANED_SUBPROCESS=1` automatically. |
| `repro_saxonHe131_defaultSsrfLfiResultDocumentAndXxe` | `ssrf=true lfi=true resultDocWrite=true xxeHits=1` | **Coarse** | Needs local HTTP trap + canary files; `KernelHound` catches HTTP, `file://`, and `result-document` writes with zero traps. |
| `repro_ahc3015_asyncCloseLeavesNonDaemonThreadsLive` | `immediateNonDaemon=4 after3200ms=0` | **Coarse** | Requires manual thread enumeration; `KernelHound` also surfaces `FD_LEAK_DETECTED=8` (`eventpoll`/`eventfd`). |
| `repro_jsoup1241_defaultFollowRedirectsCrossPort` | `targetHits=1` | **Coarse** | Needs local HTTP redirect server; `KernelHound` flags `FORBID_EXTERNAL_NETWORK=1` at `connect`. |
| `repro_mapdb310_mmapRetainedAfterCloseUntilGc` | `mapsAfterClose=2` | **Coarse** | Requires `/proc/self/maps` inspection; `KernelHound` emits `UNOBSERVABLE_FILE_BACKED_MMAP=2` automatically. |
| `repro_iq80Leveldb012_useMmapDefaultTrue` | `USE_MMAP=true (ByteBufferSupport invokes sun.misc.Unsafe::invokeCleaner on close)` | **Easy** | Field + JDK 25 deprecation warning on Gradle console (outside JUnit XML `<system-err>`); `KernelHound` flags `UNOBSERVABLE_FILE_BACKED_MMAP=3`. |

---

## 7. Mazewall Verification Notes

- **PR [`#1056`](https://github.com/Pilleo/mazewall/pull/1056) (`3ae56232`) live-verified:** All 6 Wave 9 tasks ran `2/2` consecutive full passes directly on `master` `3ae56232` (Two-Step TSYNC FSM, disjoint slots, CFG bytecode gate, and `-XX:+SafepointALot` test; CI run `53088666123` 8/8 green) with **zero TSYNC deadlocks or safepoint stalls**.
- **`:sbob:core` X-Ray value proven on real Maven bumps:** Single-JAR diffing missed transitive Netty escalations, whereas the combined 20 → 20 JAR diff automatically flagged `io.netty:netty-handler`, `io.netty:netty-transport-native-unix-common` (`+JVM_EFFECT_FS_READ`, `+JVM_EFFECT_FS_WRITE_MUTATE`), and `module:io.netty.common` (`+JVM_EFFECT_FFI_DOWNCALL` in `<clinit>`) with exact bytecode line witnesses.
- **No false-positive fixes needed:** All `FD_LEAK_DETECTED` signals in Wave 9 traced cleanly to real runtime resource lifetimes (`async-http-client` async quiet period, `jsoup` shared JDK `HttpClient` pool, `dnsjava` lazy singleton `Selector`).
