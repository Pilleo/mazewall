# OSS Bug-Hunt Findings (Tier 13: HTTP Clients, Archives, Embedded JDBC & Resilience Dogfood)

Status: research note (`last_verified: 2027-01-02`).

This note records the **first end-to-end Wave C dogfood run** of the new resilience pipeline (`sbob resilience-inventory` -> `KernelHound` with `forbidNativeThreadLeaks(true)` and `-Dmazewall.kernelhound.resilience.out=...` -> `sbob resilience-coverage`) on `master` `9b1a7628e` (includes Resilience PRs [`#1079`](https://github.com/Pilleo/mazewall/pull/1079), [`#1082`](https://github.com/Pilleo/mazewall/pull/1082), [`#1083`](https://github.com/Pilleo/mazewall/pull/1083), and [`#1084`](https://github.com/Pilleo/mazewall/pull/1084)) against **4 fresh Tier 13 Maven Central targets**:

1. `org.apache.httpcomponents.client5:httpclient5:5.7`
2. `org.apache.commons:commons-compress:1.28.0`
3. `org.eclipse.jetty:jetty-client:12.1.16`
4. `com.h2database:h2:2.6.260`

All downloaded JARs, scratch harnesses (`Tier13Harness.java`, `Tier13ProbeV2.java`), JSON inventories, JSONL events, and coverage reports stayed strictly inside gitignored `build/scratch/tier13/`. **Zero** external issues, PRs, or comments were filed.

Earlier tiers live in [`oss-bug-hunt-findings-tier1-tier2.md`](oss-bug-hunt-findings-tier1-tier2.md) through [`oss-bug-hunt-findings-tier12.md`](oss-bug-hunt-findings-tier12.md); the security-hunting guide lives in [`testing-profiler-target-strategy.md`](testing-profiler-target-strategy.md).

---

## 1. Executive Findings Triage (At a Glance)

*(Distinguishes real library findings, secure defaults, caller-responsibility hazards, and clean controls. All runs executed on Linux `x86_64` with OpenJDK `25.4.4+1-graal` and `KernelHound.isUserNotifSupported() = true`.)*

| # | Library & Version | Category | Severity / Blast Radius | Evidence Summary | Root Cause / Exact Behavior |
| --- | --- | --- | --- | --- | --- |
| **1** | `com.h2database:h2:2.6.260` | **Security (Dangling-Symlink Escape — CWE-59)** | **Medium** (when DB directory is writable by another actor or accepts untrusted paths) | `h2-dangling-symlink-db`: pre-created dangling symlink `symdb.mv.db -> ../h2-outside/escaped.mv.db`; `DriverManager.getConnection("jdbc:h2:file:.../symdb")` returned `val=hello-h2 escapedExists=true`. `KernelHound` caught `12` `FORBID_DISK_IO` violations (`access`, `openat`, `pwrite64`, `fsync`). | H2 opens the `.mv.db` path without `O_NOFOLLOW` / real-path root verification, creating and syncing the target outside `confinedScratch`. |
| **2** | `org.apache.commons:commons-compress:1.28.0` | **Security / API Hazard (Dangling-Symlink Write & Partial File on `ENOSPC` — CWE-59 / CWE-404)** | **Medium** (caller-side extraction hazard) | `compress-tar-dangling-symlink`: pre-check `Files.exists(escapeLink)=false isSymlink=true`; extracting via `TarArchiveInputStream` + standard `Files.newOutputStream(scratch.resolve(e.getName()))` wrote outside `confinedScratch` (`tarEscaped=true`, `linkNowExists=true`). `KernelHound` caught `3–4` `FORBID_DISK_IO` violations (`openat` symlink escape, `write`, `access`). `ZipFile.getEntry("../outside-zipslip.txt")` preserved raw un-normalized entry name. `ENOSPC` threw `IOException: No space left on device` leaving a **0-byte partial file** (`partialExists=true partialSize=0`); `EIO` threw `IOException: Input/output error`. | Expected low-level stream API design: `TarArchiveInputStream` does not perform extraction or path validation itself, and `TarArchiveOutputStream` does not unlink the output file when `write` fails with `ENOSPC`. Callers must enforce `toRealPath()` containment + `NOFOLLOW_LINKS` + atomic temp-file rename. |
| **3** | `org.apache.httpcomponents.client5:httpclient5:5.7` | **Secure Default (Cross-Authority Redirect Refusal) & Silent `EPIPE` Retry** | **Positive control** (security) / **Lifecycle note** (`EPIPE` retry) | `hc5-client-lifecycle-clean`: `0` violations (FD leaks `0`, platform thread leaks `0`, **native thread leaks `0`**). Cross-port `302` redirect with `Authorization: Bearer ...` returned **`r2=302:redirecting redirHits=1 trapHits=0 authAtTrap=null`**. `hc5-read-econnreset` threw `SocketException: Connection reset`. `hc5-write-epipe` returned **`unexpected-ok=ok-tier13-ok injected=1`**. `hc5-connect-barrier` returned `arrived=1 out=ok-tier13-ok`. | Verified via `javap -c`: `DefaultRedirectStrategy.isRedirectAllowed(...)` checks `isSameAuthority(target, newTarget)` and returns `false` if the request contains `Authorization`, `Cookie`, or any `Header.isSensitive()` header. On `EPIPE`, default idempotent `GET` retry succeeded silently on the second attempt. |
| **4** | `org.eclipse.jetty:jetty-client:12.1.16` | **Positive Control (Auth Strip on Cross-Origin 302) & Async Selector Faults** | **Positive control** (`0` lifecycle violations) | `jetty-client-lifecycle-clean`: `0` violations (FD leaks `0`, platform thread leaks `0`, **native thread leaks `0`**). Cross-port `302` followed with **`s1=200 s2=200 redirHits=1 trapHits=1 authAtTrap=null`**. Default `onlyWithinScopeTasks(true)` missed selector-thread I/O (`FaultNotTriggeredException`); adding `.includeUnboundThreads(true)` triggered both `ECONNRESET` (`ExecutionException: java.io.EOFException`) and `EPIPE` (`ExecutionException: org.eclipse.jetty.io.EofException: Broken pipe`). | Jetty strips `Authorization` on cross-authority redirects (less strict than `httpclient5:5.7`, which refuses to follow the redirect altogether when sensitive headers are present). Selector-thread socket I/O runs outside caller `tid` scope binding. |

### Clean Lifecycle & Native Thread Checks (`forbidNativeThreadLeaks(true)`)

| Probe | Result | FD Leaks | Platform Thread Leaks | Native Thread Leaks |
| --- | --- | ---: | ---: | ---: |
| `hc5-client-lifecycle-clean` | `PASS` (`0` violations) | `0` | `0` | `0` |
| `jetty-client-lifecycle-clean` | `PASS` (`0` violations) | `0` | `0` | `0` |
| `h2-tcp-lifecycle` | `PASS` (`0` violations) | `0` | `0` | `0` |
| `h2-tcp-connect-barrier` | `arrived=1 out=OK:42` | — | — | — |
| `h2-enospc` / `h2-eio` | Both caught `JdbcSQLNonTransientException [90028-260]` | — | — | — |

---

## 2. End-to-End Dogfood: `sbob resilience-inventory` -> `KernelHound` -> `sbob resilience-coverage`

### 2.1 Artifact Resolution (`build/scratch/tier13/libs/`)

Resolved `16` runtime JARs from `repo1.maven.org` covering the 4 Tier 13 roots (`httpclient5-5.7.jar`, `httpcore5-5.5.1.jar`, `httpcore5-h2-5.5.1.jar`, `commons-compress-1.28.0.jar`, `commons-io-2.20.0.jar`, `commons-codec-1.19.0.jar`, `commons-lang3-3.18.0.jar`, `jetty-client-12.1.16.jar`, `jetty-http-12.1.16.jar`, `jetty-io-12.1.16.jar`, `jetty-util-12.1.16.jar`, `jetty-alpn-client-12.1.16.jar`, `jetty-compression-common-12.1.16.jar`, `jetty-compression-gzip-12.1.16.jar`, `slf4j-api-2.0.20.jar`, `h2-2.6.260.jar`).

### 2.2 `sbob resilience-inventory` Timings & Outcomes

| Target | Flags | Exit Code | Elapsed | Output |
| --- | --- | ---: | ---: | --- |
| `httpclient5-5.7.jar` | `--target <jar>` | `12` | `1,205 ms` | `ERR_MISSING_ENTRYPOINT_CONTRACT` |
| `httpclient5-5.7.jar` | `--target <jar> --entry-class ...` | `20` | `1,230 ms` | `ERR_UNSUPPORTED_CLASSFILE_VERSION` (major `52`, expected `65..69`) |
| `commons-compress-1.28.0.jar` | `--target <jar>` | `20` | `1,208 ms` | `ERR_UNSUPPORTED_CLASSFILE_VERSION` (major `52`, expected `65..69`) |
| `jetty-client-12.1.16.jar` | `--target <jar>` | `12` | `1,177 ms` | `ERR_MISSING_ENTRYPOINT_CONTRACT` |
| `jetty-client-12.1.16.jar` | `--target <jar> --entry-class ...` | `20` | `1,682 ms` | `ERR_UNSUPPORTED_CLASSFILE_VERSION` (major `61`, expected `65..69`) |
| `h2-2.6.260.jar` | `--target <jar>` | `20` | `1,237 ms` | `ERR_UNSUPPORTED_CLASSFILE_VERSION` (major `55`, expected `65..69`) |
| `libs/` combined dir | `--target <dir>` | `20` | `1,805 ms` | `ERR_UNSUPPORTED_CLASSFILE_VERSION` (major `52`, expected `65..69`) |
| `wrapper-extracted/` (`BOOT-INF/classes` + `BOOT-INF/lib`) | `--extracted-root <dir>` | `14` | `2,955 ms` | `ERR_UNBOUND_REFLECTION_OR_ESCAPE` (`SecurityUtils#lookupGetSecurityManager()`) |
| **`wrapper-app/classes/`** (JDK 25 classes only) | `--classpath-dir <dir> --entry-class Tier13ProbeV2` | **`0`** | **`363 ms`** | **`5,325 B` JSON** (`6` resourceSites, `0` tx, `2` concurrencySites) |

`wrapper-app/classes` ranked `Tier13ProbeV2$MockHttpServer#<init>` (`ServerSocket#<init>`) as `NO_LOCAL_CLOSE_FOUND`, `Tier13ProbeV2#<clinit>` (`Executors#newFixedThreadPool`) as `UNBOUNDED_QUEUE` + `NAMED_THREAD_FACTORY_MISSING`, and the `DriverManager.getConnection` / `Files.newInputStream` / `Files.newOutputStream` sites as `RETURNED_TO_CALLER`.

### 2.3 `KernelHound` JSONL Recording & `sbob resilience-coverage`

- **Default run (no manual flush):** exited `0`, **`events/` directory completely empty** (zero JSONL written).
- **Manual reflection flush run (`Tier13ProbeV2`, PID `2768319`):** wrote `tier13-2768319.jsonl` (`22,747 B`, `101` records: `85` `observation`, `4` `violation`, `3` `fault_delivered`, `4` `scope_open`, `4` `scope_close`, `1` `session_end`, `truncated=false`).
- **`sbob resilience-coverage --format markdown`** (exit `0`):
  - `platformThreadCheck`: `CHECKED_CLEAN`
  - `nativeThreadCheck`: `CHECKED_CLEAN`
  - Witness attribution: `SCOPED_WITNESS=0`, `SHARED_ASYNC_WITNESS=0`, **`UNATTRIBUTED_AMBIENT=83`**, `JDK_IMPLICIT_PLUMBING=3`, `OUT_OF_MODEL_ESCAPE=2`.
  - Resources: **`6/6 UNEXERCISED`**; Concurrency sites: **`2/2 UNEXERCISED`**; Recommendations: `6` priority-`4` items.

---

## 3. KernelHound & `sbob resilience-*` Friction / Bugs Found (Actionable for `m3-hunt-fixes`)

1. **`HIGH` — `ResilienceSuiteRecorder` drops 100% of events in non-JUnit JVMs:** `flushIfConfigured()` is `internal` and only called by `TestProfilerTestPlanCleanupListener` (JUnit 5). There is no JVM shutdown hook and no public `flush()` API, so standalone harnesses silently produce zero JSONL output.
2. **`HIGH` — `sbob resilience-coverage` attributed `0` `SCOPED_WITNESS` despite `83/85` observations having `scopeId > 0`:** `observation` records in JSONL contain `['afterScopeClose', 'fdKind', 'isVirtual', 'logicalThreadId', 'path', 'policyEligibility', 'schemaVersion', 'scopeId', 'syscall', 'syscallNumber', 'tid', 'type']` with **no `matchedFrame` / caller**, leaving all `6/6` resources and `2/2` concurrency sites reported as `UNEXERCISED` and all `83` scoped observations bucketed as `UNATTRIBUTED_AMBIENT`.
3. **`HIGH` — `sbob resilience-inventory` cannot scan any of the 4 OSS library JARs directly:**
   - Rejects classfile majors `52` (Java 8: `httpclient5`, `commons-compress`), `55` (Java 11: `h2`), and `61` (Java 17: `jetty-client`) with `ERR_UNSUPPORTED_CLASSFILE_VERSION (20)` (`expected 65..69`).
   - Requires `Main-Class` / `--entry-class` (`ERR_MISSING_ENTRYPOINT_CONTRACT (12)`), and `--entry-class` is omitted from `resilience-inventory --help`.
   - Fails closed with `ERR_UNBOUND_REFLECTION_OR_ESCAPE (14)` on `BOOT-INF/lib` even though `resilience-inventory` is explicitly advisory-only (`policyEligibility=false`).
   - Duplicates error tag prefix in stderr (`[ERR_UNSUPPORTED_CLASSFILE_VERSION (20)] [ERR_UNSUPPORTED_CLASSFILE_VERSION (20)]`).
4. **`MEDIUM` — `TestInspectorPrewarm` synthetic events leak into `tier13-<pid>.jsonl`:** `scopeId=0`, `tid=0`, `threadName="prewarm"` records (`observation` `write` `DB_SOCKET` and `fault_delivered` `EIO`) plus a `scopeId=0` `INSPECTION_TIMEOUT` on `connect` polluted the event log.
5. **`MEDIUM` — `FORBID_EXTERNAL_NETWORK` false positive on `127.0.0.1` loopback:** `IoBoundarySpec.confinedScratch(...)` flagged loopback HTTP connections to `127.0.0.1:<mockPort>` as `FORBID_EXTERNAL_NETWORK` (`External network access to 127.0.0.1:...`) unless `IoBoundarySpec.clientLifecycle(ports)` explicitly allowlisted the ports.
6. **`MEDIUM` — JDK runtime metadata `FORBID_DISK_IO` noise in `confinedScratch`:** `httpclient5` emitted violations on `${java.home}/conf/security/policy/unlimited/*`, `lib/security/cacerts`, `conf/net.properties`, and `lib/tzdb.dat`; `jetty-client` emitted violations on `/proc/cgroups`, `/proc/self/mountinfo`, `/proc/self/cgroup`, and `${java.home}/lib/jfr/{default,profile}.jfc`.
7. **`LOW` — `TestSupervisorLauncher` fails on wildcard or relative `java.class.path` entries:** spawning `TestSupervisorDaemonMain` threw `ClassNotFoundException` until every JAR in `-cp` was expanded to an absolute path.
8. **`LOW` — `NAMED_THREAD_FACTORY_MISSING` false positive & RTA false edge:** `resilience-inventory` flagged `Executors.newFixedThreadPool(POOL_SIZE, r -> new Thread(r, "tier13-mock-http"))` as `NAMED_THREAD_FACTORY_MISSING`, and the `ERR_UNBOUND_REFLECTION_OR_ESCAPE` witness on `wrapper-extracted/` linked `IdleConnectionEvictor.<init>(..., ThreadFactory, ...)` to unrelated `org.eclipse.jetty.util.thread.QueuedThreadPool#newThread`.
