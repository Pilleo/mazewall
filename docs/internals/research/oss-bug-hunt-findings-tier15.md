# OSS Bug-Hunt Findings (Tier 15: Spring `@Transactional`, Jdbi3, Unirest, Mime4j & PR #1093/#1095 Resilience Pipeline Validation)

Status: research note (`last_verified: 2027-01-02`).

This note records **Hunt Loop Iteration 1 (Tier 15)** validating the resilience pipeline (`sbob resilience-inventory` -> `KernelHound` with `forbidFdLeaks(true)`, `forbidThreadLeaks(true)`, `forbidNativeThreadLeaks(true)`, and `-Dmazewall.kernelhound.resilience.out=<existing-dir>` -> `sbob resilience-coverage`) on `master` `cf8293b58` (includes PR #1093 `fix(sbob): harden resilience witness classification, native blind spots, and jar dir target` and PR #1095 `fix(kernelhound): close Tier 14 session/recorder gaps and parameterize SafepointALot tests`).

All downloaded Maven Central JARs, scratch Java harnesses (`Tier15SpringTxApp.java`, `Tier15JdbiProbe.java`, `Tier15HttpAndMimeProbe.java`, `Tier15CleanControl.java`), JSON inventories, JSONL event logs, and coverage reports stayed strictly inside gitignored `build/scratch/tier15/`. **Zero** external issues, PRs, or comments were filed.

Earlier tiers live in [`oss-bug-hunt-findings-tier1-tier2.md`](oss-bug-hunt-findings-tier1-tier2.md) through [`oss-bug-hunt-findings-tier14.md`](oss-bug-hunt-findings-tier14.md).

---

## 1. Executive Findings Triage (At a Glance)

*(All runs executed on Linux `x86_64` with Oracle GraalVM OpenJDK `25.0.4.1.1+1` and `KernelHound.isUserNotifSupported() = true`. Fresh libraries verified zero duplicate occurrences in Tiers 1–14: `org.jdbi:jdbi3-core`, `com.konghq:unirest-java-core`, `org.apache.james:apache-mime4j-core`.)*

| # | Target & Exact Versions | Category | Severity / Blast Radius | Evidence Summary | Root Cause / Exact Behavior |
| --- | --- | --- | --- | --- | --- |
| **1** | **Spring `@Transactional` App Fixture** (`spring-tx:7.1.1`, `spring-jdbc:7.1.1`, `spring-context:7.1.1`, `HikariCP:7.1.0`, `h2:2.6.260`) | **Pool Poisoning on Non-`08xxx` `ECONNRESET`** + **Tx Misconfiguration Demonstrations** | **Medium–High** (runtime outage within HikariCP's `500 ms` `aliveBypassWindowMs` after TCP reset on H2) | `spring-tx-happy-assert`: `violations=0`, `bal1=900 bal2=600`. `spring-tx-readonly-write-begin`: `BEGIN_HANDLE scopeId=3 skipped=false`, `bal1Before=900 bal1After=950 (writeSucceeded=true)`. `spring-tx-requires-new-begin`: `outcome=IllegalStateException bal1RolledBack=true auditDelta=1`, `KernelHound` caught `FD_LEAK_DETECTED x2, THREAD_LEAK_DETECTED x2` (2nd HikariCP conn + H2 TCP thread). `spring-tx-self-invoke-bypass`: `txActive=false` (proxy bypassed). `spring-tx-external-webhook`: `status=200 webhookHits=1`, `1` violation (`JVMCI-native Co`, false positive — see §3 #1). Faults: `spring-h2-ECONNRESET` threw `CannotCreateTransactionException`; immediate `recoveryErr` threw `DataAccessResourceFailureException` with `Database is already closed [90121-260]`; `spring-h2-ETIMEDOUT` hit the same dead pooled connection (`90121-260`). `spring-file-ENOSPC` & `spring-file-EIO` failed cleanly with `FileSystemException`. | H2's client driver maps socket `ECONNRESET` to `JdbcSQLNonTransientConnectionException` SQLState `90121` (not `08xxx`). `HikariCP:7.1.0`'s `ProxyConnection` does not auto-evict on `90121`, so subsequent immediate borrows receive the dead connection. Declarative `@Transactional(readOnly = true)` does not block JDBC writes on H2, and self-invocation (`this.innerTransactionalMethod`) bypasses the CGLIB proxy (`txActive=false`). |
| **2** | `org.jdbi:jdbi3-core:3.56.0` (+ `HikariCP:7.1.0`, `h2:2.6.260`) | **Pool Poisoning Reproduction Under Mid-Tx `ECONNRESET`** / **Clean Tx Rollback Control** | **Medium** (pool recovery gap via H2 SQLState `90121`) / **Positive control** (rollback) | `jdbi-clean-tx`: `violations=0`. `jdbi-rollback-tx`: `afterRb=150 violations=0`. `jdbi-midtx-ECONNRESET`: `TransactionException: Failed to start transaction`; both `postQueryErr1` and `postQueryErr2` threw `ConnectionException` wrapping `JdbcSQLNonTransientConnectionException: Database is already closed [90121-260]` (`ProxyConnection.close()` -> `clearWarnings()` also added a `Suppressed` `90121-260`). `jdbi-midtx-ETIMEDOUT` and its `postQueryErr` continued borrowing the same closed connection (`90121-260`). | Jdbi3 cleanly rolls back on runtime exception with zero FD/thread/native-thread leaks. After `ECONNRESET`, Jdbi properly closes/returns the connection via `ConnectionFactory.closeConnection`, but H2's SQLState `90121` prevents immediate HikariCP eviction. |
| **3** | `com.konghq:unirest-java-core:4.14.0` | **Default Cross-Origin `302` Redirect (CWE-918 SSRF)** / **Safe `Authorization` Strip & Retry** | **Medium** (when fetching attacker-controlled URLs that return `302`) / **Positive control** (auth stripping) | `unirest-clean-get`: `violations=0`. `unirest-302-redirect`: `status=200 body=TRAP trapHits=1 authForwardedToTrap=null`. `unirest-write-ECONNRESET` and `unirest-write-ETIMEDOUT` (with `includeUnboundThreads(true)` targeting JDK `HttpClient`'s `SelectorManager` thread): both returned `outcome=NO_EX`. | Unirest `4.14.0` delegates to JDK `HttpClient`, which follows cross-origin `302` redirects by default (SSRF vector) while properly stripping `Authorization` across origins. Both injected write faults completed without uncaught exceptions (keep-alive/idempotent `GET` recovery). |
| **4** | `org.apache.james:apache-mime4j-core:0.8.16` | **Positive Control (Nesting Depth Cap, Clean Parse, Safe `ENOSPC`)** | **Positive control** | `mime4j-clean-parse`: `parts=2 violations=0`, surfaced verbatim `rawDisposition=attachment; filename="../../outside/evil.txt"` (caller must sanitize). `mime4j-nested-200` (200 nested multipart boundaries): rejected with `MaxNestingDepthLimitException: Maximum nesting depth limit (64) exceeded`. `mime4j-write-ENOSPC`: clean `FileSystemException: No space left on device`. | `MimeConfig.DEFAULT` enforces a 64-level multipart nesting depth cap, avoiding stack overflow or unbounded recursion on deeply nested inputs. Raw `Content-Disposition` filenames are passed through verbatim, leaving path-traversal sanitization to the caller. |
| **5** | `org.xerial:sqlite-jdbc:3.55.0.0` (Tier 14 regression check) | **Regression Validation (PR #1093)** | **Verified fixed** | `sbob resilience-inventory --target build/scratch/tier15/libs/sqlite-jdbc-3.55.0.0.jar` exited **`0`** (previously `15`) with `resourceSites=6`, `blindSpots=67` (`61` `UNMODELED_NATIVE_METHOD` entries). | Advisory `resilience-inventory` now records unmodeled `ACC_NATIVE` methods as blind spots instead of failing closed. |

### Clean Control Verification (`Tier15CleanControl.java` via `beginIoBoundary`)

| Probe | `beginIoBoundary` `scopeId` | `SCOPED_WITNESS` | `platformThreadCheck` | `nativeThreadCheck` | Resource Site State |
| --- | --- | ---: | --- | --- | --- |
| `tier15-clean-control-begin` | `2` (non-zero) | `2` (`0` other kinds) | **`CHECKED_CLEAN`** | **`CHECKED_CLEAN`** | `LEAK_CHECKED_CLEAN` |

---

## 2. Resilience Pipeline Metrics & Tier 14 Regression Validation (PR #1093 + #1095)

### 2.1 End-to-End 3-Domain Spring Fixture (`sbob resilience-inventory` -> `KernelHound` -> `sbob resilience-coverage`)

- Inventory (`build/scratch/tier15/inv-spring.json`, exit `0`):
  - **Resources:** `1` (`AccountService#writeReceiptFile`, `TRY_WITH_RESOURCES_OR_LOCAL_CLOSE`)
  - **Transactions:** `6` (`innerTransactionalMethod`, `readOnlyWithWriteSink` with `readOnly: true`, `transfer`, `transferWithExternalWebhook` with `riskTags: ["EXTERNAL_NETWORK_IN_TX"]`, `transferWithRequiresNewAndRollback` with `riskTags: ["NESTED_REQUIRES_NEW_IN_TX"]`, `AuditService#recordAudit` with `propagation: "REQUIRES_NEW"`)
  - **Concurrency:** `1` (`Executors#newSingleThreadExecutor(ThreadFactory)`, `hygieneTags: ["UNBOUNDED_QUEUE"]`)
  - **Blind spots:** `5`
- Runtime Events (`build/scratch/tier15/events/resilience-events-3202035.jsonl`, `656 KB`, `truncated=false`):
  - `recordTypes`: `scope_open=5`, `observation=199`, `scope_close=5`, `violation=5`, `fault_delivered=3`, `session_end=1`
  - `scopeIds`: `[2, 3, 4, 5, 6, 7, 9, 10]` (**zero `scopeId=0` records**)
- Coverage Report (`build/scratch/tier15/coverage-spring.md`, exit `0`):
  - Witness attribution: **`SCOPED_WITNESS=95`**, `SHARED_ASYNC_WITNESS=0`, `UNATTRIBUTED_AMBIENT=3`, `JDK_IMPLICIT_PLUMBING=0`, `OUT_OF_MODEL_ESCAPE=104`
  - Resources: `1` site **`LEAK_CHECKED_CLEAN`** (`0` false-positive `LEAK_DETECTED`)
  - Transactions: `3` `EXERCISED_HAPPY_PATH_ONLY`, `3` `FAULT_INJECTED_VIOLATION` (see §3 #2)
  - Concurrency: `1` `STATIC_ONLY`

### 2.2 Tier 14 Regression Table

| Tier 14 Issue | PR Fix | Tier 15 Live Verdict |
| --- | --- | --- |
| `beginIoBoundary(spec)` recorded `scopeId=0`, zero `scope_open`, `SCOPED_WITNESS=0` | PR #1095 | **Verified fixed.** `BEGIN_HANDLE scopeId=3 skipped=false`, `scope_open=5`, zero `scopeId=0` records, **`SCOPED_WITNESS=95`** on Spring run and **`2`** on clean control. |
| `ThreadLeakSummary` reported `UNCHECKED` despite `forbidThreadLeaks`/`forbidNativeThreadLeaks` | PR #1095 | **Verified fixed.** Clean control reports `platformThreadCheck: CHECKED_CLEAN` and `nativeThreadCheck: CHECKED_CLEAN`; Spring run reports `LEAK_DETECTED` (active check, no longer `UNCHECKED`). |
| False-positive `LEAK_DETECTED` on resource sites in non-leak scopes | PR #1093 | **Verified fixed.** `0` false-positive `LEAK_DETECTED`; `writeReceiptFile` and `writeClean` both report `LEAK_CHECKED_CLEAN`. |
| `sbob resilience-inventory` aborted with exit `15` on `sqlite-jdbc-3.55.0.0.jar` (`ERR_UNMODELED_NATIVE_METHOD`) | PR #1093 | **Verified fixed.** Exited **`0`**, `blindSpots=67` including `61` `UNMODELED_NATIVE_METHOD` entries (e.g. `org/sqlite/core/NativeDB#_close()V`). |
| `sbob resilience-inventory --target <dir-of-jars>` exited `12` | PR #1093 | **Verified fixed.** `--target build/scratch/tier15/libs` exited **`0`** (`resourceSites=16`, `txBoundaries=1`, `concurrencySites=14`, `blindSpots=56`, `unmodeledNative=36`). |
| `-Dmazewall.kernelhound.resilience.out=<existing-dir>` wrote `<dir>-<pid>.jsonl` in parent | PR #1095 | **Verified fixed.** Wrote inside the existing directory: `build/scratch/tier15/events/resilience-events-3202035.jsonl` and `events-clean/resilience-events-3204077.jsonl`. |

---

## 3. New `KernelHound` & `sbob resilience-*` Friction Items Discovered

1. **`HIGH` — `NativeTaskSnapshot` false-positive `NATIVE_THREAD_LEAK_DETECTED` on GraalVM libjvmci compiler thread (`'JVMCI-native Co'`):**
   - **Location:** `kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/NativeTaskSnapshot.kt:50-75` (`JVM_WORKER_COMM_ALLOWLIST`).
   - **Repro:** Run `Tier15SpringTxApp` on Oracle GraalVM OpenJDK `25.0.4.1.1+1` with `forbidNativeThreadLeaks(true)`. During `spring-tx-external-webhook`, GraalVM lazily spawned native compiler thread `'JVMCI-native Co'` (`tid=3202626`).
   - **Impact:** Emitted `NATIVE_THREAD_LEAK_DETECTED` (`processGlobal = true`), causing `nativeThreadCheck: LEAK_DETECTED` and marking `transferWithExternalWebhook` as violated even though zero application native threads leaked.
   - **Suggested fix:** Add `"JVMCI-native Co"` (and any other 15-byte-truncated GraalVM/JVMCI worker comm prefix verified on JDK 25) to `JVM_WORKER_COMM_ALLOWLIST`.

2. **`HIGH` — `ResilienceCoverageReconciler` mislabels non-faulted violations as `FAULT_INJECTED_VIOLATION`:**
   - **Location:** `sbob/core/src/main/kotlin/dev/mazewall/sbob/core/ResilienceCoverageReconciler.kt:396-399` and `:558`.
   - **Repro:** In `coverage-spring.md`, `transferWithExternalWebhook`, `transferWithRequiresNewAndRollback`, and `AuditService#recordAudit` all had `Fault Errnos: -` (no fault was injected in those scopes), yet all three were classified as `FAULT_INJECTED_VIOLATION`.
   - **Root cause:** `finalizeScopeTransactions` sets `acc.violationInFaultedScope = true` whenever `hasViolations && scopeKey in acc.scopes` without checking `scope.faultErrnos.isNotEmpty()`.
   - **Suggested fix:** Introduce a distinct `HAPPY_PATH_VIOLATION` (or `VIOLATION_DETECTED`) state when `hasViolations && scope.faultErrnos.isEmpty()`, reserving `FAULT_INJECTED_VIOLATION` for scopes with injected faults.

3. **`MEDIUM` — Standalone `KernelHound.withFaultVoid(...)` `fault_delivered` events carry no `stackTrace` or `scope_open`, leaving `Fault Errnos: -`:**
   - **Location:** `kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/ResilienceSuiteRecorder.kt:212` and `:526`; `SyscallFaultCoordinator.kt:55`.
   - **Repro:** `Tier15SpringTxApp` injected `ECONNRESET` (`scopeId=7`), `ENOSPC` (`scopeId=9`), and `EIO` (`scopeId=10`) via standalone `KernelHound.withFaultVoid(...)`. All 3 `fault_delivered` JSONL records were written with `scopeId` and `target`, **but zero `stackTrace` and no enclosing `scope_open`**, so `coverage-spring.md` reported `Fault Errnos: -`, `Happy Path Only: true` for `writeReceiptFile`, and recommended `"Add fault injection for resource path"`.
   - **Suggested fix:** Emit a bounded `stackTrace` array on `fault_delivered` records (or document that faults must run inside an `IoBoundary` scope for coverage attribution).

4. **`MEDIUM` — `sbob resilience-inventory` misses non-`@Transactional` -> `@Transactional` self-invocation proxy bypass:**
   - **Location:** `sbob/core/src/main/kotlin/dev/mazewall/sbob/core/internal/ResilienceBytecodeScanner.kt:112-135`.
   - **Repro:** `AccountService#selfInvokeBypass` (non-annotated) calls `this.innerTransactionalMethod(id, amount)` (`@Transactional`). At runtime `TransactionSynchronizationManager.isActualTransactionActive()` returned `false`. Yet `inv-spring.json` reported `selfInvocationTargets: []` on `innerTransactionalMethod`.
   - **Root cause:** `selfInvocationTargets` and `POTENTIAL_PROXY_BYPASS_SELF_INVOCATION` are only populated inside `if (txMeta != null && ...)`, ignoring non-transactional callers invoking an annotated `@Transactional` method on `this`.

5. **`LOW` — `FaultNotTriggeredException` near-miss preview shows raw binary `8B` payload on mismatched `connectToPort`:**
   - **Repro:** In `Tier15HttpAndMimeProbe`, running `SyscallMatchers.connectToPort(primaryPort)` against a warm JDK `HttpClient` keep-alive pool emitted `candidates=1, nearMisses=1, Last near miss: hex=01 00 00 00 00 00 00 00 (8B)` (an `eventfd` wakeup write rather than a TCP `connect`). Adding a hint that keep-alive connection pools may bypass `connect()` would improve diagnosis UX.
