# OSS Bug-Hunt Findings (Tier 14: SVG, YAML, Zip4j, SQLite-JDBC & PR #1088 Resilience Pipeline Validation)

Status: research note (`last_verified: 2027-01-02`).

This note records the **second Wave C dogfood run** of the resilience pipeline (`sbob resilience-inventory` -> `KernelHound` with `forbidNativeThreadLeaks(true)` and `-Dmazewall.kernelhound.resilience.out=...` -> `sbob resilience-coverage`) on `master` `67424ec5b` (includes PR [`#1088`](https://github.com/Pilleo/mazewall/pull/1088) `fix(kernelhound,sbob): resolve Tier 13 resilience pipeline and launcher friction`) against **4 fresh Tier 14 Maven Central targets**:

1. `org.apache.xmlgraphics:batik-transcoder:1.20`
2. `org.yaml:snakeyaml:2.7`
3. `net.lingala.zip4j:zip4j:2.12.0`
4. `org.xerial:sqlite-jdbc:3.55.0.0`

All downloaded JARs (`26` runtime JARs + `batik-codec-1.20.jar`), scratch harnesses (`Tier14Probe.java`, `Tier14MidWriteProbe.java`), JSON inventories, JSONL events, and coverage reports stayed strictly inside gitignored `build/scratch/tier14/`. **Zero** external issues, PRs, or comments were filed.

Earlier tiers live in [`oss-bug-hunt-findings-tier1-tier2.md`](oss-bug-hunt-findings-tier1-tier2.md) through [`oss-bug-hunt-findings-tier13.md`](oss-bug-hunt-findings-tier13.md); the security-hunting guide lives in [`testing-profiler-target-strategy.md`](testing-profiler-target-strategy.md).

---

## 1. Executive Findings Triage (At a Glance)

*(Distinguishes real library findings, secure defaults, caller-responsibility hazards, and clean controls. All runs executed on Linux `7.3.8-x64v3-xanmod1` `x86_64` with Oracle GraalVM OpenJDK `25.0.4.1.1+1` and `KernelHound.isUserNotifSupported() = true`.)*

| # | Library & Version | Category | Severity / Blast Radius | Evidence Summary | Root Cause / Exact Behavior |
| --- | --- | --- | --- | --- | --- |
| **1** | `org.xerial:sqlite-jdbc:3.55.0.0` | **Security (Dangling-Symlink DB Escape — CWE-59)** & **Ambient Native Extraction / `execve`** | **Medium** (when DB directory is writable by another actor or accepts untrusted paths) | `sqlite-dangling-symlink-db`: pre-check `preExists=false preIsLink=true`; `DriverManager.getConnection("jdbc:sqlite:.../sym.db")` created and synced `../outside/escaped.db` (`escapedExists=true linkNowExists=true`). `KernelHound` caught `34` `FORBID_DISK_IO` violations (`openat`, `pread64`, `pwrite64`, `fsync`). `sqlite-forbid-native-load` caught `FORBID_NATIVE_LIBRARY_LOAD` on `/tmp/sqlite-3.55.0.0-...-libsqlitejdbc.so` (`openat`), `FORBID_DISK_IO` (`415` violations), and `FORBID_PROCESS_EXEC` (`jspawnhelper` -> `uname`, `20` total across session). `sqlite-clean` passed with `0` violations (FD leaks `0`, platform thread leaks `0`, **native thread leaks `0`**). `sqlite-wal-ENOSPC` & `sqlite-wal-EIO` both threw `SQLiteException: [SQLITE_READONLY]` with `injected=1`, `walExists=true`, and `0` FD leaks. | SQLite opens DB paths without `O_NOFOLLOW` or root containment verification, following dangling symlinks outside `confinedScratch`. On first load, `sqlite-jdbc` extracts `libsqlitejdbc.so` + `.lck` into `/tmp` and spawns `uname` via `jspawnhelper`. Under `ENOSPC`/`EIO` injected on WAL write, SQLite mapped the failure cleanly to `SQLITE_READONLY` with zero leaked descriptors. |
| **2** | `org.apache.xmlgraphics:batik-transcoder:1.20` | **Secure Defaults (XXE/SSRF/LFI Blocked)**, **Missing `batik-codec` POM Dep**, & **AWT Font/X11 FD Leaks** | **Positive control** (security) / **Packaging & lifecycle note** | `batik-ssrf-loopback`: `PASS violations=0`, `trapHits=0` (`TranscoderException: Could not access the current document URL when trying to load an external resource http://127.0.0.1:.../trap.svg`). `batik-lfi-symlink`: `PASS violations=0` (same refusal on `file://` symlink). `batik-xxe-lfi`: **`canary.txt hits: 0`** in `events-2944383.jsonl` (XXE blocked). Without `batik-codec-1.20.jar`, `PNGTranscoder` threw `Could not write PNG file because no WriteAdapter is availble`; adding `batik-codec-1.20.jar` produced `198 B` / `199 B` PNGs. `batik-clean-svg` hit `590` `FORBID_DISK_IO` violations (`~/.sdkman/...`, `/etc/*-release`, FontConfig/X11) and `22` `FD_LEAK_DETECTED` records on `/usr/share/fonts/truetype/*.ttf` and an X11 abstract unix socket (`batik` also triggered `libX11`/`libXext`/`libXi` `FORBID_NATIVE_LIBRARY_LOAD`). | Default Batik `1.20` resource security blocks external HTTP and `file://` references when no base document URL is set and disables external entity reads. However, `batik-transcoder`'s runtime POM omits `batik-codec`, and headless AWT/FontConfig retains TTF and X11 descriptors past scope close (standard JVM AWT singleton caching, reported as `FD_LEAK_DETECTED` if a scope enables `forbidFdLeaks(true)`). |
| **3** | `net.lingala.zip4j:zip4j:2.12.0` | **Positive Control (Zip-Slip, Dangling/Live Symlink Refusal, Wrong-Password FD Hygiene & Safe `ENOSPC`/`EIO` Rollback)** | **Positive control** | `zip4j-clean`: `PASS violations=0` (FD leaks `0`, platform thread leaks `0`, **native thread leaks `0`**). `zip4j-zipslip`: `REJECTED(ZipException: illegal file name that breaks out of the target directory: ../outside/zipslip-escaped.txt)`, `escaped=false`. `zip4j-dangling-symlink`: `preExists=false preIsLink=true`, `REJECTED(ZipException: Cannot extract regular file to a path that is an existing symlink: escape.txt)`, `escapedExists=false`. `zip4j-live-symlink`: `REJECTED(ZipException: illegal file name that breaks out of the target directory: escape.txt)`, `targetContent=ORIGINAL`. `zip4j-wrong-password-fd`: `PASS violations=0` (`10/10` failed cleanly). Both `openat` and mid-write (`skipOccurrences(1)`) `ENOSPC`/`EIO` encrypted append probes caught `ZipException` (`No space left on device` / `Input/output error`) with **`sizeBefore=173 sizeAfter=173 validAfter=true`** (zero truncation!). | Zip4j `2.12.0` validates both lexical traversal (`../`) and existing symlinks (live and dangling) before extraction, cleans up descriptors on repeated wrong-password failures, and preserves the original encrypted archive intact when append writes fail with `ENOSPC` or `EIO`. (The `1–3` `FORBID_DISK_IO` violations on rejection probes came from opening/inspecting the zip/target path outside strict allowlists, not from escaping.) |
| **4** | `org.yaml:snakeyaml:2.7` | **Positive Control (Safe Default Global Tag Rejection)** | **Positive control** | `snakeyaml-clean`: `PASS violations=0` (FD leaks `0`, platform thread leaks `0`, **native thread leaks `0`**). `snakeyaml-default-tags`: `new Yaml()` rejected both `!!javax.script.ScriptEngineManager` and `!!java.net.URL` (`ComposerException: Global tag is not allowed`); `SafeConstructor` matched. Opt-in permissive `TagInspector` allowed constructing `java.net.URL` (`result=OK(URL)` with `0` network/DNS violations for `new URL(...)`). Default `LoaderOptions.getMaxAliasesForCollections() = 50`. `ENOSPC` on `FileWriter` dump failed cleanly on `openat` (`partialExists=false`). | SnakeYAML `2.x` fails closed against arbitrary global tags by default via `TagInspector` and caps alias expansion at `50`. Caller-configured permissive `TagInspector` re-opens class construction as documented. |

### Clean Lifecycle & Native Thread Checks (`forbidNativeThreadLeaks(true)`)

| Probe | Result | FD Leaks | Platform Thread Leaks | Native Thread Leaks |
| --- | --- | ---: | ---: | ---: |
| `snakeyaml-clean` | `PASS` (`0` violations) | `0` | `0` | `0` |
| `zip4j-clean` | `PASS` (`0` violations) | `0` | `0` | `0` |
| `zip4j-wrong-password-fd` | `PASS` (`0` violations) | `0` | `0` | — |
| `sqlite-clean` | `PASS` (`0` violations) | `0` | `0` | `0` |
| `sqlite-wal-ENOSPC` / `sqlite-wal-EIO` | `PASS` (`0` violations, `SQLITE_READONLY`) | `0` | — | — |
| `sqlite-futex-contention` | `ContentionBudgetResult` within `100,000` budget (`4` workers, `2` warmup, `5` measured) | — | — | — |

---

## 2. End-to-End Dogfood: PR #1088 Verification (`sbob resilience-inventory` -> `KernelHound` -> `sbob resilience-coverage`)

### 2.1 PR #1088 Fixes Verified Live

| Tier 13 Issue | PR #1088 Fix | Tier 14 Live Verdict |
| --- | --- | --- |
| Non-JUnit JVMs dropped 100% of JSONL events | JVM shutdown hook auto-flush in `ResilienceSuiteRecorder` | **Verified fixed.** Running `Tier14Probe` with `-Dmazewall.kernelhound.resilience.out=...` and **zero** manual reflection flush automatically wrote `events-2944383.jsonl` (`39.0 MB`, `20,649` records, `truncated=false`, `droppedObservationCount=0`). |
| `TestInspectorPrewarm` synthetic events leaked into JSONL | `ResilienceSuiteRecorder.withSuppressedRecording` | **Verified fixed.** `prewarm/tid=0/scope=0` record count in `events-2944383.jsonl`: **`0`** (down from Tier 13). |
| `sbob resilience-inventory` rejected Java 8/11/17 JARs & missing `Main-Class` | Advisory root scan + legacy classfile relaxation | **Verified fixed.** `batik-transcoder-1.20.jar` (`major=52`, exit `0`, `1,002 ms`), `snakeyaml-2.7.jar` (`major=52..53`, exit `0`), and `zip4j-2.12.0.jar` (`major=52`, exit `0`, `1,805 ms`) all scanned directly with no `Main-Class` and no `--entry-class`! |
| `ERR_UNBOUND_REFLECTION_OR_ESCAPE (14)` aborted advisory scans | Downgraded to advisory `blindSpots` entries | **Verified fixed.** Recorded `2` `DYNAMIC_CLASS_FOR_NAME` entries for Batik (`PNGTranscoder#getWriteAdapter`, `TIFFTranscoder#getWriteAdapter`) and `3` for SnakeYAML (`Constructor`, `CustomClassLoaderConstructor`) while exiting `0`. |
| Doubled stderr error prefix `[ERR_...] [ERR_...]` | Deduplicated error formatting | **Verified fixed.** Both failing inventory commands below emitted a single `[ERR_... (code)]` prefix. |
| `--entry-class` missing from `--help` | Updated `CliHelpRenderer` | **Verified fixed.** `sbob resilience-inventory --help` documents `--entry-class`, advisory-only mode, and library JARs without `Main-Class`. |
| `NAMED_THREAD_FACTORY_MISSING` false positive on explicit `ThreadFactory` | Updated bytecode hygiene check | **Verified fixed.** `zip4j-2.12.0.jar`'s `Executors#newSingleThreadExecutor(ThreadFactory)` reported only `UNBOUNDED_QUEUE` (no false `NAMED_THREAD_FACTORY_MISSING`). |
| `observation` JSONL records lacked `stackTrace` | Bounded `stackTrace` emission | **Partially fixed.** `11,821 / 11,848` observations now carry structured `stackTrace` arrays (`className`, `methodName`, `fileName`, `lineNumber`), lifting `SHARED_ASYNC_WITNESS` from `0` -> `1,634` and `OUT_OF_MODEL_ESCAPE` from `2` -> `10,187` — **but `SCOPED_WITNESS` remained `0`** (see Remaining Friction #1). |

### 2.2 `sbob resilience-inventory` Results (`build/scratch/tier14/libs/`)

| Target | Classfile Major | Exit Code | Elapsed | Size / Summary |
| --- | --- | ---: | ---: | --- |
| `batik-transcoder-1.20.jar` | `52` (Java 8) | **`0`** | `1,002 ms` | `3,178 B` (`3` resourceSites, `0` concurrencySites, `8` blindSpots incl. `2` `DYNAMIC_CLASS_FOR_NAME`) |
| `snakeyaml-2.7.jar` | `52..53` (Java 8/9 MR) | **`0`** | — | `1,726 B` (`0` resourceSites, `0` concurrencySites, `9` blindSpots incl. `3` `DYNAMIC_CLASS_FOR_NAME`) |
| `zip4j-2.12.0.jar` | `52` (Java 8) | **`0`** | `1,805 ms` | `11,708 B` (`16` resourceSites, `1` concurrencySite `UNBOUNDED_QUEUE`, `6` blindSpots) |
| `sqlite-jdbc-3.55.0.0.jar` | `52` (Java 8) | **`15`** | `2,334 ms` | `[ERR_UNMODELED_NATIVE_METHOD (15)] Unmodeled ACC_NATIVE method org/sqlite/core/NativeDB#_close()V` |
| `libs/` (directory of JARs) | mixed | **`12`** | `563 ms` | `[ERR_MISSING_ENTRYPOINT_CONTRACT (12)] No classes found in archive for advisory resilience inventory` |
| `classes/` (`Tier14Probe`) | `69` (Java 25) | **`0`** | — | `10` resourceSites, `0` tx, `0` concurrencySites |

### 2.3 `sbob resilience-coverage` Result (`Tier14Probe`)

- Command: `sbob resilience-coverage --inventory build/scratch/tier14/inv-probe.json --events build/scratch/tier14/events-2944383.jsonl --format markdown` (exit `0`)
- Witness Attribution Summary:
  - **`SCOPED_WITNESS`: `0`**
  - `SHARED_ASYNC_WITNESS`: `1,634` (up from `0` in Tier 13)
  - `UNATTRIBUTED_AMBIENT`: `12` (down from `83` in Tier 13)
  - `JDK_IMPLICIT_PLUMBING`: `20`
  - `OUT_OF_MODEL_ESCAPE`: `10,187` (up from `2` in Tier 13)
- Thread Leak Summary: `platformThreadCheck: UNCHECKED`, `nativeThreadCheck: UNCHECKED` (caused by missing `scope_open` records — see Friction #1).
- Resources: `8` sites flagged `LEAK_DETECTED` (false positive — see Friction #2), `2` sites `UNEXERCISED`.

---

## 3. Remaining KernelHound & `sbob resilience-*` Friction Items

1. **`HIGH` — `beginIoBoundary(spec)` records `scopeId=0` and emits zero `scope_open` events (`SCOPED_WITNESS=0`):**
   - `IoBoundaryCompanionInspection.kt:147` is the only call site of `ResilienceSuiteRecorder.recordScopeOpen(...)`, and `KernelHound` has no public `beginIoBoundary(scopeId, spec)` overload.
   - As a result, all `11,848` observations and all `17` `scope_close` records in `events-2944383.jsonl` had `scopeId=0` and zero `scope_open` records were emitted.
   - Downstream impact in `sbob resilience-coverage`: **`SCOPED_WITNESS` stayed `0`** (despite `11,821/11,848` observations carrying full `stackTrace` arrays from PR #1088), and `platformThreadCheck`/`nativeThreadCheck` both reported `UNCHECKED` even though `snakeyaml-clean`, `zip4j-clean`, `sqlite-clean`, and `batik-clean-svg` all enabled `forbidThreadLeaks(true)` + `forbidNativeThreadLeaks(true)`.
2. **`HIGH` — `sbob resilience-coverage` false-positive `LEAK_DETECTED`:**
   - All `8` resource sites marked `LEAK_DETECTED` (`Fix detected FD leak`) in `coverage.md` belonged to scopes with `0` FD leaks (`sqlite-forbid-native-load`, `sqlite-clean`, `sqlite-dangling-symlink-db`, `sqlite-wal-ENOSPC`/`EIO`, and `zip4j-zipslip`/`dangling-symlink`/`live-symlink`). The reconciler should distinguish `FD_LEAK_DETECTED` from non-leak violations (`FORBID_DISK_IO`, `FORBID_NATIVE_LIBRARY_LOAD`, etc.).
3. **`MEDIUM` — `sbob resilience-inventory` fails closed on `ERR_UNMODELED_NATIVE_METHOD (15)` in advisory mode:**
   - PR #1088 relaxed `ERR_UNBOUND_REFLECTION_OR_ESCAPE (14)` to advisory `blindSpots`, but `sqlite-jdbc-3.55.0.0.jar` still aborted with exit `15` on `org/sqlite/core/NativeDB#_close()V`. Advisory `resilience-inventory` should record unmodeled `ACC_NATIVE` methods as advisory blind spots too (while keeping `analyze()` fail-closed).
4. **`MEDIUM` — `sbob resilience-inventory --target <dir-of-jars>` returns `ERR_MISSING_ENTRYPOINT_CONTRACT (12)`:**
   - Passing a directory containing JARs (`build/scratch/tier14/libs`) reports `No classes found in archive for advisory resilience inventory` because directory mode only inspects loose `.class` files.
5. **`LOW` — `-Dmazewall.kernelhound.resilience.out=<existing-dir>` writes `<dir>-<pid>.jsonl` in the parent directory:**
   - Passing `build/scratch/tier14/events` (an existing directory) produced `build/scratch/tier14/events-2944383.jsonl` instead of `build/scratch/tier14/events/events-<pid>.jsonl`.
6. **`LOW` — `ResilienceSuiteRecorder` stdout/file size on noisy AWT scopes:**
   - `batik`'s `590 + 6,620` `FORBID_DISK_IO` violations produced a `39.0 MB` JSONL file for one short run. Consider optional per-rule/per-path deduplication or a summary mode for discovery runs.
