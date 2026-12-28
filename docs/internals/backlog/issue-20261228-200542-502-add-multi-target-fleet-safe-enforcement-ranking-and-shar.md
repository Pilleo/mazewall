---
title: "Add multi-target fleet safe-enforcement ranking and shared-blocker hotspot matrix (sbob xray-fleet)"
severity: "MEDIUM"
status: "open"
dependencies:
  - "issue-20261228-200541-845-add-fail-closed-per-process-enforcement-readiness-triage"
component: "sbob"
target_files:
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/DependencyXrayModels.kt"
  - "sbob/core/api/core.api"
  - "sbob/core/build.gradle.kts"
  - "sbob/cli/src/main/kotlin/io/mazewall/sbob/cli/SbobCli.kt"
  - "sbob/cli/src/main/kotlin/io/mazewall/sbob/cli/internal/CliArgsParser.kt"
  - "sbob/cli/src/main/kotlin/io/mazewall/sbob/cli/internal/CliCommandExecutor.kt"
  - "sbob/cli/src/main/kotlin/io/mazewall/sbob/cli/internal/CliXrayOptionsSupport.kt"
  - "docs/architecture/proposal-sbob-dependency-xray.md"
target_symbols:
  - "SbobCli"
  - "CliArgsParser"
  - "CliCommandExecutor"
  - "CliXrayOptionsSupport"
open_questions: false
---

# [MEDIUM] Add multi-target fleet safe-enforcement ranking and shared-blocker hotspot matrix (sbob xray-fleet)

**Context:** Single-target `sbob xray` readiness (tracked in `issue-20261228-200541-845-add-fail-closed-per-process-enforcement-readiness-triage`) tells an operator whether one JVM service or image can safely adopt `NO_EXEC`, `NO_NETWORK`, `READ_ONLY_FS`, or `NO_NATIVE_FFI`. In a multi-service fleet, teams need a deterministic way to rank the easiest enforcement wins first and identify which shared third-party libraries block the largest number of services.

**Needed:** Add `XrayFleetModels.kt`, `XrayFleetAnalyzer.kt`, and `XrayFleetRenderer.kt` in `:sbob:core` and expose the `sbob xray-fleet` subcommand in `:sbob:cli`.

### Design & Edge-Case Invariants

1. **Core components & formats:**
   - Add `XrayFleetModels.kt`, `XrayFleetAnalyzer.kt`, and `XrayFleetRenderer.kt` in `:sbob:core`.
   - Support `XrayFleetFormat` values: `TEXT`, `MARKDOWN`, and `JSON` (do **not** add CSV output).
2. **Deterministic ranking:**
   - Produce a deterministic lexicographic target ranking both with and without `--control <EnforcementControl>`, with stable tie-breaking by target identifier so output never depends on filesystem enumeration order.
3. **Shared-Blocker Hotspot Ledger:**
   - Aggregate blocker coordinates across fleet members and compute `soleBlockerTargetCount` (how many targets would drop to zero blockers for that control if the single shared blocker were removed/fixed).
   - Strip `@<location>` / `#<n>` suffixes **only** when `DUPLICATE_COORDINATE_IN_SCAN` is present; preserve exact coordinates otherwise so distinct artifacts are never collapsed.
4. **Fail-closed input handling & resource caps:**
   - Explicitly reject symlinks using `LinkOption.NOFOLLOW_LINKS` **before** reading or calling `XrayReportJsonCodec.parse(text)` (do not rely on `readPath`, which omits `NOFOLLOW_LINKS`).
   - Enforce caps: `MAX_FLEET_REPORTS = 500`, `MAX_FLEET_TOTAL_BYTES = 256 MiB`, and `32 MiB` per individual report file.
   - Return `ERR_SBOB_INTEGRITY_VERIFICATION_FAILED` (exit code `21`) when any member report is incomplete or fails validation unless `--allow-partial` is explicitly passed.
5. **CLI surface (`sbob xray-fleet`):**
   - Syntax: `sbob xray-fleet (--report <json>... | --reports-dir <dir>) [--control <control>] [--format <TEXT|MARKDOWN|JSON>] [--output <file>] [--allow-partial]`.
   - Reuse existing CLI option parsing, error handling, and output helpers in `CliArgsParser`, `CliCommandExecutor`, and `CliXrayOptionsSupport`.
6. **Binary API & mutation testing:**
   - Update `sbob/core/api/core.api` via `./gradlew updateKotlinAbi`.
   - Enroll `XrayFleetAnalyzer*` in PITest in `sbob/core/build.gradle.kts`.

### Acceptance Criteria

- [ ] `XrayFleetModels`, `XrayFleetAnalyzer`, `XrayFleetRenderer`, and `XrayFleetFormat` (`TEXT`, `MARKDOWN`, `JSON` only) implemented in `:sbob:core`.
- [ ] Deterministic lexicographic ranking verified with and without `--control`, independent of input order.
- [ ] Shared-Blocker Hotspot Ledger computes `soleBlockerTargetCount` and strips `@<location>` / `#<n>` suffixes only when `DUPLICATE_COORDINATE_IN_SCAN` is present.
- [ ] Symlinks rejected explicitly via `LinkOption.NOFOLLOW_LINKS` before `XrayReportJsonCodec.parse(text)`.
- [ ] Resource caps enforced (`MAX_FLEET_REPORTS = 500`, `MAX_FLEET_TOTAL_BYTES = 256 MiB`, `32 MiB` per file).
- [ ] Incomplete/invalid members fail with `ERR_SBOB_INTEGRITY_VERIFICATION_FAILED` (21) unless `--allow-partial` is set.
- [ ] `sbob xray-fleet` wired in `SbobCli`, `CliArgsParser`, `CliCommandExecutor`, and `CliXrayOptionsSupport`.
- [ ] Architecture spec updated in `docs/architecture/proposal-sbob-dependency-xray.md`.
- [ ] `sbob/core/api/core.api` updated and PITest covers `XrayFleetAnalyzer*`.
- [ ] Verification passes: `./gradlew updateKotlinAbi :sbob:core:test :sbob:core:pitest :sbob:cli:test :sbob:core:check :sbob:cli:check validateDocRefs validateBacklog`.

---
<!-- id: issue-20261228-200542-502-add-multi-target-fleet-safe-enforcement-ranking-and-shar  file: issue-20261228-200542-502-add-multi-target-fleet-safe-enforcement-ranking-and-shar.md -->
