---
title: "Add fail-closed per-process enforcement readiness triage to XrayReport and xray-diff"
severity: "MEDIUM"
status: "open"
dependencies:
  - "issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi"
  - "issue-20261228-190135-264-collapse-xray-report-html-guarantee-gap-list-inside-deta"
component: "sbob"
target_files:
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/DependencyXrayModels.kt"
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/XrayDiffModels.kt"
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/XrayReportDiffer.kt"
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayReportRenderer.kt"
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayReportJsonCodec.kt"
  - "sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/XrayDiffRenderer.kt"
  - "sbob/core/src/main/resources/io/mazewall/sbob/core/xray-report.html"
  - "sbob/core/api/core.api"
  - "sbob/core/build.gradle.kts"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/XrayLoaderAndRendererPitestTest.kt"
  - "sbob/core/src/test/kotlin/io/mazewall/sbob/core/XrayDiffAndCodecPitestTest.kt"
  - "sbob/cli/src/test/kotlin/io/mazewall/sbob/cli/SbobCliXrayTest.kt"
  - "sbob/cli/src/test/kotlin/io/mazewall/sbob/cli/SbobCliXrayDiffTest.kt"
  - "docs/architecture/proposal-sbob-dependency-xray.md"
  - "docs/architecture/proposal-sbob-xray-diff.md"
target_symbols:
  - "XrayReport"
  - "XrayReportDiffer"
  - "XrayReportRenderer"
  - "XrayReportJsonCodec"
  - "XrayDiffRenderer"
open_questions: false
---

# [MEDIUM] Add fail-closed per-process enforcement readiness triage to XrayReport and xray-diff

**Context:** `sbob xray` surfaces raw capability risks, guarantee gaps, and library attributions, but operators still have to manually synthesize whether a target process is a clean candidate for per-process enforcement (`NO_EXEC`, `NO_NETWORK`, `READ_ONLY_FS`, `NO_NATIVE_FFI`). Because `URL#openStream`/`openConnection` over-approximations (`issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi`) and an uncollapsed HTML guarantee-gap banner (`issue-20261228-190135-264-collapse-xray-report-html-guarantee-gap-list-inside-deta`) obscure the real signal, teams lack a single deterministic, fail-closed readiness classification that also catches enforcement regressions in `xray-diff`.

**Needed:** Add a pure, derived per-process enforcement readiness analyzer to `:sbob:core`, expose it through `XrayReport`, `XrayReportJsonCodec`, `XrayReportRenderer`, `xray-report.html`, and `XrayReportDiffer` / `XrayDiffRenderer`, and gate it with unit tests and PITest mutation coverage.

### Design & Edge-Case Invariants

1. **Pure derived view (zero schema breakage on legacy inputs):**
   - Compute `XrayReport.enforcementReadiness()` purely from existing `XrayReport` fields rather than storing mutable cached state.
   - In `XrayReportJsonCodec`, when `"enforcementReadiness"` is present, accept it only if it is a JSON object — explicitly reject both non-object values **and** `JsonNull` (fail closed instead of silently ignoring null/corrupt payloads). Verify round-trip compatibility when omitted on legacy JSON reports.
2. **Closed control enum (`EnforcementControl`):**
   - Four closed controls: `NO_EXEC`, `NO_NETWORK`, `READ_ONLY_FS`, `NO_NATIVE_FFI`.
   - Use exhaustive `when` expressions with no `else ->` branch on sealed/enum types.
3. **Strictly monotonic 7-tier `ControlReadinessStatus` (highest rank wins):**
   - Rank `6` — `INCOMPLETE_SCAN`: missing/unscanned required artifacts or unresolved scan metadata, **excluding** `-agentlib:` / `-agentpath:` `UNRESOLVED_IMAGE_JVM_PATH` (routed below so agent flags are never mislabeled as generic scan failures).
   - Rank `5` — `APP_OR_POSTURE_BLOCKED`: direct application capability use or posture blockers, including `-agentlib:` / `-agentpath:` `UNRESOLVED_IMAGE_JVM_PATH` on `NO_NATIVE_FFI`.
   - Rank `4` — `SHADED_OR_UNATTRIBUTED_BLOCKED`: shaded, fat-jar, or unattributed call paths requiring the control.
   - Rank `3` — `LIBRARY_ONLY_BLOCKED`: any count `>= 1` of third-party library-only blockers. Record `clinitBlockerCount` and `nonClinitBlockerCount`, plus a note distinguishing static initializer (`<clinit>`) vs. reachable runtime blockers and per-JAR vs. whole-app scope.
   - Rank `2` — `OPAQUE_NATIVE_UNVERIFIED`: unverified native boundaries (JNI/FFM/native libs) and `-agentlib:` / `-agentpath:` `UNRESOLVED_IMAGE_JVM_PATH` on `NO_EXEC`, `NO_NETWORK`, and `READ_ONLY_FS`.
   - Rank `1` — `CANDIDATE_WITH_STATIC_CAVEATS`: no direct/shaded/library/opaque blockers, but static caveats exist — explicitly including `ISOLATED_PER_JAR_ANALYSIS` (closing the cross-JAR inheritance hole) and `NON_JVM_IMAGE_CONTENT_UNSCANNED` when `subject != "<image>"` (e.g., Spring loader skips on `--jar`).
   - Rank `0` — `STATICALLY_CLEAN`: zero blockers and zero caveats under static analysis (still explicitly labeled as static readiness, not runtime proof).
4. **Advisory posture:**
   - Emit `runsAsRoot` as an advisory posture flag alongside readiness results without conflating it with static capability blockers.
5. **Diff regression detection (`XrayReportDiffer` & `XrayDiffRenderer`):**
   - Add `readinessDiffs` and `hasReadinessRegression` to `XrayDiffModels` / `XrayReportDiffer`.
   - `hasReadinessRegression` must trigger on any upward rank transition, AND must flag `NON_JVM_IMAGE_CONTENT` / `nonJvmFileCount: 0 -> >0` even when reflection caveats were already present in the baseline.
   - Emit SARIF rule `SBOB_XRAY_READINESS_REGRESSION` in `XrayDiffRenderer`.
6. **Compact HTML rendering:**
   - Keep `xray-report.html` additions compact: render 4 status pills (one per `EnforcementControl`) above the fold without re-expanding the guarantee-gap wall.
7. **Binary API & mutation testing:**
   - Update `sbob/core/api/core.api` via `./gradlew updateKotlinAbi`.
   - Enroll `EnforcementReadinessAnalyzer*` in PITest configuration in `sbob/core/build.gradle.kts`.

### Acceptance Criteria

- [ ] `EnforcementControl`, `ControlReadinessStatus`, and `EnforcementReadinessAnalyzer` implemented in `:sbob:core` with exhaustive `when` matching.
- [ ] `XrayReportJsonCodec` rejects both non-object JSON and `JsonNull` for `"enforcementReadiness"`, while still loading legacy reports that omit the key.
- [ ] `-agentlib:` / `-agentpath:` `UNRESOLVED_IMAGE_JVM_PATH` maps to Rank 5 on `NO_NATIVE_FFI` and Rank 2 on the other three controls.
- [ ] `ISOLATED_PER_JAR_ANALYSIS` and `NON_JVM_IMAGE_CONTENT_UNSCANNED` (with `subject != "<image>"`) map to Rank 1 (`CANDIDATE_WITH_STATIC_CAVEATS`).
- [ ] `LIBRARY_ONLY_BLOCKED` triggers for any blocker count `>= 1` and reports `clinitBlockerCount` and `nonClinitBlockerCount`.
- [ ] `runsAsRoot` surfaced as advisory metadata.
- [ ] `XrayReportDiffer` computes `readinessDiffs` / `hasReadinessRegression` (including `nonJvmFileCount: 0 -> >0` under pre-existing reflection caveats) and emits SARIF rule `SBOB_XRAY_READINESS_REGRESSION`.
- [ ] `xray-report.html` renders 4 compact status pills with no layout regression.
- [ ] Architecture specs updated in `docs/architecture/proposal-sbob-dependency-xray.md` and `docs/architecture/proposal-sbob-xray-diff.md`.
- [ ] `sbob/core/api/core.api` updated and PITest covers `EnforcementReadinessAnalyzer*`.
- [ ] Verification passes: `./gradlew updateKotlinAbi :sbob:core:test :sbob:core:pitest :sbob:cli:test :sbob:core:check :sbob:cli:check validateDocRefs validateBacklog`.

---
<!-- id: issue-20261228-200541-845-add-fail-closed-per-process-enforcement-readiness-triage  file: issue-20261228-200541-845-add-fail-closed-per-process-enforcement-readiness-triage.md -->
