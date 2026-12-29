---
title: "Add fail-closed per-process enforcement readiness triage to XrayReport and xray-diff"
severity: "MEDIUM"
status: "open"
dependencies:
  - "issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi"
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

**Context:** `sbob xray` surfaces raw capability risks, guarantee gaps, and library attributions, but operators still have to manually synthesize whether a target process is a clean candidate for per-process enforcement (`NO_EXEC`, `NO_NETWORK`, `READ_ONLY_FS`, `NO_NATIVE_FFI`). Because `URL#openStream`/`openConnection` over-approximations (`issue-20261228-190134-184-fix-sbob-xray-java-net-url-sink-over-approximation-causi`) inflate `JVM_EFFECT_NET_CONNECT_TCP` and `ENV_AND_NET_EXFIL_PAIR` flags, readiness classification should land after that noise fix and be calibrated against real scan outputs before locking the public API.

**Needed:** Add a pure, derived per-process enforcement readiness analyzer to `:sbob:core`, expose it through `XrayReport`, `XrayReportJsonCodec`, `XrayReportRenderer`, `xray-report.html`, and `XrayReportDiffer` / `XrayDiffRenderer`, and gate it with unit tests and PITest mutation coverage.

### Hard Invariants

1. **Pure derived view (zero schema breakage on legacy inputs):**
   - Compute `XrayReport.enforcementReadiness()` purely from existing `XrayReport` fields rather than storing mutable cached state.
   - In `XrayReportJsonCodec`, when `"enforcementReadiness"` is present, accept it only if it is a JSON object — explicitly reject both non-object values **and** `JsonNull`. Keep legacy JSON reports omitting the key valid.
2. **Closed control enum (`EnforcementControl`):**
   - Four closed controls: `NO_EXEC`, `NO_NETWORK`, `READ_ONLY_FS`, `NO_NATIVE_FFI`, with exhaustive `when` expressions (no `else ->`).
3. **Advisory posture & compact HTML:**
   - Surface `runsAsRoot` as advisory posture metadata without conflating it with static capability blockers.
   - Render 4 compact status pills (one per `EnforcementControl`) above the fold in `xray-report.html`.
4. **Diff regression detection (`XrayReportDiffer` & `XrayDiffRenderer`):**
   - Add `readinessDiffs` and `hasReadinessRegression` to `XrayDiffModels` / `XrayReportDiffer`, triggering on upward rank transitions and `NON_JVM_IMAGE_CONTENT` / `nonJvmFileCount: 0 -> >0`.
   - Emit SARIF rule `SBOB_XRAY_READINESS_REGRESSION` in `XrayDiffRenderer`.
5. **Binary API & mutation testing:**
   - Update `sbob/core/api/core.api` via `./gradlew updateKotlinAbi` and enroll `EnforcementReadinessAnalyzer*` in PITest in `sbob/core/build.gradle.kts`.

### Proposed Tiering (Validate Against Real Reports Before Locking `core.api`)

> Run the candidate 7-tier ranking below against 2–3 real `sbob xray` JSON reports (starting with `:demos:vulnerable-web-app:bootJar` plus a Spring Boot and Micronaut classpath) and attach the observed distribution before freezing `sbob/core/api/core.api` and acceptance tests. Adjust tier boundaries if real reports collapse into one bucket or turn into noise.

- Rank `6` — `INCOMPLETE_SCAN`: missing/unscanned required artifacts or unresolved scan metadata (proposed exclusion: route `-agentlib:` / `-agentpath:` `UNRESOLVED_IMAGE_JVM_PATH` to Rank 5 on `NO_NATIVE_FFI` and Rank 2 on the other controls).
- Rank `5` — `APP_OR_POSTURE_BLOCKED`: direct application capability use or posture blockers.
- Rank `4` — `SHADED_OR_UNATTRIBUTED_BLOCKED`: shaded, fat-jar, or unattributed call paths requiring the control.
- Rank `3` — `LIBRARY_ONLY_BLOCKED`: third-party library-only blockers (`>= 1`), reporting `clinitBlockerCount` vs. `nonClinitBlockerCount`.
- Rank `2` — `OPAQUE_NATIVE_UNVERIFIED`: unverified native boundaries (JNI/FFM/native libs).
- Rank `1` — `CANDIDATE_WITH_STATIC_CAVEATS`: no direct/shaded/library/opaque blockers, but static caveats exist (e.g., `ISOLATED_PER_JAR_ANALYSIS` and `NON_JVM_IMAGE_CONTENT_UNSCANNED` when `subject != "<image>"`).
- Rank `0` — `STATICALLY_CLEAN`: zero blockers and zero caveats under static analysis (static readiness only, not runtime proof).

### Acceptance Criteria

- [ ] Candidate tiering validated against 2–3 real `sbob xray` JSON reports (sample outputs summarized in the PR) and tier boundaries adjusted if needed before locking `core.api`.
- [ ] `EnforcementControl`, `ControlReadinessStatus`, and `EnforcementReadinessAnalyzer` implemented in `:sbob:core` with exhaustive `when` matching.
- [ ] `XrayReportJsonCodec` rejects both non-object JSON and `JsonNull` for `"enforcementReadiness"`, while still loading legacy reports that omit the key.
- [ ] `runsAsRoot` surfaced as advisory metadata.
- [ ] `XrayReportDiffer` computes `readinessDiffs` / `hasReadinessRegression` (including `nonJvmFileCount: 0 -> >0`) and emits SARIF rule `SBOB_XRAY_READINESS_REGRESSION`.
- [ ] `xray-report.html` renders 4 compact status pills with no layout regression.
- [ ] Architecture specs updated in `docs/architecture/proposal-sbob-dependency-xray.md` and `docs/architecture/proposal-sbob-xray-diff.md`.
- [ ] `sbob/core/api/core.api` updated and PITest covers `EnforcementReadinessAnalyzer*`.
- [ ] Verification passes: `./gradlew updateKotlinAbi :sbob:core:test :sbob:core:pitest :sbob:cli:test :sbob:core:check :sbob:cli:check validateDocRefs validateBacklog`.

---
<!-- id: issue-20261228-200541-845-add-fail-closed-per-process-enforcement-readiness-triage  file: issue-20261228-200541-845-add-fail-closed-per-process-enforcement-readiness-triage.md -->
