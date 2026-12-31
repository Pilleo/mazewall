---
status: proposal
owner_packages: ["dev.mazewall.sbob.core", "dev.mazewall.sbob.cli", "dev.mazewall.sbob.gradle"]
last_verified: 2026-12-29
---

# SBoB X-Ray Capability Lockfile & PR Diff Guard (`sbob xray-diff`) — Design Specification

* **Document ID:** `docs/architecture/proposal-sbob-xray-diff.md`
* **Status:** Approved
* **Related Specs & ADRs:** [proposal-sbob-dependency-xray.md](proposal-sbob-dependency-xray.md), [proposal-sbob-static-generator.md](proposal-sbob-static-generator.md), [security-model.md](security-model.md)
* **Touched Modules:** `:sbob:core`, `:sbob:cli`, `:sbob:gradle-plugin`

---

## 1. Intent & Why

Phase 1 (`sbob xray`) established an offline, zero-dependency scanner producing a vocal **Capability Nutrition Label** (`XrayReport`) for JARs, directories, rootfs trees, and OCI/Docker container images. Layering on top of `XrayReport` JSON with zero new external dependencies and zero changes to `:sbob:schema`, **`sbob xray-diff`** (and the Gradle `xrayDiffSbob` task) provides a **Capability Lockfile & CI PR Escalation Guard**.

Instead of requiring teams to manually inspect full X-Ray dumps on every Renovate/Dependabot PR or container rebuild, teams commit their baseline `xray-baseline.json` and run `sbob xray-diff` in CI. It surfaces only *capability regressions and newly introduced high-impact surface* — with exact witnesses — while keeping static blind-spot disclaimers visible on every output so **"NO ESCALATION"** never reads as **"guaranteed safe"**.

---

## 2. Public API (`:sbob:core`)

1. **Strict Lockfile JSON Deserializer (`XrayReport.fromJson` / `XrayReport.readJson`):**
   - Backed by internal `XrayReportJsonCodec` enforcing a 32 MiB input size bound (`MAX_JSON_BYTES = 32L * 1024L * 1024L`).
   - Validates root/nested object structures, exact JSON value types, required fields, and enum values (`XrayCompleteness`, `XrayArtifactRole`, `JvmEffect`, `XrayRiskFlag`, `XrayGuaranteeGapCode`, `XrayGuaranteeGapSeverity`).
   - Decodes optional `analyzerVersion` / `catalogSha256` (legacy lockfiles omitting them decode as `null`), optional witness `sourceFile` (validated basename; unsafe values fail closed with `ERR_INVALID_INPUT`), optional positive `lineNumber`, optional `reachability` (`"APP_REACHABLE"` / `"PRESENT_IN_JAR_ONLY"`; unknown values fail closed), optional `callChainLocations` (validated `SourceFile` or `SourceFile:line` with `line > 0`, or `null`), optional artifact `appReachableEffects`, and optional report `appPackagePrefixes`.
   - Fails closed with `SbobFailureException(ExitCode.ERR_INVALID_INPUT, ...)` on missing files, oversized payloads, malformed JSON, unknown enum values, or wrong field types.
   - Guarantees lossless round-trip parity with `XrayReport.toJson()`.
   - When `"enforcementReadiness"` is present, requires a JSON object (explicitly rejecting both `JsonNull` and non-object values, validating inner `runsAsRootAdvisory` / `controls` fields) while keeping legacy lockfiles that omit `"enforcementReadiness"` valid.
2. **Diff Models (`dev.mazewall.sbob.core.XrayDiffModels.kt`):**
   - `XrayDiffFormat`: `TEXT`, `MARKDOWN`, `JSON`, `SARIF`.
   - `XrayArtifactDiffStatus`: `ADDED`, `REMOVED`, `ESCALATED`, `CHANGED_NO_ESCALATION`.
   - `XrayArtifactDiff`: per-artifact delta across versions, SHA-256 digests, roles, effects, `<clinit>` effects, risk flags, env vars, full/dynamic env flags, system properties, `--enable-native-access`, bundled native libraries, cross-JAR high-impact references, guarantee gap codes, focused witnesses, and `isEscalated`.
   - `XrayImagePostureDiff`: container runtime posture delta (`runsAsRootEscalated`, `shellWrappedEntrypointEscalated`, `addedJvmFlags`, `removedJvmFlags`, `addedEnvVarNames`, `entrypointChanged`, `cmdChanged`, user/JDK changes).
   - `XrayControlReadinessDiff`: per-`EnforcementControl` baseline/candidate `ControlReadinessTier`, added/removed blockers, and `regressed` flag (`candidateTier.rank > baselineTier.rank`).
   - `XrayProvenanceDiff`: `baselineAnalyzerVersion`, `candidateAnalyzerVersion`, `baselineCatalogSha256`, `candidateCatalogSha256`, and derived `hasDrift` (also captures composite `catalogSha256` drift from union-only `--extra-sinks`).
   - `XrayDiffReport`: completeness regression status, unanalyzed counts, posture diff, `readinessDiffs`, `nonJvmFileCountEscalated`, `provenanceDiff`, `policyAudit: XrayPolicyAuditSummary? = null`, `appPackagePrefixes: List<String> = emptyList()` (preserving 12-arg, 14-arg, and 15-arg binary-compat constructors), added global gaps, candidate guarantee gaps, canonical `artifactDiffs`, `unchangedArtifactCount`, derived `hasReadinessRegression` / `hasEscalation` / `escalatedArtifactCount`, and `render(format)` / `toText()` / `toMarkdown()` / `toJson()` / `toSarif()`.
3. **Dual-File Advisory Policy (`dev.mazewall.sbob.core.XrayPolicy`, `internal/XrayPolicyLoader.kt`):**
   - Strictly separated from the raw lockfile/baseline (`xray-lock.json` / `sbob-xray-baseline.json`) and never weakens `SbobGenerator`. Parsed via `BoundedYamlConfigLoader.parseDocuments` (`NOFOLLOW_LINKS`, `MAX_POLICY_BYTES = 1 MiB`, strict UTF-8, single mapping doc, `version: 1`, strict key allowlists, non-blank control/BiDi-free `artifact`, `reason`, and `omitPaths` fields; fails closed with `ERR_INVALID_CONFIGURATION`).
   - `ignore` rules (`XrayPolicyIgnoreRule(artifactPattern, capabilities, reason)`) expand shorthands: `NET` → 5 `JVM_EFFECT_NET_*` effects, `FS` → `JVM_EFFECT_FS_READ` + `JVM_EFFECT_FS_WRITE_MUTATE`, `NATIVE` → `JVM_EFFECT_NATIVE_LIB_LOAD` + `JVM_EFFECT_FFI_DOWNCALL`, `EXEC` / `PROCESS` → `JVM_EFFECT_PROCESS_EXEC`, and `ENV` → `ENV_READ` (`XrayPolicyLoader.ENV_READ_CAPABILITY`), plus exact `JvmEffect` (prefixed or unprefixed) and exact `XrayRiskFlag` names.
   - `omitPaths` uses a linear, non-backtracking two-pointer `*` wildcard matcher to trim matching witness frames without stripping effects, `<clinit>` effects, risk flags, or guarantee gaps.
   - `XrayPolicyAuditSummary(suppressedCount, suppressedEntries, omittedWitnessCount)` records deduplicated `XrayPolicySuppressedEntry(artifactId, capability, reason)` transparency across Text, Markdown, JSON, SARIF, and GitHub summaries.
4. **Diff Engine (`dev.mazewall.sbob.core.XrayReportDiffer`):**
   - `diff(baseline, candidate): XrayDiffReport`
   - `diffJsonFiles(baselinePath, candidatePath)`
   - `diffAgainstJar`, `diffAgainstDirectory`, `diffAgainstFiles(baselinePath, files, subjectName, options)`, `diffAgainstImage`, `diffAgainstRootfsDir` (returning `Pair<XrayReport, XrayDiffReport>`).
   - Preserves all 7 existing overloads and adds explicit `policy: XrayPolicy?` overloads for each. Never mutates `baseline` or `candidate`; evaluates `readinessDiffs` against an ephemeral filtered candidate copy so policy-suppressed effects do not falsely trigger `hasReadinessRegression` while `DUPLICATE_CLASS_BYTECODE_DIVERGENCE` and unsuppressed signals remain escalating.

---

## 3. Escalation Semantics

- **Global / Scan-Level Escalation:**
  - `completenessRegressed`: `COMPLETE_WITH_STATIC_LIMITATIONS` → `PARTIAL_UNVERIFIED`.
  - `candidateUnanalyzedCount > baselineUnanalyzedCount`.
  - `hasReadinessRegression`: any `EnforcementControl` transitioned to a strictly higher `ControlReadinessTier.rank` (excluding `0 -> 1` solely from adding a second benign JAR introducing `ISOLATED_PER_JAR_ANALYSIS`), or `nonJvmFileCountEscalated` (only when both reports carry `imageContext` and `nonJvmFileCount: 0 -> >0`). Emits SARIF rule `SBOB_XRAY_READINESS_REGRESSION` (`warning` for Rank 1, `error` for Rank >= 2 or `nonJvmFileCountEscalated`). Loaded JSON `enforcementReadiness` payloads are strictly validated (complete unique `controls`, non-null inner fields) and authoritatively recomputed at runtime.
  - `imagePostureDiff.hasEscalation`: `runsAsRoot` flipped `false` → `true`, `shellWrappedEntrypoint` flipped `false` → `true`, or new `detectedJvmFlags` appeared (only compared against `baseline.imageContext` when baseline also has `imageContext`, avoiding false root flags when comparing jar-only vs image scans).
  - Newly added global gaps (`<scan>`, `<image>`, or non-analyzed artifact subjects) whose severity is `WARNING` or `INCOMPLETE` (including `DUPLICATE_CLASS_BYTECODE_DIVERGENCE`). `APP_REACHABILITY_APPROXIMATE` (`LIMITATION`) never degrades readiness or escalates diffs.
  - **Non-escalating provenance drift:** `provenanceDiff` records changes in `analyzerVersion` or `catalogSha256` (including legacy `null` -> non-`null` and composite digests produced by `--extra-sinks`) and never sets `hasEscalation = true` on its own.
- **Advisory Policy Application (`XrayPolicy`):**
  - Suppresses matching `addedEffects`, `addedClinitEffects`, `addedRiskFlags`, and `ENV_READ` (`addedEnvVars` / `readsFullEnvEscalated` / `hasDynamicEnvEscalated`) per artifact and records every suppression in `policyAudit.suppressedEntries` (recomputing artifact `isEscalated`/`status` to `CHANGED_NO_ESCALATION` when all escalating signals are suppressed, and evaluating `readinessDiffs` against an ephemeral filtered copy).
  - Applies `omitPaths` strictly to `newWitnesses` (counting `omittedWitnessCount`) without stripping effects, `<clinit>` effects, risk flags, or guarantee gaps.
  - Never suppresses `DUPLICATE_CLASS_BYTECODE_DIVERGENCE`, never weakens `SbobGenerator`, and never mutates the raw lockfile/baseline (`xray-lock.json` / `sbob-xray-baseline.json`).
- **Newly Added Artifact (`status = ADDED`):**
  - Escalates when it carries any `riskFlags`, high-impact `effects`, `clinitEffects`, env reads (`envVars`, `readsFullEnv`, `hasDynamicEnv`), `requiresNativeAccess`, `bundledNativeLibraries`, privileged roles (`JVM_AGENT`, `ANNOTATION_PROCESSOR`, `GRADLE_PLUGIN`, `MAVEN_PLUGIN`), or any `WARNING`/`INCOMPLETE` gap code.
- **Matched Artifact (`id` in both baseline and candidate):**
  - Escalates when it gains any `effects`, `clinitEffects`, `riskFlags`, non-`LIBRARY` `roles`, `envVars`, `readsFullEnv`, `hasDynamicEnv`, `requiresNativeAccess`, `bundledNativeLibraries`, `guaranteeGapCodes` (incl. `DUPLICATE_CLASS_BYTECODE_DIVERGENCE`), or `(sha256Changed && addedHighImpactRefs.isNotEmpty())`.
  - Witness matching keys on `Triple(category, caller, detail)` rather than full `XrayWitness` equality, so source line-number shifts or legacy lockfiles omitting `sourceFile`/`lineNumber` do not cause false witness churn.
  - System-property-only additions, benign version/digest bumps, and removals are recorded without escalation (`CHANGED_NO_ESCALATION` or `REMOVED`).
  - Completely identical artifacts are omitted from `artifactDiffs` and counted in `unchangedArtifactCount`.
- **Vocal Guarantee Reminder:** Every `text`, `markdown`, `json`, and `sarif` diff preserves candidate guarantee-gap counts/limitations, active `policyAudit` suppressions/omissions, and MazeWall's kernel-confinement note.

---

## 4. CLI Contract (`:sbob:cli`)

```text
sbob xray-diff --baseline <json>
               (--candidate <json> | --image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir>)
               [--policy <xray-policy.yaml>] [--extra-sinks <tsv>]...
               [--entry-class <fqcn>] [--app-package <prefix>]...
               [--format text|markdown|md|json|sarif] [--output <file>] [--write-candidate <file>]
               [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--text-out <file>]
               [--github-summary <file>]
               [--platform <os/arch>] [--image-tag <repo:tag>] [--max-witnesses <n>] [--target-jdk-home <dir>]
               [--fail-on-escalation] [--update-baseline] [--allow-partial]
```

- **Multi-output & GitHub summary:** `--json-out`, `--markdown-out`, `--sarif-out`, `--text-out`, `--github-summary`, `--write-candidate`, and `--output` are validated up front (rejecting duplicate normalized paths, baseline/candidate collisions, symlinks, directories, or parent-symlink traversal with exit `18`) and written atomically (`writeTextAtomicallyNoSymlink`) before exit gates or baseline mutation. `--policy` and `--extra-sinks` inputs are validated with `validateReadableNoSymlink` before loading. `--github-summary <file>` emits ANSI/BiDi/backtick-sanitized GFM (neutralizing `<details`/`</details` tags) with headline status (`PARTIAL_UNVERIFIED` when incomplete), escalation/provenance-drift/bootstrap notices (suppressing bootstrap claims when a partial scan is rejected), a sanitized `Policy audit:` line whenever `policyAudit` reports suppressions or omitted witnesses, and `<details><summary>Full X-Ray Diff Report</summary>...</details>` capped at `900 KiB` UTF-8 (always retaining `</details>` safely under GitHub's 1 MiB `$GITHUB_STEP_SUMMARY` cap).
- **`--update-baseline`:**
  - Conflicts with `--fail-on-escalation` (exit `18`, preventing gating jobs from self-approving drift).
  - Writes the **raw** candidate report unaffected by advisory `--policy` suppressions.
  - Guards `--baseline` on both read (`LinkOption.NOFOLLOW_LINKS`, bounded 32 MiB) and write (`writeTextAtomicallyNoSymlink`, mode `0644`), and guards `--candidate` with the same symlink/parent/`..`/directory/bounded-read checks; rejects symlinks, directories, and symlinked parent traversal.
  - When `--baseline` is missing, bootstraps using a day-0 self-diff (`XrayReportDiffer.diff(candidate, candidate)`) so requested outputs render cleanly with zero false escalations while preserving duplicate-ID validation.
  - Refuses to create or overwrite `--baseline` when candidate completeness is `PARTIAL_UNVERIFIED` without `--allow-partial` (exit `21`, prints rendered output to stdout first, baseline untouched).
- Exit codes:
  - `0`: completed (and no escalation if `--fail-on-escalation` is set).
  - `ExitCode.ERR_INVALID_INPUT (10)`: malformed, oversized, missing, or schema-invalid lockfile/candidate JSON.
  - `ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE (14)`: escalation detected with `--fail-on-escalation`.
  - `ExitCode.ERR_INVALID_CONFIGURATION (18)`: missing/conflicting flags (incl. `--update-baseline` + `--fail-on-escalation`), invalid `--policy` / `--extra-sinks` / `--app-package`, duplicate/unsafe output targets, unsupported `--format`, invalid `--max-witnesses`, or output write failure.
  - `ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED (21)`: candidate completeness is `PARTIAL_UNVERIFIED` without `--allow-partial` (checked after writing outputs so operators see all gaps first; blocks `--update-baseline`).
  - `ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT (23)`: unsupported/invalid candidate container image or staging budget overflow.

### 4.1 Gradle Task Contract (`:sbob:gradle-plugin`)

`dev.mazewall.sbob` registers `@CacheableTask` `xrayDiffSbob` (`XrayDiffSbobTask`, group `verification`) wired from `sbob.xray { ... }` (`XraySpec`):
- Inputs: conditional lazy `runtimeClasspath` (plus optional CC-safe `includeAnnotationProcessors` and `includeCompileClasspath` toggles), resolved and fingerprinted as `@Classpath` only when no explicit input (`inputJar`, `scanDir`, `rootfsDir`, `imageArchive`, `ociLayoutDir`, `candidateFile`) is set. Phase 2 adds `entryClass` (`Property<String>`, `@Input`), `appPackages` (`ListProperty<String>`, `@Input`), `policyFile` (`RegularFileProperty`, `@InputFile`, `PathSensitivity.RELATIVE`), and `extraSinksFiles` (`ConfigurableFileCollection`, `@InputFiles`, `PathSensitivity.RELATIVE`, sorted deterministically inside `@TaskAction`). `targetJdkHome` is `@Internal` and fingerprinted via its `release` file SHA-256 and runtime layout markers (`lib/modules`, `jmods`, `jre/lib/rt.jar`) rather than snapshotting the entire JDK tree. Note: Gradle's `@InputDirectory` snapshotting on `rootfsDir` can fail on broken OS symlinks (see [proposal-sbob-dependency-xray.md](proposal-sbob-dependency-xray.md#56-gradle-plugin-integration-sbobgradle-plugin)).
- Outputs & baseline: `baselineFile` defaults to `sbob-xray-baseline.json` (project dir); `diffJsonFile` and `diffMarkdownFile` default under `build/reports/sbob/xray/`; `diffSarifFile`, `diffTextFile`, `githubSummaryFile`, and `writeCandidateFile` are optional. All configured outputs (plus baseline distinctness and `candidateFile` collision checks) are validated up front before scanning or writing any file.
- Flags: `failOnEscalation` defaults to `false` (matching `DiffSbobTask`); `updateBaseline` is wired from `-Psbob.xray.updateBaseline` (parsed strictly as trimmed case-insensitive `true` or `false`, failing with `IllegalArgumentException` otherwise) and `--update-baseline` (`@Option`). Combining `updateBaseline = true` with `failOnEscalation = true` fails closed with `ExitCode.ERR_INVALID_CONFIGURATION` (`18`).
- Configuration Cache & Build Cache safety: task input/output annotations live strictly on task classes (not `XraySpec`). When `updateBaseline=true`, the task sets `outputs.upToDateWhen { false }` and `outputs.doNotCacheIf(...)`, swaps `@InputFile effectiveBaselineFile` (default-wired via `XrayDiffSbobTask` convention) to an unset `RegularFileProperty` (avoiding input/output mutation and missing-baseline validation failures on bootstrap), and performs symlink/parent/`..`/partial-scan-safe atomic writes via `@Internal baselineTargetPath`. Advisory `policyFile` never alters the raw baseline written on `updateBaseline`. All configured reports are written before throwing `SbobFailureException` on `PARTIAL_UNVERIFIED` or `failOnEscalation` (suppressing bootstrap claims when a partial scan is rejected).

### 4.2 Reusable Composite GitHub Action ([`.github/actions/sbob-xray/action.yml`](../../.github/actions/sbob-xray/action.yml))

Runs a prebuilt `sbob-cli` JAR in `scan` (`xray`) or `diff` (`xray-diff`, default) mode:
- **Inputs (17):** `mode` (`diff`), `cli-jar` (required), `cli-jar-sha256`, `target-jar`, `target-dir`, `baseline`, `policy`, `extra-sinks`, `entry-class`, `app-packages`, `fail-on-escalation` (`false`), `allow-partial` (`false`), `sarif-out` (`sbob-xray.sarif`), `upload-sarif` (`false`), `sarif-category` (`sbob-xray`), `write-summary` (`true`), `summary-out` (`sbob-xray-summary.md`).
- **Outputs:** `exit-code`, `sarif-file`, `summary-file`.
- **Hardening & CI integration:** Zero `${{ secrets.* }}` references and zero `${{ inputs.* }}` interpolation in `run:` (all 17 inputs passed strictly via `env:`), `set -euo pipefail`, strict mode/boolean allowlists, newline rejection preventing `GITHUB_OUTPUT` injection, optional 64-char lowercase hex `cli-jar-sha256` verification via `sha256sum -c -`, safe array argument construction for newline/comma-separated `--extra-sinks` and repeatable `--app-package`, non-symlink output checks restricted to exit codes `0|14|21` (preventing stale files on `10|18|23`), non-symlink `$GITHUB_STEP_SUMMARY` appending even on `14`/`21`, and SHA-pinned `github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7` guarded by `!cancelled()`.

---

## 5. Renderers

- **`text`:** Compact status header, active guarantee-limitation counts + MazeWall callout, non-escalating `provenanceDiff` banner when drifted, transparent `policyAudit` summary when suppressions/omissions are active, posture/global-gap deltas, escalated artifacts with focused witnesses (`[app-reachable]` / `[jar-only]`, `SourceFile:line` + `callChain`), and non-escalated change/add/remove summaries.
- **`markdown`:** GitHub PR-comment-ready Markdown with ANSI/CSI/OSC, BiDi, pipe/backtick/newline sanitization, status summary, guarantee blockquote, non-escalating `provenanceDiff` banner, transparent `policyAudit` section when active, posture table, escalated artifacts table, and focused witness blocks (`[app-reachable]` / `[jar-only]`, `SourceFile:line` + `mdCode`-sanitized `callChain`).
- **`json`:** Deterministic reflection-free `kotlinx.serialization.json` payload including `provenanceDiff`, `policyAudit` (`suppressedCount`, `omittedWitnessCount`, `suppressedEntries`), `appPackagePrefixes` when non-empty, and optional witness `sourceFile`/`lineNumber`/`reachability`/`callChainLocations`.
- **`sarif`:** SARIF 2.1.0 (`mazewall-sbob-xray-diff`) emitting deterministic rules and ANSI/BiDi-sanitized `message.text` results (matching `SbobProfileDiffer` SARIF sanitization), `invocations[0].toolExecutionNotifications` entries `SBOB_XRAY_PROVENANCE_DRIFT` (analyzer/catalog drift) and `SBOB_XRAY_POLICY_SUPPRESSIONS` (active policy suppressions/omissions, sanitized via `MarkdownSanitizer.sanitizeTerminal`), **deepest user-code frame anchoring** when `appPackagePrefixes` is non-empty and the witness is `APP_REACHABLE` (walks aligned `callChain` / `callChainLocations` from deepest frame backwards matching normalized `appPackagePrefixes` with validated `SourceFile:line`, `line >= 1`, falling back to the witness's own validated `sourceFile:lineNumber`, then to `art.location` without `region`), and deterministic line-shift-stable `partialFingerprints.sbobXrayFindingV1` (SHA-256 hex).
