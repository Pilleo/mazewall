# Reviewed Detekt warning inventories

Each `.txt` contains the complete normalized warning multiset from the previously reviewed
reports. The original reports were verified against all six SHA-256 fingerprints formerly in
`build.gradle.kts` before converting this inventory. No newly reported finding was adopted.

`detektWarningRatchet` ignores source line/column movement and XML whitespace, retains complete
multiline messages and duplicate findings, and fails on any **added** or **removed** (stale)
finding across all 24 monitored inventories (`detektMain` x6, secondary `profiler:tooling` /
`profiler:triage` / `portals:worker:profileDiagnostics`, root `tests-root`, `detektTest` x6,
`detektIntegrationTest` x5, `detektFreshJvmTest` x2, and `detektConfinedIntegrationTest` x1). Additions fail
verification immediately; once you eliminate existing warnings cleanly without adding new ones, run
`./gradlew shrinkDetektWarningInventories` to prune stale entries atomically so cleaned debt cannot
leak back in.

Update these files only from independently reviewed reports. A compatibility exception belongs
on the exact declaration with a rationale and a reviewed suppression entry, never in a larger
per-module warning allowance.

The review-hardening native/helper exceptions are individually documented in
[native-helper-exceptions.md](../native-helper-exceptions.md); their exact signatures are
manually selected in module baselines. These do not refresh or enlarge the warning inventories.

Pre-existing findings from the custom `mazewall.LongIfElseChain` and
`mazewall.EnumStateWithNullablePayload` rules (19 findings across `enforcer`, `platform`,
`portals-runtime`, and `profiler`) were independently reviewed and added to those inventories so
any future additions fail the ratchet while existing reductions remain visible.

During Phase 2A signal tuning, the inventories were refreshed from verified reports after disabling
duplicate `WildcardImport` warnings, excluding UAPI bitfield/constant tables from `MagicNumber`,
promoting zero-debt rules (`EmptyCatchBlock`, `ForbiddenImport`, `potential-bugs`, and
`coroutines` cancellation/finally checks) to `severity: error`, and adopting 61 existing
`CognitiveComplexMethod` (> 15) findings into the shrinking warning ratchet (197 total warnings
across `enforcer`, `platform`, `portals-runtime`, `portals-worker`, `portals-codegen`, and
`profiler`).

During Phase 2B monotonic hardening:
- Retired `CyclomaticComplexMethod` (covered by `CognitiveComplexMethod`, `NestedBlockDepth`, and
  `mazewall.LongIfElseChain` without penalizing exhaustive `when` tables) and promoted
  `ForbiddenSuppress` to `severity: error`.
- Added suppressible `mazewall.MaxFileLength` (`800` lines in `detekt.yml`, `1000` lines in
  `detekt-test.yml`), adding 11 legacy production files over 800 lines.
- Enabled strict bidirectional ratcheting (`removed > 0` fails until locked in with
  `./gradlew shrinkDetektWarningInventories`) and extended inventories from 6 `detektMain` reports
  to all 15 targets (`316` normalized warnings across production, secondary, and core test suites).

During Phase 2C production cleanliness hardening:
- Resolved all remaining `main` Kotlin compiler warnings and enabled `allWarningsAsErrors` on `compileKotlin`.
- Promoted `NullableToStringCall` to `severity: error` across main sources.
- Eliminated all three extreme `CognitiveComplexMethod > 30` production hotspots
  (`SyscallPathResolver.normalizePath` 87, `SeccompDaemonEngine.processConnectionStep` 44, and
  `ProfilerSessionHandler.beginNotification` 40) plus `MaxFileLength` on `ContainedExecutors.kt` and
  `SeccompDaemonEngine.kt`, shrinking the monitored inventories from `316` to `307` total warnings.

During Phase 4B test-suite lint expansion:
- Tightened `config/detekt/detekt-test.yml` with `ComplexCondition` (`allowedConditions: 6`),
  `UnusedVariable`, `UnusedPrivateClass`, and expanded `ForbiddenSuppress.rules`
  (`NestedBlockDepth`, `MaxFileLength`, `ComplexCondition`), while disabling noisy
  `UnusedParameter` warnings on test doubles/fixtures.
- Extended `detekt-test.yml`, `:detekt-rules`, and `detektWarningRatchet` coverage from 15 to 24
  monitored inventories by adding root `tests-root`, `detektIntegrationTest` across all 5 modules,
  `detektFreshJvmTest` (`:enforcer`, `:profiler`), and `:enforcer:detektConfinedIntegrationTest`,
  bringing the total tracked warning floor to `295` normalized warnings across all 24 suites.

During Phase 4C test clarity, parameterization, and split hardening:
- Burned down `config/detekt/test-reflection-allowlist.txt` from `64` to `47` allowlisted files via typed test helpers and non-exported `internal` seams, with zero public `api/*.api` changes.
- Split top oversized test files (`ArchitectureTest.kt`, `ConfinedHelperRelayTest.kt`, `HotSpotStreamingEvidenceTest.kt`), parameterized duplicated test clusters, and added combinatorial state-matrix coverage, eliminating 10 more tracked warnings (`profiler` -1 -> `32`, `tests-enforcer` -5 -> `52`, `tests-platform` -2 -> `4`, `tests-profiler` -2 -> `2`), bringing the total tracked warning floor from `295` to `285` across all 24 monitored inventories.

During Zone 0 complexity hardening (`issue-20261217-043235-551`):
- Extracted pure poll-timeout and poll-classification decisions (`ValidationPollOutcome`) in `SupervisorValidationChannel.kt` (registered in `ValidationListenerPreload`), refactored `RawNativeTransfer.kt` into eager per-`Arch` immutable schema maps with named constants (retiring 17 `MagicNumber` entries from `platform-baseline.xml` and the `RawNativeTransfer.validate` row from `native-helper-exceptions.md`), and split `RealNativeStackContexts.kt` across `LiveStackLayouts.kt` and `LiveStackProtocolCodec.kt` while replacing `AttachedReceipt`'s `ReceiptPhase` + nullable fields with a zero-post-commit-allocation sealed `ReceiptState`.
- Eliminated 5 tracked warnings (`enforcer` `87 -> 85`, `platform` `47 -> 44`), bringing the total tracked warning floor from `285` to `280` across all 24 monitored inventories.

During Zone 0 execution lifecycle hardening (`issue-20261217-043234-695`):
- Replaced nullable-payload enum phases across `PreparedOperationResources`, `DirectResolutionCapture`, `GenerationLifecycle`, `OwnedDomain`, and `ManagedRuntime` with sealed state representations (`Phase`, `GenerationPhase`, `CarrierState`, `ManagedRuntimePhase`, `CheckedAttachPhase`).
- Decomposed `OwnedDomain.kt` (`1655 -> 746` lines) across `HelperSupportCapture`, `LiveWorkers`, `LiveWorkerAdmission`, `LiveTaskAdmission`, and `LiveRelease`, and decomposed `ManagedRuntime.kt` (`3629 -> 769` lines) across `DirectClaimPermit`, `RuntimeLegacyControl`, `LegacyAcquisition`, `CanonicalAcquisition`, `CheckedOperations`, `ManagedRuntimeOperationsSupport`, `ManagedRuntimeDrainSupport`, and `ManagedRuntimeScopingSupport` with zero public ABI changes.
- Eliminated 22 tracked warnings (`enforcer` `85 -> 63`), bringing the total tracked warning floor from `280` to `258` across all 24 monitored inventories.

During Zone 0 portal runtime decomposition (`issue-20261217-043236-596`):
- Replaced nullable-payload enum states across `AcceptedSocketHandoff`, `PortalBrokerOwnership`, `PortalServiceHealth`, and `PortalWorkerLifecycle` with sealed state representations (`HandoffState`, `OwnershipState`, `HealthSnapshot`, `LifecycleData`) while preserving `runtime.api` binary compatibility.
- Decomposed `ProcessBroker.kt` (`1680 -> 584` lines) across `ProcessBrokerCallSupport`, `ProcessBrokerSlotLifecycle`, and `ProcessBrokerLaunch`, extracted `PortalIo.transferStep`, and removed magic-number warnings while preserving broker startup/close stack-frame contracts.
- Eliminated 21 tracked warnings (`portals-runtime` `23 -> 2`), bringing the total tracked warning floor from `258` to `237` across all 24 monitored inventories.

During PR 4A-1 (`feat/landlock-exec-tcp-port-policy`):
- Extracted `LandlockRules.kt` and `LandlockPolicyComparison.kt`, extracted `openWriteFallbackParent` in rule path resolution, and removed dead `Landlock.createRulesetOrThrow`, eliminating 5 tracked warnings (`enforcer` `63 -> 58`) and bringing the total tracked warning floor from `237` to `232` across all 24 monitored inventories.
