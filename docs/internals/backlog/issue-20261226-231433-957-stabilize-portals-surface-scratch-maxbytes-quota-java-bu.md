---
title: "Stabilize :portals:* surface: scratch maxBytes quota, Java builders, PortalTimeoutException, unwired islands, Leyden AOT, and docs"
severity: "HIGH"
status: "open"
dependencies: []
component: "portals"
target_files:
  - "portals/runtime/src/main/kotlin/io/mazewall/portal/PortalScratchPolicy.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalScratchDirectory.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalIsolateConfig.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalRuntimeLimits.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/PortalCallException.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/Portals.kt,portals/runtime/src/main/kotlin/io/mazewall/portal/ProcessBroker.kt,docs/guides/portal-service-isolation.md"
target_symbols:
  - "PortalScratchPolicy.EphemeralDir,PortalScratchDirectory,PortalIsolateConfig,PortalRuntimeLimits,PortalWorkerProfile,PortalRuntimeOptions,PortalCallException,PortalContainmentPolicy.CrossPlatformDevOnly,PortalNativeWorkerMain,Portals.isolate"
open_questions: false
---

# [HIGH] Stabilize :portals:* surface: scratch maxBytes quota, Java builders, PortalTimeoutException, unwired islands, Leyden AOT, and docs

**Context:** The cross-process comparative review ([2026-12-26-portals-crossprocess-review.md](../../plans/2026-12-26-portals-crossprocess-review.md), Section 1 and Recommendation 1) verified five immediate adoption and safety gaps in `:portals:*`:

1. **Phantom scratch disk quota:** `PortalScratchPolicy.EphemeralDir(maxBytes)` requires `maxBytes: Long` as its sole mandatory parameter, but `PortalScratchDirectory` never reads or enforces `maxBytes` (it calls `Files.createTempDirectory` on the host filesystem). Callers assume a disk cap is active while workers can fill host `/tmp`.
2. **Java config ceremony and untyped timeouts:** `PortalIsolateConfig`, `PortalWorkerProfile`, `PortalRuntimeOptions`, and `PortalRuntimeLimits` lack fluent Java/Kotlin builders (forcing 8-arg positional constructors and raw `null`s), and `PortalCallException` exposes no typed `PortalTimeoutException` or failure-reason enum (forcing callers to walk cause chains matching `"timeout"`/`"timed out"`). Coordinate additive pre-1.0 builders with the breaking v1.0 cutover tracked in `issue-20261225-021606-468`.
3. **Unwired "island" features:** `PortalContainmentPolicy.CrossPlatformDevOnly` + `JdkUnixDomainPortalChannel` are not accepted by `PortalIsolateConfig`, `PortalRuntimeConfig`, `PortalLaunchProfile`, `RawPortal.Builder`, or `ProcessBroker`; `Portals.isolate` passes `emptyList()` for `typeAdapters` and has no `typeAdapters` field on `PortalIsolateConfig`; `PortalNativeWorkerMain` is not wired into `ProcessBroker` (benchmarks send raw `PortalMethod.Echo` over `PortalChannel`).
4. **Leyden `tier_a_aot` regression:** On GraalVM 25, `tier_a_aot` cold start (`1,111.43 ms` p50) is slower than baseline (`1,063.57 ms` p50) because `JAVA_TOOL_OPTIONS` / `jdk.internal.vm.ci` triggers `Mismatched values for property jdk.module.addmods` and disables optimized module handling.
5. **Guide vs. code drift:** `docs/guides/portal-service-isolation.md` documents outbound `PortalBlob`, `@PortalHandle`, `PortalCallbacks`, `CrossPlatformDevOnly`, and `PortalNativeWorkerMain` as user-facing even where they are unwired or internal-only.

**Acceptance Criteria:**
1. Either enforce `PortalScratchPolicy.EphemeralDir(maxBytes)` (`RLIMIT_FSIZE` per-file cap and/or sized `tmpfs` under `PortalIsolatedLauncherService` with exact documented enforcement boundaries) or remove the unenforced `maxBytes` parameter before v1.0 so the API cannot advertise a false quota.
2. Add additive fluent builders (`PortalIsolateConfig.builder()`, `PortalRuntimeLimits.builder()`, `PortalWorkerProfile.builder()`, `PortalRuntimeOptions.builder()`) usable cleanly from Java 25 without passing `null` placeholders, plus a typed `PortalTimeoutException` (or explicit failure reason) raised on call deadline expiry.
3. Wire `PortalContainmentPolicy` (`CrossPlatformDevOnly` + `JdkUnixDomainPortalChannel`) and `typeAdapters` into `PortalIsolateConfig` / `Portals.isolate` / `ProcessBroker`, and wire `PortalNativeWorkerMain` into `ProcessBroker` (or explicitly gate its integration until `issue-20261226-231433-957-add-native-so-jni-ffm-isolation-via-static-native-image`).
4. Fix or fail-closed guard the GraalVM 25 Leyden `tier_a_aot` `jdk.module.addmods` mismatch so attested AOT archives either accelerate cold start measurably or fail attestation cleanly.
5. Reconcile `docs/guides/portal-service-isolation.md` and `docs/architecture/portals.md` so every documented feature accurately distinguishes wired public APIs from internal/experimental building blocks.

**Security Invariants:**
- `PortalContainmentPolicy.LinuxKernelStrict` remains the unconditional default; `CrossPlatformDevOnly` must remain hard-refused (`PortalIsolationException`) whenever `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`.
- Never silently downgrade missing scratch quota enforcement or failed AOT attestation into a warning.
- Update `portals/runtime/api/runtime.api` via `./gradlew updateKotlinAbi` in the same commit as any public surface change.

### Focused Verification Gate
- Run `./gradlew :portals:runtime:check :portals:worker:check :portals:runtime:integrationTest :portals:worker:integrationTest validateDocRefs validateBacklog`.

---
<!-- id: issue-20261226-231433-957-stabilize-portals-surface-scratch-maxbytes-quota-java-bu  file: issue-20261226-231433-957-stabilize-portals-surface-scratch-maxbytes-quota-java-bu.md -->
