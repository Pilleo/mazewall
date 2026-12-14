---
title: "Require path-gated agentless Go tests and vulnerability checks in CI"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "ci"
target_modules: ["profiler"]
target_files:
  - ".github/workflows/ci.yml"
  - "build.gradle.kts"
  - "gradle/libs.versions.toml"
  - "gradle/verification-metadata.xml"
  - "docs/internals/backlog/resolved/issue-20260908-173331-804-investigate-dependency-check-nvd-record-processing.md"
  - "buildSrc/src/main/kotlin/io/mazewall/build/CheckCiCachePolicy.kt"
  - "buildSrc/src/verification/kotlin/io/mazewall/build/CiCachePolicyTest.kt"
  - "profiler/hotspot-agentless/Makefile"
  - "profiler/experiments/hotspot-agentless/Makefile"
  - "profiler/hotspot-agentless/internal/capture/fatal_readout_test.go"
  - "profiler/experiments/hotspot-agentless/internal/capture/fatal_readout_test.go"
  - "profiler/hotspot-agentless/README.md"
  - "profiler/experiments/hotspot-agentless/README.md"
  - "docs/internals/designs/core/testing-strategy.md"
  - "profiler/hotspot-agentless/go.mod"
  - "profiler/hotspot-agentless/go.sum"
  - "profiler/hotspot-agentless/dependencies.lock.json"
  - "profiler/experiments/hotspot-agentless/go.mod"
  - "profiler/experiments/hotspot-agentless/go.sum"
  - "profiler/experiments/hotspot-agentless/dependencies.lock.json"
  - "profiler/src/test/kotlin/io/mazewall/profiler/hotspot/HotSpotNativeAttachTest.kt"
  - "profiler/src/integrationTest/kotlin/io/mazewall/profiler/hotspot/HotSpotAcceptanceHarness.kt"
  - "profiler/src/integrationTest/kotlin/io/mazewall/profiler/hotspot/HotSpotPublicIntegrationTest.kt"
  - "profiler/hotspot-agentless/patches/gadget-containerd-v2.patch"
  - "profiler/experiments/hotspot-agentless/patches/gadget-containerd-v2.patch"
  - "profiler/hotspot-agentless/patches/README.md"
  - "profiler/experiments/hotspot-agentless/patches/README.md"
  - "profiler/experiments/hotspot-agentless/source-snapshot.json"
  - "profiler/hotspot-agentless/internal/tooling/prepare.go"
  - "profiler/experiments/hotspot-agentless/internal/tooling/prepare.go"
  - "profiler/hotspot-agentless/internal/tooling/prepare_test.go"
  - "profiler/experiments/hotspot-agentless/internal/tooling/prepare_test.go"
  - "profiler/hotspot-agentless/internal/tooling/assets.go"
  - "profiler/experiments/hotspot-agentless/internal/tooling/assets.go"
  - "profiler/hotspot-agentless/internal/capture/containerd_client_test.go"
  - "profiler/experiments/hotspot-agentless/internal/capture/containerd_client_test.go"
  - "profiler/hotspot-agentless/internal/capture/failure_wire_test.go"
  - "profiler/experiments/hotspot-agentless/internal/capture/failure_wire_test.go"
  - "profiler/hotspot-agentless/internal/qualification/jitgc/capture_audit.go"
  - "profiler/experiments/hotspot-agentless/internal/qualification/jitgc/capture_audit.go"
  - "profiler/hotspot-agentless/internal/qualification/jitgc/capture_audit_test.go"
  - "profiler/experiments/hotspot-agentless/internal/qualification/jitgc/capture_audit_test.go"
  - "profiler/experiments/hotspot-agentless/internal/candidate/capture_audit_test.go"
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/hotspot/HotSpotAssets.kt"
  - "profiler/src/main/kotlin/io/mazewall/profiler/internal/hotspot/HotSpotProtocol.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/hotspot/HotSpotAssetsTest.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/hotspot/HotSpotProtocolTest.kt"
  - "profiler/src/test/kotlin/io/mazewall/profiler/hotspot/HotSpotChildFixture.kt"
target_symbols: []
open_questions: false
needs_kernel: true
core_lock: true
autonomy: "supervised"
has_side_effects: true
---

# 🟡 [Severity: HIGH]: Require path-gated agentless Go tests and vulnerability checks in CI

**Context:**
Automate both Go modules' race tests and pinned govulncheck only for relevant changes.
Fix capture test subprocesses to use the prepared modfile so ordinary make unit works.
Require Go job success in the publication join and preserve failures from either module.
Use Go1.26.10 and patched x/net with its minimum required x/* versions; keep locked
images and native fixtures aligned. Replace the actual containerd v1 client with
patched v2.3.7, preserving namespace/error behavior and complete provenance. Rebuild
and verify candidate assets and real native acceptance; do not suppress scanner failures.
The approved NVD repair also includes compatible retained-data recovery, the
Dependency-Check 13.0.0 ingestion fix, and cold seeding followed by mandatory live
NVD refresh. Reject dropped records during update or analysis; preserve all gates.

**Needed:**
1. Fix and regression-check ordinary make unit in both modules.
2. Add pinned vulnerability target and bounded, path-gated required CI job; test actual workload failure propagation and publication join.
3. Verify local unit/policy/full-build checks; keep real vulnerability findings blocking until separately remediated.
4. Qualify completed NVD bootstrap, warm reuse and retained-artifact recovery without stale-data bypasses, timeout increases or shared-cache deletion.
5. Migrate both prepared Go graphs to the v2 client, regression-check real namespace/permission RPC behavior, and qualify the new fingerprint and native bundle without overwriting installations.

## Remaining qualification

Both modules pass their race suites and unchanged vulnerability gates with
containerd v2.3.7. Fresh native acceptance ran eight cases with zero skips: seven
passed; retention-pressure finish failed with `HotSpot owned cleanup deadline
expired` and a subsequent collector exit 137. Paired old/new-bundle diagnostics
showed collector exit preceding Docker runtime teardown by about a second.
The fixture now supervises collection with `exec` in an owned idle runtime and
checks collector-process absence before runtime teardown. Standalone capture keeps
its original container-identity SIGTERM path. The lifecycle regression fails with
the old launcher and passes with the separated ownership. Final-source native
acceptance passes all nine cases with zero skips, including retention pressure,
standalone SIGTERM and the new lifecycle regression. The full repository build
passes in 5m11s, and both modules' race/vulnerability gates pass again afterward.
That was the pre-integration local qualification; merged CI evidence and the
remaining NVD checkpoint are recorded below. The cleanup deadline and retirement
checks are unchanged.
This failure is separate from the previously observed Portal retirement failure.

## Integrated CI and remaining NVD checkpoint — 2026-10-25

[PR #554](https://github.com/Pilleo/mazewall/pull/554) merged as
`594fdaca70abb377a8da04a4b46cca02278e0c2e`; its
[default run 40038896483](https://github.com/Pilleo/mazewall/actions/runs/40038896483)
passed validation and publication. Both Go modules retain Go1.26.10, compression
1.18.7, `x/net`0.60.0 and pinned `govulncheck`1.9.0, with actual containerd v2.3.7
and no vulnerability suppressions. The serial race/scanner lane and fail-closed
publication join are integrated, not awaiting implementation.

NVD qualification now includes cold bootstrap plus authenticated 4,092/4,092-record
refresh in run `40038896483`, expired-cache restoration plus 149/149-record refresh
in [default run 40090736520](https://github.com/Pilleo/mazewall/actions/runs/40090736520),
and genuine cache-miss retained-artifact recovery in
[default run 40137910686](https://github.com/Pilleo/mazewall/actions/runs/40137910686).
The latter recovered artifact `12558567452` from run `40090736520`, validated its
artifact-service digest and snapshot manifest, refreshed 5,271/5,271 records, ran
actual analysis, and saved the new cache plus snapshot artifact `12578102443`.
Required security and publication gates passed.

**The remaining checkpoint is fresh cross-run warm reuse on an ordinary
default-branch run that actually performs analysis.** PR555's fresh-cache reuse
is PR evidence only. Run `40137910686` refreshed before its analysis step skipped
updating; that same-run skip does not qualify cross-run freshness. Docs-only run
`40117220432` skipped scanning and cannot qualify. This item and the linked
[NVD ingestion item](issue-20260908-173331-804-investigate-dependency-check-nvd-record-processing.md)
remain open until the remaining evidence exists. Do not create artificial runs,
remove shared caches, extend budgets, weaken gates or start a future-window
watcher to close this checkpoint.

---
## Repository-review expansion — 2026-11-04

[HS-02](../../reviews/2026-11-04-repository-review-findings.md#hs-02): the integrated required
root race/scanner lane is implemented, but root go test ./... does not execute tests copied
into replacement dependencies. The experiment's unselected manual target also omits label-bound
and observed families. Add canonical host-safe overlay selection for every modified dependency
package; a controlled authored-test failure must fail the actual CI workload. Record test names
and skips. Include HS-01's real decoder-bound regression and current issue042/448 cases; new
test source presence alone is not qualification. A tiny local-module canary reproduced command
selection semantics, not execution of the current native graph.

---

## Resolution (Resolved)

1. The linked NVD cross-run warm-reuse checkpoint (`issue-20260908-173331-804`) resolved independently on `2026-12-13` (ordinary `master` run `49052379083`, PR `#600` run `49145849007`, and `Security Data` runs), superseding the historical open-checkpoint note above.
2. Fixed the 9 Go overlay production defects (8 overlay unit bugs across `periodiccaller`, `tracer`, and `kobject_witness*`, plus the `StopAuxiliaryFinal` first-caller early-return race) and fail-closed `return 0, false` on short `ReadAt` in `parseIntrospection`'s `readWord` with regression test `TestParseIntrospectionRejectsShortWordRead`, and aligned all stale overlay tests across the 22 modified dependency packages under `profiler/hotspot-agentless/patches/` (`kallsyms`, `periodiccaller`, `processmanager/ebpf`, `pkg/operators/ebpf`, and `tracer`), mirroring retained A1 fixes to `profiler/experiments/hotspot-agentless/patches/`.
3. Wired `OVERLAY_TEST_PACKAGES` (all 22 modified Go overlay packages) and `overlay-unit` (`go test -race -modfile build/experiment.go.mod $(OVERLAY_TEST_PACKAGES)`) into `profiler/hotspot-agentless/Makefile` under `unit: deps overlay-unit` (executed unconditionally by `.github/workflows/ci.yml`), and made `GOVULNCHECK ?= govulncheck` overridable on `vuln:` in both `profiler/hotspot-agentless/Makefile` and `profiler/experiments/hotspot-agentless/Makefile`.
4. Unified all drifted `PATCH_SHA256` pins across Go and Kotlin to `44ea7eac04082479f7d7e370ee2d9a78710de982b891ca0c24873774b9f5825e` with `TestPreparationPatchSHAMatchesKotlinAndAssetsPins`, and synced `profiler/experiments/hotspot-agentless` (`assets.go`, `README.md`, and `prepare_test.go` + `TestPreparationPatchSHAMatchesAssetsPin` at `061353364e66efd8be5596a776eb2ea2e361cfd33ff71f8e78895328146b8415`).
5. Filed [issue-20261214-172627-267-upgrade-agentless-go-toolchain-to-1-27-5-and-x-net](../issue-20261214-172627-267-upgrade-agentless-go-toolchain-to-1-27-5-and-x-net.md) to track upgrading pinned Go `1.26.11` -> `1.27.5`+ and `golang.org/x/net` `v0.60.0` -> `v0.64.0`+ and gating `make -C profiler/hotspot-agentless vuln` in `.github/workflows/ci.yml`.
6. Verified with `make -C profiler/hotspot-agentless unit`, `make -C profiler/experiments/hotspot-agentless unit`, and `./gradlew :profiler:test :profiler:ktlintCheck :profiler:detekt`.

<!-- id: issue-20261021-115502-293-require-path-gated-agentless-go-tests-and-vulnerab  file: issue-20261021-115502-293-require-path-gated-agentless-go-tests-and-vulnerab.md -->
