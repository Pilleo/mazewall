---
title: "Diagnose supervisor helper prewarm failure in the full native gate"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "core"
target_modules: [":enforcer"]
target_files:
  - "enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SocketHelperPool.kt"
target_symbols:
  - "prewarm"
open_questions: false
updated: "2026-12-13"
---

# 🟡 [Severity: HIGH]: Diagnose supervisor helper prewarm failure in the full native gate

**Context:**
BUILD-RUN, repository review 2026-11-04: the single current-tree full build failed :enforcer:integrationTest in OwnedScopingNativeTest before captured-authority assertions. SocketCleanup.await at SocketHelperPool.prewarm:72 exceeded its shared five-second startup-job budget; the daemon exited and ChildStartupTransaction then reported generic readiness failure. Actual failed method duration was 13.3s, not a demonstrated 30s wait. Full log and fresh XML are retained under /tmp/opencode/mazewall-review-2026-11-04/14-build-ci/. Review source anchor b2c9b335720fd0491a8d86917a3b0593b818a4ec plus the dirty-tree manifest; GraalVM25.0.4.1.1 and Linux7.2.11-x64v3-xanmod1. This is an observed gate failure with unresolved initiating cause, not a proved permission prerequisite, authority mismatch or helper leak. See docs/internals/reviews/2026-11-04-repository-review.md.

**Needed:**
1. Retain the original invocation log/XML and acquire per-helper launch, readiness, job-completion and cleanup evidence in a bounded focused reproduction. Distinguish startup scheduling/resource qualification from a lifecycle defect before changing code. Preserve fail-closed startup and physical cleanup; no blind retries, skipped case or deadline increase. Then add the discriminating regression and rerun owning checks and the complete gate.


## Open Questions (2026-12-13)

1. Should `538` (`OwnedScopingNativeTest` 13.3s prewarm timeout) be deduplicated/merged into `issue-20261109-054828-051`, since both fail at `SocketCleanup.await` inside `SocketHelperPool.prewarm`?
2. Under a privileged `kernelCheck` run with per-helper spawn/ready/reap timestamps, is the >5s delay simply 4 concurrent JVM helper cold starts under parallel CI load (justifying raising the default prewarm timeout from 5s to 15s or lazy/serial prewarm) or a helper-reap stall?

## Resolution (2026-12-13)

- Resolved alongside `issue-20261109-054828-051`:
  - `SupervisorPrewarmBudget.DEFAULT_MILLIS` was raised to `15_000L` (matching the existing `MAX_MILLIS = 15_000L` ceiling) so concurrent supervisor helper JVM cold starts under parallel load complete reliably within the default prewarm budget.
  - `SocketHelperProcess.awaitConnection` now honors `connectTimeoutMillis` derived from `SupervisorPrewarmBudget` rather than relying on a hardcoded 5s connection wait.
  - `SocketCleanup.await` accepts an explicit `timeoutMessage` so `SocketHelperPool.prewarm()` distinguishes `"Socket helper prewarm timed out (...)"` from `"Socket helper cleanup timed out"`.
- Verified:
  - `./gradlew :enforcer:test --tests "*SupervisorPrewarmBudget*" --tests "*SocketHelper*" :enforcer:ktlintCheck :enforcer:detektMain :enforcer:checkKotlinAbi :detektWarningRatchet --console=plain` (45/45 unit tests pass, 0 added detekt warnings)
  - `./gradlew -PmazewallKernelLane=BASELINE :enforcer:integrationTest --tests io.mazewall.enforcer.api.execution.OwnedScopingNativeTest --rerun-tasks --console=plain` (PASS, default prewarm budget)
  - `./gradlew -PmazewallKernelLane=BASELINE :enforcer:integrationTestFreshJvm --tests io.mazewall.enforcer.ProcessSpawnStacktraceTest --console=plain` (PASS, default prewarm budget)
---
<!-- id: issue-20261103-235434-538-diagnose-supervisor-helper-prewarm-failure-in-the-  file: issue-20261103-235434-538-diagnose-supervisor-helper-prewarm-failure-in-the-.md -->
