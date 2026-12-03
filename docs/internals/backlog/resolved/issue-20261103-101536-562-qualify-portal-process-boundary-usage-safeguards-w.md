---
title: "Qualify Portal process-boundary usage safeguards with real consumers"
severity: "MEDIUM"
status: "resolved"
priority: high
dependencies:
  - "issue-20261103-090026-291-provide-bounded-portal-batching-over-explicit-batc"
  - "issue-20261103-090026-517-qualify-actor-style-stateful-portal-bindings-on-th"
  - "issue-20261103-090026-755-make-granted-portal-file-inputs-convenient-and-own"
  - "issue-20261103-090026-932-bound-stateless-portal-worker-replacement-with-an-"
  - "issue-20261103-101536-305-expose-and-validate-aggregate-portal-capacity-befo"
component: "portal-runtime"
target_modules:
  - ":portals:runtime"
  - ":portals:codegen"
target_files:
  - "tests/consumers/portal-plugin/README.md"
  - "tests/consumers/portal-plugin/build.gradle"
  - "tests/consumers/portal-plugin/src"
  - "portals/runtime/src/integrationTest/kotlin/io/mazewall/portal/PortalUsageSafeguardsIntegrationTest.kt"
  - "portals/codegen/src/test/kotlin/io/mazewall/portal/codegen/PortalCodegenFunctionalTest.kt"
  - "docs/guides/portal-service-isolation.md"
target_symbols:
  - "PortalRuntime"
open_questions: false
---

# 🟡 [Severity: MEDIUM]: Qualify Portal process-boundary usage safeguards with real consumers

**Context:**
Portal developer-experience plan P13: executor-like syntax can hide copied values, absent caller context, persistent per-worker state, ambiguous completion, host-side codecs and multiplied process/queue memory. Existing lifecycle/codegen tasks need a coherent tested usage contract.

**Needed:**
1. Extend real generated Java/Kotlin consumers with distinct host/worker static and thread-local markers, an explicit correlation DTO, copy-at-submit checks and unsupported callback/resource controls.
2. Prove application-scoped runtime reuse and separate persistent per-worker stateless graphs. Use held concurrent calls rather than assuming round-robin scheduling; retained request/tenant authorization is not an acceptable cache.
3. Reuse existing queued-not-started, completed-business-error, unknown-completion, cancellation/retirement, state-loss and replacement controls. Guidance distinguishes evidence from rollback/idempotency and result delivery from physical end.
4. Demonstrate P06 finite result consumption, P12 pre-launch capacity rejection, required startup/denial diagnostics and explicit FD semantics. Explain that getters/codecs/constructors remain host work and completed futures may retain large result graphs.
5. Publish the design's usage matrix with enforcement ownership and P01's measured whole-deployment memory envelope. Use only authorized finite cgroup child/parent budgets for OOM controls; missing delegation is an unqualified lane, not successful proof.
6. Use a surviving controller to SIGKILL an application-host subprocess during startup, idle, a held/non-returning guest call, after a call leaves non-daemon guest work, and with a worker stalled in a shutdown hook. Record acquired worker PID/start identities, bound observation and rescue cleanup, and distinguish library cleanup from any explicitly configured deployment supervisor.

**Plan and scope:**
- [Implementation plan P13](../../../superpowers/plans/2026-11-03-portal-developer-experience.md#p13--qualify-safe-process-boundary-use-in-real-applications) and [usage safeguards](../../designs/portal/portal-developer-experience.md#10-process-boundary-usage-safeguards).
- `PortalUsageSafeguardsIntegrationTest.kt` is a planned new fixture. Existing P01–P09 and CG issues own behavior changes; this task joins their evidence in runnable consumer guidance.
- No automatic context/credential propagation, host callbacks, transaction/retry framework, spawn-per-call behavior or generic detection of application deadlocks.
- Abrupt-host-death coverage is a qualification gap, not a reproduced orphaning defect: [the driver](../../../../portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalWorkerDriver.kt) checks peer closure between dispatches, [main return](../../../../portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalWorkerMain.kt) need not end guest-created threads, and [the existing physical-lifetime test](../../../../portals/runtime/src/integrationTest/kotlin/io/mazewall/portal/WorkerPhysicalReceiptLifetimeTest.kt) retains a live parent to reap the worker. A failing control creates a scoped corrective blocker against the existing launch/broker/worker owner.

**Acceptance:**
- The worker reports a distinct PID and independent static/thread-local state; only the explicit context value crosses. Mutation snapshots work and unsupported live/callback shapes reject before launch.
- Many binds/calls keep the configured process/constructor count. Stateless per-worker caches persist independently; singleton affinity/loss and group trust sharing are explicit.
- Unknown completion never replays work. Business exceptions do not promise rollback, cancelled results do not prove child death, and incomplete close retains cleanup ownership.
- Abrupt host termination has observed worker-death evidence within a declared bound for each claimed deployment mode. EOF, main return and containment-receipt retention are insufficient. Controller rescue kills fail qualification; a supervisor's tested guarantee is not presented as a library guarantee. Keep the lane open until any corrective blocker is fixed and requalified.
- Examples use finite producer/result windows and explicitly release completed handles/values. Heap caps, configured cgroup ceilings and measured RSS/PSS are separately labelled.
- Missing artifacts/profiles/delegation and real denied operations have useful stage/service/group causes. Health availability or a capacity report is never presented as readiness.
- The guide covers every design-section-10 surprise and distinguishes enforced checks from application responsibilities; real kernel/delegation evidence is required for claimed controls.

**Verification:**
- [Junior implementation walkthrough: P13](../../../superpowers/plans/2026-11-03-portal-developer-experience-execution-guide.md#p13--real-consumer-usage-and-abrupt-host-death-qualification) defines all three process roles, validated barrier events, six control/scenario rows, acquisition-before-kill, finite observation/rescue, reparenting/identity hazards and failure triage. Suggested test budgets are explicit fixture settings, not a new public cleanup guarantee; rescue outcomes remain separate from qualification.
- Run `PortalUsageSafeguardsIntegrationTest`, relevant generated-source cases and strict packaged Java/Kotlin consumers. Retain real child identity, physical close, abrupt-host-death and required-denial evidence, including the controller's final rescue/cleanup outcome.
- Run `./gradlew build`, backlog/reference and whitespace checks at implementation completion; do not close native qualification on mocked or skipped controls.

**Qualified systemd lane (2026-12-02):**
`PortalHostDeathIntegrationTest` passed all six cases on OpenJDK 25 and systemd
259. The external controller verified the transient unit properties, its Java
main process and the acquired worker identity before each signal. Startup,
idle, held call, lingering thread and stalled shutdown hook all physically
retired the worker within ten seconds of observed host death. The stalled hook
took approximately five seconds. The controller observed cgroup removal in all
cases without rescue, including the graceful control. The consumer qualification below covers the application
usage safeguards.

## Consumer and deployment evidence (2026-12-03)

The published-plugin fixture ran Java and Kotlin on OpenJDK 25.0.5.1 using
matching MazeWall publications based on `5e8aafd8a`. Both consumers observed an
owned worker PID, independent static and thread-local state, explicit
correlation data, submit-time snapshots with dispatch held, service instance
reuse, and physical retirement. The digest, stateful counter, and scoped-grant
consumers passed with reviewed locks. Code generation rejected a live stream
and host callback. The two-worker runtime test held both replies to verify
independently persistent service graphs, and the capacity tests covered
pre-launch budget rejection.

The disposable VM ran all six systemd host-death cases and all 16 delegated
launch-profile cases on OpenJDK 25.0.5.1 and Linux 7.0.0-44 with zero skips.
The host-death controller observed exact child and cgroup retirement without
rescue. In a systemd-owned 2 GiB parent unit with CPU, memory, process and I/O
delegation, the 256 MiB worker cgroup retained an 8 MiB allocation. Its measured
usage increased from 9,158,656 to 17,809,408 bytes and the owned worker and
cgroup retired on close. VM JUnit receipts are under `build/issue562/receipts/`.

The five P01 memory shapes measured host-plus-worker RSS and PSS. The guide
records the process totals and identifies the scope of the cgroup observations.
[Usage and memory guide](../../../guides/portal-service-isolation.md#usage-rules-that-differ-from-threads)

The JDK 25 BASELINE and CONFINED build lanes passed. The Docker rerun verified
all 42 confined tests with zero skips. Logs are under `build/issue562/`.

## Repository review acceptance links — 2026-11-04 (P13)

PRT-01 has JDK 25 evidence for harmless cross-process signal refusal and
same-worker delivery, interruption, and GC.
[PRT-01 resolution](issue-20261103-235252-762-isolate-cross-process-signals-in-the-required-port.md)

[PRT-02](../issue-20261103-235253-262-retain-replacement-worker-ownership-across-broker-.md)
has a real broker integration control for retention after a retryable cleanup
failure. The [PRT-04 resolution](issue-20261007-201438-646-expose-finite-portal-worker-admission-deadlines-an.md) verifies one close deadline
across maintenance and worker reaps, with retry of the same retained owners.
The systemd cases cover supervisor-controlled worker retirement after host death.

The close-fix candidate based on `2b9c1fdd5` passed the JDK 25 BASELINE and
CONFINED build lanes and repeated the published Java/Kotlin usage, digest,
stateful counter, scoped-grant and memory controls. On the disposable VM, the
dedicated launcher, six systemd host-death cases and 16 delegated cgroup cases
passed with zero skips. Logs and receipts are under `build/issue562-close/`.

---
<!-- id: issue-20261103-101536-562-qualify-portal-process-boundary-usage-safeguards-w  file: issue-20261103-101536-562-qualify-portal-process-boundary-usage-safeguards-w.md -->
