---
title: "Qualify the Portal M1 release on a single candidate revision"
severity: "HIGH"
status: "open"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: []
target_files:
  - "docs/internals/designs/enforcer/process-portal-design.md"
target_symbols: []
open_questions: false
---

# 🟡 [Severity: HIGH]: Qualify the Portal M1 release on a single candidate revision

**Context:**
The [Security Primitives Roadmap](../../MazeWall_Security_Primitives_Roadmap.pdf) requires a shared release verdict for M1. Collect evidence for the same candidate revision and keep fixes with the owning issues.

**Needed:**
1. Record the candidate SHA, JDK 25 build, kernel, container runtime and deployment configuration, including cgroup delegation.
2. Record positive and negative controls for each gate, with a test identifier, result and physical cleanup evidence where the gate starts a child.
3. Keep a gate open after missing prerequisite, skipped test or required rescue. Complete the issue only when every row qualifies on the candidate.

| Gate | Owner and supporting issues | Required evidence |
|---|---|---|
| Launch and scope | #786, #428 | Ordinary start and replacement succeed. A MazeWall-filtered broker refuses acquisition with no new listener or child. |
| Process-wide policy | #557, #895 | Required readiness follows verified policy on existing threads. A supported JVM still functions and harmless program execution is denied. |
| Process isolation | #197 | Identify the broker and guest processes, verify policy denials, and record the deployment-specific limits of the boundary. |
| IPC | #809 | Valid request succeeds. Invalid framing, descriptors and replies fail before delivery and release owned resources. |
| Schema | #992 | Equivalent contracts agree and mismatched recursive layouts fail before guest entry. |
| Artifacts | #749 | Verified classpath works. Tampered or mismatched artifacts fail before guest entry. |
| Inheritance | #531, #203 | Only allowed launcher inputs and descriptors reach the worker. Use synthetic values. |
| Resources | #698, #757 | Real finite CPU, memory, process/thread and FD controls, bounded host allocation and logs, and positive service under the same policy. |
| Recovery | #066, #932, #562 | Observe exact worker death and bounded replacement after crashes and host death. Check no replay and record any rescue separately. |
| Fail-closed lifecycle | #084 | Startup, RPC, deadline, cancellation and shutdown failures preserve ownership through physical cleanup and never run the guest in the host. |

## Qualification attempt on `461d92399` (2026-12-03)

Candidate `461d92399ddf2cf11a85040b6e2ec100d2c9638a` ran on Linux
`7.3.6-x64v3-xanmod1` with GraalVM JDK 25.0.4.1.1 and rootful Docker
29.10.1. Local receipts are under `build/portal-qualification/461d92399/`.

| Lane | Result |
|---|---|
| Full host build | Failed in `:test` and `:enforcer:integrationTest`. Three repository process-lifecycle tests failed to confirm reaping. Two reported child PIDs were observed as zombies owned by the user's systemd instance. Enforcer reported five integration failures, including three unconfirmed process cleanups and two confined-hook timeouts. |
| Independent confined lane | Container configuration checks passed. Docker start produced no workload output. The stalled start was stopped and Docker inspect timed out during cleanup and on a later bounded check. Workload execution and container retirement remain unverified. |
| Focused Portal controls | Eleven passed with zero skips. They covered warm-up, actual generation-bound readiness, worker descriptor validation, and packaged host/worker schema mismatch. |

OpenJDK 25.0.5.1 reported `ProcessHandle.isAlive() == true` for both
zombies. This explains why the shared cleanup verifier could not confirm
reaping. Both systemd manager queries timed out, and system PID 1 was in
uninterruptible sleep. The rootful Docker API answered the server-version
request while the exact container remained in `runc --systemd-cgroup create`
and its inspect request timed out. The kernel journal recorded two earlier
suspend failures with tasks blocked in FUSE. The available traces do not
establish what blocked PID 1 or whether FUSE connects the failures.

Keep the overall verdict open. Repeat the failed lanes on a healthy runner
with JDK 25 once orphan reaping and rootful container startup respond.
Deployment-specific Portal isolation and resource qualification still require
candidate evidence.

**Follow-up on the same SHA (2026-12-03):**
[GitHub CI run 47083862244](https://github.com/Pilleo/mazewall/actions/runs/47083862244)
was dispatched on the exact candidate. The confined job passed all 42 tests
with zero skips on a GitHub-hosted runner. The receipt recorded the exact
SHA before and after the run, exit code zero, and no running container PID.
The core job also passed its host unit, reproducibility, configuration-cache,
and privileged baseline gates. The workflow failed overall because the
optional adapter build and dependency verification failed. The optional
adapter build failed compiling Koog's Java test fixture,
which still called the former one-argument `PreparedPortalOperation`
constructor. With the fixture updated locally, the Koog, Spring Boot, and
starter build targets passed on OpenJDK 25.0.5.1 with strict
configuration-cache checking.

The security job also stopped at Gradle dependency verification. It lacked
the SHA-256 entry for the already-locked Coroutines 1.8.0 JVM POM. The
working fix pins the Maven Central bytes, which matched the cached POM.
All eight SDK scans passed on OpenJDK 25.0.5.1 with the same digest-verified
security snapshot that GitHub used. Both fixes need CI evidence on their own
candidate SHA.

Locally, OpenJDK 25.0.5.1 passed 54 focused IPC, schema, resource-limit, and
launch-profile tests with no skips. With artifacts staged from the same
revision, the published plugin, Java digest worker, and Kotlin digest worker
passed. The generated source hashes and dependency graphs matched between the
lock-generation and verification runs after normalizing the evidence paths.

## Process and thread policy observation

The published-artifact fixture checks the worker PID and parent after readiness.
From the host, it reads status for the worker leader and every thread that
remains present during inspection. Each observed thread has no-new-privileges
set, Seccomp filter mode, and the same filter depth. The depth is greater than
the host's. The same worker completes an ordinary operation and the test checks
its exit after runtime close. These observations apply to the tested deployment.
The process-isolation gate remains open for target-deployment isolation evidence.

## Verified checkpoint `89ced5bd6` on 2026-12-02

OpenJDK 25.0.5.1 on Linux `7.3.6-x64v3-xanmod1` passed the host build on
`89ced5bd6a1ff980587e5979422e3f24f21ad8e9`. The Portal host results covered
192 runtime unit tests, 63 runtime integration tests, 70 codegen tests and
54 worker tests. Four integration cases were skipped in that lane because they
require a supervisor or delegated cgroup. The warning ratchet passed.

The dedicated supervisor run passed all six systemd cases. The rootful Docker
29.10.1 lane passed all 16 resource-launch cases with delegated cgroup v2 CPU,
memory, task, and block I/O controllers. There were no skips in either run.
The delegated lane used the test-runner image
`sha256:82fa48e778116bb6504c564f1a8bb2ffce7735ffaa8fc0afa295882960701f3a`.

The staged Java and Kotlin digest consumers passed. A held-dispatcher fixture
confirmed that a queued generated call uses bytes copied at submit time, a
shorter deadline can expire before dispatch, and the separate worker exits
after runtime close. This adds host request ownership evidence to the
resources and lifecycle gates.

The release verdict remains open pending deployment-specific process isolation
and a complete signed-off matrix on a single release revision.

## Verified checkpoint `b8caba84a` on 2026-12-02

OpenJDK 25.0.5.1 on Linux `7.3.6-x64v3-xanmod1` passed the following lanes
on `b8caba84a3ff12b36662e00b88a58539b19a7279`.

| Lane | Evidence |
|---|---|
| Full build | `scripts/run_local_build.sh build --console=plain` passed host verification and all 42 confined Docker tests with zero skips. The Detekt ratchet and backlog index passed. |
| Delegated resources and strict startup | All 16 `RequiredWorkerLaunchProfileTest` cases passed in a disposable cgroup v2 namespace with CPU, memory, process and I/O delegation. Tests verified readiness, request execution and physical recovery of owned resources. |
| Supervisor, filtering and warm-up | All six systemd cases passed, including the graceful control. The stalled-hook worker exited 5,019 ms after observed host death. Each case removed the unit cgroup without controller rescue. `FilteredPortalSpawnTest` and `PortalWarmUpIntegrationTest` also passed. |
| Staged consumers | Java and Kotlin digest hosts ran from staged Portal publications under `portal-compute`. The Java host rejected oversized input before dispatch. Both verified the SHA-256 reply, separate worker PID, host classpath separation and worker retirement. Fresh builds with generated and unchanged locks passed. |

Keep the release verdict open. The checkpoint covers generated synchronous
request-byte ownership. The queued typed submission path in #757 and the
deployment-specific policy and isolation controls in the gate matrix still
need candidate evidence.

**Candidate baseline (2026-12-02):**
`6a8969fd6` pins the previously verified #698 worker resource limits and
#305 capacity admission. Its source passed the JDK 25 split build, 42 confined
Docker tests, all 13 resource-launch tests in a dedicated cgroup with real
CPU, memory, tasks and block I/O controllers, and the staged Java and Kotlin
consumer checks. These receipts cover the resource controls, profile compatibility
and capacity admission. The complete matrix must run on the eventual release SHA.

**Strict launch evidence (2026-12-02):**
OpenJDK 25 passed all nine `PortalLaunchProfileTest` tests. The owned Docker
cgroup ran all 16 `RequiredWorkerLaunchProfileTest` tests with CPU, memory,
tasks and block I/O delegation. Tests exercised an allowed environment and
request, an unexpected environment entry, a live parent descriptor without
close-on-exec, and an undeclared descriptor actually present in the child.
The strict worker refused the unexpected entry and the live extra descriptor
before guest construction. The tested launcher left the parent's descriptor
behind and the strict worker completed the request using the authorized control
socket. Tests checked process, socket and endpoint retirement.

Generated synchronous calls now acquire a shared request-byte reservation
before encoding. The request-budget regression held a real encoder and
observed rejection without starting a second encoder, then verified that
the reservation became available. Submit-time ownership for queued typed
operations remains open under #757.

The systemd user-unit proof under #562 passed the graceful control and all five
abrupt-host-death cases with the strict launch profile and no controller rescue.
Its external controller verified host and worker identity, actual SIGKILL status,
physical process exit and cgroup removal. Qualify again on the final candidate.

**Earlier local evidence (2026-12-02):**
The working candidate based on `40c39960d` was tested with OpenJDK 25.0.5.1
on Linux `7.3.6-x64v3-xanmod1`.

The split JDK 25 build exited successfully. The host build ran 341 Portal
tests successfully and skipped the delegated-cgroup case in that lane. The named
delegated-cgroup run below covered that case. The rootful Docker confined lane
passed 42 tests with zero skips, and its receipt verified container state,
namespace, ownership and result freshness.

- `FilteredPortalSpawnTest` verifies normal worker execution, filtered startup
  and replacement refusal, and physical retirement. The release-cut issues
  #786 and #428 are archived.
- `PortalManifestGeneratorTest` distinguishes same-name nested record widths
  across independent classloaders. `StableWorkerCacheGenerationTest` exercises
  matching artifacts, mixed schema rejection, and stable tampering rejection.
- `PortalCodecTest` verifies the aggregate decode limit.
  `PortalWorkerMainTest` checks the fixed policy's explicit cross-process
  inspection denials. Deployment-specific identity and signal controls remain
  unqualified.
- `RequiredWorkerLaunchProfileTest` passed all eight cases in a fresh
  delegated unit. The real worker had `memory.max=268435456` and
  `cpu.max=50000,100000` before permit, dispatched a guest call, exited,
  and released its sockets, endpoint and cgroup. The synthetic environment and
  FD controls cover the selected launch profile. Compatibility launch still
  inherits the operator's deployment environment.
- `PortalReplacementMachineTest` and the broker crash-loop regression verify
  a rolling budget, exact retirement, and terminal admission.
- The candidate baseline adds the hard task and open-file caps and block I/O
  limits. Aggregate host request-byte admission remains open under #757.
- Qualify abrupt host death under a systemd service with the Java host as
  `MainPID`, `Type=exec`, `ExitType=main`, `KillMode=control-group`,
  `TimeoutStopSec=5s`, and `Restart=no`. The external controller must observe
  retirement without rescue. Record where the supervisor owns that guarantee.

---
<!-- id: issue-20261202-003839-158-qualify-the-portal-m1-release-on-a-single-candidat  file: issue-20261202-003839-158-qualify-the-portal-m1-release-on-a-single-candidat.md -->
