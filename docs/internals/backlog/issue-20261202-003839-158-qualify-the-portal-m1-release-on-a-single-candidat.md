---
title: "Qualify the Portal M1 release on a single candidate revision"
severity: "HIGH"
status: "deferred"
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
| Process-wide policy | #557, #895, #762 | Required readiness follows verified policy on existing threads. A supported JVM still functions, harmless program execution is denied, and outgoing signals stay within the worker's Landlock domain and nested domains. |
| Process isolation | #197 | Identify the broker and guest processes, verify policy denials, and record the deployment-specific limits of the boundary. |
| IPC | #809 | Valid request succeeds. Invalid framing, descriptors and replies fail before delivery and release owned resources. |
| Schema | #992 | Equivalent contracts agree and mismatched recursive layouts fail before guest entry. |
| Artifacts | #749 | Verified classpath works. Tampered or mismatched artifacts fail before guest entry. |
| Inheritance | #531, #203 | Only allowed launcher inputs and descriptors reach the worker. Use synthetic values. |
| Resources | #698, #757 | Real finite CPU, memory, process/thread and FD controls, bounded host allocation and logs, and positive service under the same policy. |
| Recovery | #066, #932, #562 | Observe exact worker death and bounded replacement after crashes and host death. Check no replay and record any rescue separately. |
| Fail-closed lifecycle | #084 | Startup, RPC, deadline, cancellation and shutdown failures preserve ownership through physical cleanup and never run the guest in the host. |

## Candidate `e5fea2d06` (2026-12-03)

[GitHub CI](https://github.com/Pilleo/mazewall/actions/runs/47092221276) passed
on JDK 25 for `e5fea2d06e030e0d4dddf911129ca0bf4f4f7a75`. All 42
[confined kernel tests](https://github.com/Pilleo/mazewall/actions/runs/47092221276/job/144203877565)
ran with zero skips, and the container exited successfully with no running PID.
OpenJDK 25.0.5.1 passed the staged Java and Kotlin digest consumers, the
stateful counter, and all eight standalone parser tests. Local receipts are
under `build/portal-qualification/e5fea2d06/`.

The test names below identify passing results in the
[core JUnit artifact](https://github.com/Pilleo/mazewall/actions/runs/47092221276/job/144203877685)
and the [published acceptance job](https://github.com/Pilleo/mazewall/actions/runs/47092221276/job/144203877562).

| Gate | Candidate evidence |
|---|---|
| Launch and scope | `ProcessBrokerIntegrationTest` exercised startup, replacement, and exact child retirement. `FilteredPortalSpawnTest` proved that a filtered broker refuses acquisition and replacement before creating a listener. |
| Process-wide policy | `RequiredWorkerParentAuthorizationTest` verified installation ordering and failed startup reaping. `RequiredWorkerGenerationTest` verified readiness with the approved generation. `WorkerPhysicalReceiptLifetimeTest` observed that the worker's policy receipt stays rooted until physical reap. |
| Process isolation | The published Koog fixture recorded broker PID 873 and worker PID 897 in its test namespace, verified the guest class was absent from the broker classpath, and observed physical worker retirement. The later disposable-host qualification under resolved #197 verified native cross-process denials plus dedicated credentials, PID/mount namespaces, worker-only procfs, authenticated launch, and physical cleanup. |
| IPC | `PortalFrameTest` and `PortalGeneratedDescriptorTest` validated framing and descriptor checks. `ProcessBrokerIntegrationTest` covered a granted-FD round trip and exact child retirement after a malformed reply, with zero replay. |
| Schema | `PortalManifestGeneratorTest` checked recursive record and parameterized shapes. `PortalConventionsFunctionalTest` verified rejection of a mismatched packaged worker before readiness. |
| Artifacts | The staged plugin and consumers passed against the candidate publications. `StableWorkerCacheGenerationTest` rejected a substituted implementation with matching service metadata before launch. |
| Inheritance | The passing `RequiredWorkerLaunchProfileTest` cases covered selected synthetic environment entries, refusal of undeclared entries or descriptors before guest entry, and physical child retirement. |
| Resources | `RequiredWorkerLaunchProfileTest` verified the kernel file-descriptor cap and startup cleanup. The dedicated run passed all 16 cases, including delegated CPU, memory, task, and block-I/O checks. `ProcessBrokerIntegrationTest` verified request and reply reservations, and `PortalWorkerOutputTest` verified bounded diagnostics. |
| Recovery | `ProcessBrokerIntegrationTest` verified crash replacement, bounded restart, and physical retirement. The published stateful counter verified terminal state loss. The dedicated systemd run verified all six host-exit cases and observed physical cleanup without rescue. |
| Fail-closed lifecycle | `ProcessBrokerIntegrationTest`, `PreparedPortalOperationIntegrationTest`, and `AcceptedSocketCancellationIntegrationTest` exercised startup failure, deadlines, cancellation, and shutdown while retaining physical cleanup ownership. |

### Post-reboot deployment checks on the same candidate

The initial deployment preflight on Linux `7.3.6-x64v3-xanmod1` timed
out querying systemd and Multipass. After reboot, systemd and the
`mazewall-pidtest` guest responded. The dedicated checks below verified
candidate `e5fea2d06e030e0d4dddf911129ca0bf4f4f7a75` on host Linux
`7.3.7-x64v3-xanmod1`.

- **Supervisor.** OpenJDK 25.0.5.1 passed all six
  `PortalHostDeathIntegrationTest` cases with zero skips. The graceful
  control and the five abrupt cases observed physical exit and cgroup
  removal without rescue. The stalled-hook worker exited 5,005 ms after
  observed host death. See `post-reboot-supervisor.log` and
  `post-reboot-supervisor.xml` in the candidate receipt directory.
- **Resources.** The host user unit exposed `cpu`, `memory`, and `pids`
  but lacked `io` and exited before running tests. A separate rootful
  Docker 29.10.1 run with all four controllers passed all 16
  `RequiredWorkerLaunchProfileTest` cases with zero skips on Temurin
  25.0.4+7. The test recorded finite controls before permit, a genuine
  guest request, and physical teardown of the child, its sockets, endpoint,
  output pump, and cgroup. The runner image was
  `sha256:82fa48e778116bb6504c564f1a8bb2ffce7735ffaa8fc0afa295882960701f3a`.
  The container exited with status zero and PID zero, then was removed.
  See `post-reboot-delegated-docker.log`.

The subsequent deployment run in the disposable VM passed the packaged
Java and Kotlin digest, stateful counter, and synthetic file-denial controls
on Linux `7.0.0-44-generic` and OpenJDK 25.0.5.1. The digest fixtures
verified distinct processes, policy installation across the observed worker
threads, ordinary request execution, and physical worker retirement. The
file-denial fixture verified that the broker could read a synthetic file
and the worker was denied. See `issue-197-vm-run.log`. The interpreter
check of the same packaged worker policy confirmed the four expected
cross-process syscall denials on AMD64 and AArch64. See
`issue-197-compiled-policy.log`. The topology observation confirmed that
the stock launch shared UID, GID, user/PID/mount namespaces, and procfs with
the broker and left a synthetic broker-only descriptor behind. It also
verified an ordinary request and physical retirement. See
`issue-197-topology.log`. The dedicated-identity work then closed the native
cross-process gap under
[#197](resolved/issue-20261120-170313-197-portal-process-isolation.md). Keep
#158 and the release verdict open only for the complete matrix on one committed,
published candidate revision.

### Dedicated-identity launcher evidence

The working implementation after that stock-launch observation passed the
explicit `isolatedLauncherQualification` task, selected with
`-PmazewallPortalIsolatedLauncherQualification=true`, in the same disposable VM on
Linux `7.0.0-44-generic` and OpenJDK 25.0.5.1. The root service rejected a
wrong broker UID, launched workers with reserved credentials and no groups or
capabilities, and established distinct PID/mount namespaces with a worker-only
procfs view. Packaged calls, crash replacement, graceful retirement, abrupt
broker death, launcher `SIGKILL`, strict stale-state recovery, service restart,
and a post-restart call all completed with physical process/cgroup cleanup.

In a separate test, the installed worker policy returned `EPERM` from native
`ptrace`, `process_vm_readv`, `process_vm_writev`, and `pidfd_getfd` probes and
denied access to the test parent's proc status, maps, and FD directory. See the
[dedicated qualification record](../evidence/portal-isolated-launch-qualification/README.md).
This closes the implementation-specific evidence expected from #197, including
its JDK 25 host and confined completion gate. It does not close #158: the
complete release matrix must still run on one committed, published candidate
revision.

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

## Process-wide signal scope evidence (2026-12-03)

The #762 working candidate based on `2d2bfc630` passed the same-UID signal
isolation test and the dedicated launcher regression on JDK 25. The test
observed denial from existing and new worker threads, with positive controls
for same-worker delivery and JVM coordination. Carry these checks into the
release matrix on the published candidate revision.
[#762 qualification](resolved/issue-20261103-235252-762-isolate-cross-process-signals-in-the-required-port.md)

The #562 working candidate adds packaged Java and Kotlin usage checks and
repeats delegated-resource and supervisor cleanup controls on JDK 25. PRT-04
is resolved with a shared close deadline and retained-owner retry evidence.
Carry those controls into the published-candidate matrix.
[#562 consumer and deployment evidence](resolved/issue-20261103-101536-562-qualify-portal-process-boundary-usage-safeguards-w.md#consumer-and-deployment-evidence-2026-12-03)

---

**Deferred (2026-12-13):** Deferred to Track 3–4 (`docs/plans/2026-12-13-mazewall-master-strategy-roadmap.md`) while Track 0–2 work focuses on `:enforcer`, `MazewallProcess`, Spring AI, and core `:profiler` stability.

---

## Deferral Reason & Unblock Path

**Reason:** Portal post-M1 hardening, batching/codec performance, and framework pilot items (note: `619` is partially superseded for root-launcher deployments by resolved `#197`, and `457` already tests current `PortalCodec` equivalence while waiting on `#684`) are deferred to Track 3–4 while Track 0–2 prioritizes `:enforcer`, `MazewallProcess`, Spring AI, and `:profiler` stability.

**Unblock Path:** Resume in Track 3–4 after Track 0–2 ships, following dependency order (`#291` -> `#201` -> `#452`, `#684` -> `#457`, `#388` -> `#106`, and delegated cgroup v2 host setup for `#932`/`#158`).

<!-- id: issue-20261202-003839-158-qualify-the-portal-m1-release-on-a-single-candidat  file: issue-20261202-003839-158-qualify-the-portal-m1-release-on-a-single-candidat.md -->
