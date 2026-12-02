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

**Local evidence (2026-12-02):**
The working candidate is based on `40c39960d` and was tested with OpenJDK
25.0.5.1 on Linux `7.3.6-x64v3-xanmod1`. Record a single committed candidate
revision before assigning a release verdict.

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
  a rolling budget, exact retirement, and terminal admission. Abrupt host
  death under a non-returning guest remains open under #562.
- Hard PID/thread and FD caps and aggregate host request-byte admission remain
  open under #698 and #757.

---
<!-- id: issue-20261202-003839-158-qualify-the-portal-m1-release-on-a-single-candidat  file: issue-20261202-003839-158-qualify-the-portal-m1-release-on-a-single-candidat.md -->
