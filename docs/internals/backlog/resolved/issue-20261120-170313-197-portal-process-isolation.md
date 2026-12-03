---
title: "Portal process isolation"
severity: "HIGH"
status: "resolved"
priority: high
dependencies: []
component: "portal-runtime"
target_modules: []
target_files: []
target_symbols: []
open_questions: false
---

# 🟡 [Severity: HIGH]: Portal process isolation

**Context:**
Confirm arbitrary native worker execution cannot read or modify the broker's memory; test ptrace, process_vm_readv/writev, /proc, and pidfd_getfd paths under the actual worker policy. (Java4Shell-roadmap P0 #3)

**Needed:**
1. Reproduce a native worker-side memory read/write attempt through each listed path under the current worker policy.
2. Close any path that reaches broker memory; document the residual cross-process surface.
3. Add disposable-host isolation regression tests for the closed paths.
4. Wire results into the Portal baseline qualification gates.
5. Run owning focused checks and the project completion gate.

## Candidate deployment evidence (2026-12-03)

The staged publications for candidate
`e5fea2d06e030e0d4dddf911129ca0bf4f4f7a75` ran as an unprivileged user in
the disposable `mazewall-pidtest` Linux VM. The guest ran kernel
`7.0.0-44-generic` and OpenJDK 25.0.5.1. The transfer archive and each
runtime artifact passed SHA-256 verification before execution.

| Existing check | Observed result |
|---|---|
| Java and Kotlin digest consumers | The packaged Portal calls returned the expected digest. The fixtures verified a distinct worker PID and parent, a worker implementation absent from the broker classpath, and no-new-privileges and a consistent Seccomp filter depth across the worker threads observed at readiness. Every acquired worker exited after close. |
| Stateful counter | The guest reported the worker PID and maintained state between calls. After physical worker death, the old runtime reported terminal state loss. Reopening started a new worker with fresh state. |
| Landlock file control | The broker read an operator-created synthetic file. The worker's access to the same file was denied. The fixture and external runner both verified worker retirement, and the runner removed its temporary guest directory. |

The receipt is `build/portal-qualification/e5fea2d06/issue-197-vm-run.log`.
`PortalWorkerMainTest` verifies the cross-process syscall policy entries in
the candidate's CI run. The VM evidence verifies runtime policy installation
and filesystem allowlisting for the tested deployment. The listed native
broker-memory and descriptor checks still require separate evidence.

### Compiled filter check

On OpenJDK 25.0.5.1, the production compiler compiled the packaged worker's
combined static policy into 84 instructions for AMD64 and 80 for AArch64.
The worker JAR matched the SHA-256 digest of the worker JAR embedded in the
VM-tested consumer bundle. The repository's BPF interpreter returned
`ERRNO(EPERM)` for `ptrace`, `process_vm_readv`, `process_vm_writev`, and
`pidfd_getfd` on both architectures. The `getpid`, `read`, `write`,
and `futex` controls returned `ALLOW` on both.

The receipt is
`build/portal-qualification/e5fea2d06/issue-197-compiled-policy.log`.
The interpreter evaluates synthetic syscall inputs. The result establishes
compiled Seccomp behavior and leaves native deployment and procfs isolation
qualification open.

### Observed broker-managed deployment

The packaged `portal-compute` strict baseline on the same candidate and VM
completed a digest call while the broker observed the live worker from
outside it. Broker PID 2816 launched worker PID 2841 directly. Both had
UID and GID 1000 and the same user, PID, and mount namespaces and procfs
mount. The worker had no-new-privileges enabled and one Seccomp filter.
A synthetic descriptor held open by the broker was absent from the
worker's descriptor inventory. The worker exited after close and its procfs
entry disappeared. See
`build/portal-qualification/e5fea2d06/issue-197-topology.log`.

The stock path uses the JDK process launcher and a socket in an owner-only
broker directory. A stronger reference deployment with a dedicated worker
UID and its own PID namespace and procfs mount requires a launch path that
can establish them and authenticate the control channel without widening
access to the broker's private endpoint. Its qualification should record
the effective credentials, namespace and procfs view, startup descriptor
inventory, successful request, and physical cleanup on one candidate.
The observed deployment shares PID and procfs visibility, so this run
leaves the native isolation gate open.

## Dedicated-identity implementation evidence (2026-12-03)

The opt-in operator launcher now closes the deployment gap described above.
It authenticates the configured broker with kernel `SO_PEERCRED`, selects only
root-owned registered artifacts and limits, leases a unique reserved UID/GID,
and starts the worker as PID 1 in a child PID namespace with its own procfs
mount. Supplementary groups and all capability sets are empty,
no-new-privileges is set, and the worker is attached to an owned cgroup before
permit. A launch UUID, broker-visible PID, worker-local PID, request digest,
resource contract, and service-measured generation bind descriptor handoff,
permit, acknowledgement, and READY.

The launcher request format carries the broker's remaining startup budget. The
service rejects a budget above the registered maximum, and preparation,
response, and descriptor delivery share the bounded deadline. Broker close is
a lifetime revocation token. Credentials are released only after process,
cgroup, endpoint, output, and descriptor retirement.

The disposable `mazewall-pidtest` VM ran Linux `7.0.0-44-generic` and OpenJDK
25.0.5.1. `isolatedLauncherQualification` passed with one test, zero skips,
zero failures, and zero errors. It verified wrong-UID rejection, packaged calls,
dedicated credentials, distinct PID/mount namespaces, worker-only procfs,
descriptor inventory, crash replacement, abrupt broker death, and physical
cleanup. A `SIGKILL` of the launcher also retired its live worker; restart then
reconciled only verified empty cgroups/stale endpoints and served a new worker.
The final receipt recorded:

```text
ABRUPT_BROKER_RETIRED worker=17746
SERVICE_RESTART_RETIRED crashed=17799 replacement=17866
```

`PortalWorkerNativeIsolationTest` passed on the same VM/JDK with one test and
zero skips/failures/errors. After installing the actual worker policy it invoked
native `ptrace`, `process_vm_readv`, `process_vm_writev`, and `pidfd_getfd`
paths and observed `EPERM` for each. The contained test subprocess lost access
to its test parent's proc status, maps, and descriptor directory. The production
launcher gate verified the dedicated credentials and that its worker's procfs
view excluded the broker. Host-focused Platform, Portal runtime unit/integration,
and native worker suites also passed.

Detailed setup, residual shared-kernel limits, and local receipt paths are in
[the qualification record](../../evidence/portal-isolated-launch-qualification/README.md).

The JDK 25 completion gate passed through
`./scripts/run_local_build.sh build --console=plain`: the host BASELINE lane
completed 299 tasks in 9m22s, then the rootful CONFINED lane completed 31 tasks
in 2m43s. The privileged launcher qualification is intentionally excluded from
ordinary builds and remains an explicit disposable-host gate selected with
`-PmazewallPortalIsolatedLauncherQualification=true`; that opt-in form was
rerun in the VM with one test and zero skips or failures.

---
<!-- id: issue-20261120-170313-197-portal-process-isolation  file: issue-20261120-170313-197-portal-process-isolation.md -->
