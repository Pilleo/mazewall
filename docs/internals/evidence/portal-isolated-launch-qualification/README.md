# Portal isolated-launch qualification (#197)

This record covers the dedicated-identity Portal launcher implementation in the
working candidate based on `461d92399ddf2cf11a85040b6e2ec100d2c9638a`. The
candidate ran in the disposable Multipass VM `mazewall-pidtest` on Linux
`7.0.0-44-generic` with OpenJDK `25.0.5.1`. It is implementation evidence for
#197, not the final published M1 candidate verdict tracked by #158.

## Production launcher gate

Command:

```text
./gradlew --no-daemon :portals:runtime:isolatedLauncherQualification \
  -PmazewallPortalIsolatedLauncherQualification=true --console=plain
```

Result: one test, zero skips, zero failures, zero errors. The opt-in JUnit
scenario took 12.787 seconds.

The external observer verified:

- the root service rejected a same-group client with the wrong UID;
- each worker had one reserved UID/GID, no supplementary groups, zero effective
  or bounding capabilities, and no-new-privileges;
- the worker was PID 1 in a child PID namespace and used a distinct mount
  namespace with procfs containing only its own namespace PID;
- broker procfs was absent from the worker view;
- the worker belonged to its service-owned cgroup and inherited only the
  reviewed startup descriptors;
- a packaged request succeeded, crash replacement used a new physical worker,
  and graceful close removed the worker and cgroup;
- abrupt broker death retired the worker and its cgroup;
- abrupt launcher `SIGKILL` retired the worker through the post-credential
  parent-death signal; restart removed only verified stale state and served a
  fresh isolated worker.

The final receipt contains:

```text
ABRUPT_BROKER_RETIRED worker=17746
SERVICE_RESTART_RETIRED crashed=17799 replacement=17866
```

The opt-in JUnit receipt is `build/issue197-vm/qualification-opt-in-junit.xml`.

## Native cross-process policy gate

Command:

```text
./gradlew --no-daemon :portals:worker:test \
  --tests io.mazewall.portal.worker.PortalWorkerNativeIsolationTest
```

Result: one test, zero skips, zero failures, zero errors in the same VM and JDK.
The fixture first executed harmless pre-containment probes. After installing the
actual worker policy it invoked `ptrace`, `process_vm_readv`,
`process_vm_writev`, and `pidfd_getfd` through native syscall paths and observed
`EPERM` for every operation. The contained test subprocess also lost access to
its test parent's `/proc/<pid>/status`, `maps`, and descriptor directory. The
production launcher gate above verified the dedicated credentials and the
worker-only procfs view.
The raw receipts are `build/issue197-vm/native-isolation.log` and
`build/issue197-vm/native-isolation-junit.xml`.

## Residual boundary

This evidence establishes the tested userspace boundary and cleanup behavior.
It does not establish a VM or kernel boundary. The root launcher, host kernel,
JDK, immutable worker artifacts, and explicitly granted capabilities remain
trusted. The worker still shares hardware and the kernel with the broker.
Kernel defects, microarchitectural side channels, privileged operators, and
application data intentionally copied or granted to the worker are outside the
claim.
