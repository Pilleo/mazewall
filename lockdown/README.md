# Mazewall Lockdown

Lockdown is for Linux JVM services that need to launch external programs during
startup, if at all, but have no reason to do so while serving requests. After
startup, the service can ask the kernel to deny external program execution
across the entire JVM process, including existing and future threads. That
removes one capability compromised code could otherwise use.

`:lockdown` exists to deliver this protection as a standalone library. It is
available as a legacy snapshot (`io.mazewall:mazewall-lockdown`), with
`kotlin-stdlib` as its only runtime dependency. You do not need the experimental
worker sandbox, Landlock, profiler, or Portal runtime. For the developer preview,
see the [Enforcer quickstart](../README.md#quickstart-process-wide-lockdown).

## Install at startup

Follow the [installation guide](../GETTING_STARTED.md#gradle-dependency) for
GitHub Packages or a local snapshot. The legacy qualification targets are
HotSpot JDK 22 and 25 on Linux x86_64. Grant native access to `io.mazewall.lockdown`
on the module path or `ALL-UNNAMED` on the classpath.

```java
import io.mazewall.lockdown.Mazewall;
import io.mazewall.lockdown.ProcessPolicy;
import io.mazewall.lockdown.RuntimeProfile;

// On the startup platform thread, after required helper commands and before readiness:
Mazewall.installOnProcess(ProcessPolicy.denyProcessCreation(RuntimeProfile.HOTSPOT_JIT));
```

Adding the dependency does not activate lockdown. Let installation failure abort
startup. Once installed, the filter cannot be removed from the running process;
restart to change to a less restrictive policy.

## Know the boundary

The default preset denies `execve`, `execveat`, `memfd_create`, `io_uring_setup`,
and `io_uring_enter`. Despite its name, `denyProcessCreation()` still permits
`fork` and `vfork`; those children inherit the filter. Programs started before
installation are not retroactively restricted.

This is not a sandbox for arbitrary JVM code. Lockdown does not prevent code
execution inside the JVM, restrict ordinary file or network access, or stop
requests to an external service that can launch programs on your behalf.

- [Startup placement and runtime profiles](../GETTING_STARTED.md#startup-placement--runtime-profiles)
- [Support and preset contracts](../STABILITY.md)
- [Public API](../docs/public-api.md)

## Test against an outer OCI filter

With the local rootful Docker daemon and a JDK 25 runner image already present,
run from the repository root.

```bash
./gradlew :lockdown:prepareLockdownOciFixtures
bash scripts/test_lockdown_oci_matrix.sh
```

The matrix runs the packaged library in a fresh container per case. It checks
the default Docker profile, pre-set `no_new_privs` with its setter blocked, and
TSYNC installation denied with `EPERM`, `EACCES`, or `EINVAL`. It defaults to
the local `mazewall-test-runner` image. Set `MAZEWALL_LOCKDOWN_OCI_IMAGE` to
select another locally available JDK 25 image.
