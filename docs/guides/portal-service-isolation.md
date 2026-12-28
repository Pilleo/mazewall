# Portal Service Isolation

Portals move a value-oriented Java or Kotlin service implementation into a
restricted local child JVM while callers retain its interface. This is a local
process-isolation mechanism, not remote execution, a general DI framework, or
a replacement for normal service boundaries.

## Quickstart & Adoption Ladder

Start small and layer hardening only when your threat model or latency budget asks for it:

1. **Zero-codegen isolation (`Portals.isolate`):** Wrap a plain Java or Kotlin interface in a strict Linux worker JVM in a few lines — no framework integration or build plugin required.

   ```kotlin
   val config = PortalIsolateConfig(
       workerClasspath = workerRuntimeJars + listOf(contractJar, implJar),
       workerProfile = PortalWorkerProfile(maxHeapBytes = 64L * 1024 * 1024),
       limits = PortalRuntimeLimits(workers = 1),
   )
   Portals.isolate(MyService::class.java, "example.MyServiceImpl", config).use { portal ->
       val result = portal.service.process(input)
   }
   ```

   ```java
   var config = new PortalIsolateConfig(workerClasspath);
   try (var portal = Portals.isolate(MyService.class, "example.MyServiceImpl", config)) {
       var result = portal.getService().process(input);
   }
   ```

   When you want zero reflection and build-tool-neutral compile-time stubs (Maven, Gradle, Bazel, javac, JDT), add `:portals:processor` as an annotation processor as an alternative to the Gradle plugin described below.

   **Local non-Linux development:** Opt in with `PortalContainmentPolicy.CrossPlatformDevOnly` on `PortalIsolateConfig.builder().containmentPolicy(...)` or `RawPortal.Builder.containmentPolicy(...)` (note: `JdkUnixDomainPortalChannel` is the underlying low-level SPI transport). **Warning: `CrossPlatformDevOnly` provides process and heap separation ONLY with zero OS kernel containment (no Seccomp, no Landlock, no cgroups). Never use it for untrusted inputs in production.** Set `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true` in production environments to hard-refuse `CrossPlatformDevOnly` with `PortalIsolationException`.

2. **Bulk I/O, lifecycle & elasticity:** Move large payloads to `PortalBlob` (sealed `memfd` zero-copy; outbound `PortalBlob`, `@PortalHandle`, and caller-thread callbacks are `@MazewallExperimental` building blocks), stream finite byte flows over `pipe2` `InputStream`/`OutputStream`, enable `maxConcurrencyPerWorker`, isolate per-request scratch files with `PortalScratchPolicy.EphemeralDir(parentDirectory)` (without a phantom `maxBytes` field — use a sized `tmpfs` mount for aggregate quotas), and tune stateless pools with `PortalRecyclePolicy` (`Reuse`, `OneShot`, `MaxCalls`, `MaxUptime`, `TenantLease`), `standbyWorkers`, and elastic `minWorkers..workers` (including scale-to-zero).

3. **Production hardening & startup acceleration:** Direct `PortalRuntime` and codegen-free `RawPortal` (with `PortalClasspath`) run on **Linux 5.13+** (Landlock ABI v1+ + Seccomp `TSYNC`). Combine `PortalSealedSpawner` (Linux pre-exec hardened launch) or the optional root daemon `PortalIsolatedLauncherService` (dedicated UID/GID + PID/mount/IPC/net namespaces + **Linux 7.0+ / Landlock ABI v8 `TSYNC`**) with JDK 25 Leyden Tier A (`-XX:AOTCache` base archive verified via `worker.aot.attest`; guest-JAR Tier B training remains deferred, and `jdk.module.addmods` containing `jdk.internal.vm.ci` or conflicting env flags fail closed). `PortalNativeWorkerMain` (GraalVM 25 Native Image `portal-native-worker` persistent and `--isolate-per-call`) is an experimental standalone worker binary not yet wired into `ProcessBroker`. Note that `--isolate-per-call` is a **static-reset-only** boundary: each call executes in a fresh Graal `Isolate` (resetting Java heap and static state), but OS-level process/kernel state such as file descriptors, Seccomp, and Landlock remain process-wide.

**v1.0 API surface:** Prefer `Portals.isolate`, `PortalRuntime.open(config, PortalRuntimeOptions)`, `PortalRuntimeConfig.builder()`, `PortalRuntimeLimits.builder()` (with `java.time.Duration` deadlines), `PortalIsolateConfig.builder()`, `PortalWorkerProfile.builder()`, `PortalRuntimeOptions.builder()`, `PreparedPortalOperation.call(...)`, `RawPortal.builder(handlerClassName, handlerClasspath)`, and typed `PortalTimeoutException`. Legacy `PortalGroup`, `PortalServiceRef`, `PortalReadRoot`, and `PortalReadGrant` have been removed.

## What crosses the boundary

Generated stubs copy request and response values. Supported values include
primitives, strings, byte arrays (`byte[]`/`ByteArray`), primitive arrays
(`int[]`, `long[]`, `double[]`, etc.), `UUID`, `Instant`, `java.time.*`
(`LocalDate`, `LocalTime`, `LocalDateTime`, `Duration`, `Period`), `URI`,
`BigDecimal`, `BigInteger`, enum names, copied `List`/`MutableList` and
`Map`/`MutableMap` contracts, closed `sealed` hierarchies and `data object`
singletons, nullable DTO components (`T?` / `@Nullable`, excluding nullable
generic type arguments), custom `PortalTypeAdapter` codecs, `suspend` functions,
and validated constructor-backed records/objects composed from those values.

For bulk data, stateful objects, and callbacks:

- `PortalBlob` passes large read-only byte payloads through a sealed `memfd`.
- Bounded `pipe2` `InputStream` / `OutputStream` streaming transfers finite streams
  when declared on the contract.
- `@PortalHandle` keeps worker-owned opaque object instances pinned across calls
  without copying internal state to the host.
- Caller-thread host callbacks let a worker invoke an explicit callback interface
  supplied for the duration of a call.
- `Capability.ReadFd` is the explicit advanced inbound capability type. It is
  never returned and never flows worker-to-host.

Paths, object identity, Java serialization, and reactive streams are unsupported.
Raw `InputStream` contracts remain rejected unless an inbound parameter explicitly
uses the `@PortalInputSnapshotAdapter(maximumBytes = …)` annotation. That adapter
copies at most the declared count without closing the caller's stream, and the
worker receives a fresh finite stream. Separately, `PortalInputSnapshot` is the
runtime capture helper (`PortalInputSnapshot.capture(...)`) that may spill into
an operator-selected directory and owns/deletes its spill data via `close()`.

## Build and launch inputs

For a single-project Gradle build, apply the portal codegen plugin alongside
`java` or `org.jetbrains.kotlin.jvm`, then opt in with `portalCodegen.services`.
Put contracts and DTOs in `src/portalApi/java` or `src/portalApi/kotlin`, worker
implementations in `src/portalWorker/java` or `src/portalWorker/kotlin`, and the
application in `src/main`.

```kotlin
import io.mazewall.portal.PortalInstanceMode

portalCodegen {
    services {
        register("digest") {
            contractName.set("example.Digest")
            implementationName.set("example.DigestWorker")
            instanceMode.set(PortalInstanceMode.STATELESS)
            policyProfile.set("portal-compute")
        }
    }
}

dependencies {
    add("portalApiImplementation", "io.mazewall:runtime:$mazewallVersion")
}
```

Declare shared dependencies on `portalApiImplementation` and worker-only
dependencies on `portalWorkerImplementation`. The plugin packages the shared API
and puts it on both classpaths. Host `implementation` and `runtimeOnly`
dependencies stay on the host. The registration name becomes the service ID and
its default isolation group. Set `isolationGroup` explicitly when services
should share a worker pool.

`build` compiles the worker and runs `portalCheck`. Run `portalCheck` directly
to validate a configured worker bundle before deployment. It checks generated
manifests and dispatcher descriptors, verifies that each registered
implementation is present and implements its contract, and checks public
constructor dependencies for missing bindings and cycles. It resolves classes
from the worker bundle without initializing them or running constructors.
Launch and readiness still verify runtime-selected profiles, kernel support,
and deployment configuration.

Use `portalDescribe` for validated method IDs, boundary field paths, format
versions, and artifact roles. Runtime-selected limits are shown as unresolved
until the application supplies its profile.
Existing projects can still configure `interfaces`, `registrations`, and
`workerSourceSet` manually. Select either named services or manual
registrations and worker source sets per project.

For a first deployment, run `./gradlew build portalDescribe` and check that
the reported service ID, group, instance mode and artifact match the host
configuration. If the bundle check passes but startup fails, check the
named launch and resource profiles before changing the service registration.
The [published plugin example](../../tests/consumers/portal-plugin/README.md)
shows both Java and Kotlin hosts opening the packaged worker.

### Typed isolation-group selection

Generate one catalog in the application-owned project and share that project's
compiled catalog with its callers. Registrations generated locally are included.
For services from other projects, add the producer artifacts containing their
generated manifests. Their shared contract classes must be available to the
catalog project.

```kotlin
portalGroupCatalog {
    packageName.set("example.portal")
    // For separately built services, include the producer artifact.
    // manifests.from(configurations.named("portalCatalogInputs"))
}
```

For the `digest` registration using its default isolation group, Java and
Kotlin use `runtime.get(PortalGroups.GROUP_DIGEST, PortalGroups.SERVICE_DIGEST)`.
Mixed group types fail compilation. The runtime verifies both IDs against the
loaded service registry, including for raw Java references and unchecked casts.
Generated names uppercase IDs and replace punctuation with underscores. A
collision fails generation with both original names. A group shares its
configured trust, state and failure scope.

### Optional host call check

Keep worker-only libraries off the host compile classpath. If an API must remain
available to host code, opt into `portalHostCallCheck` and name the exact
prohibited overload and its intended Portal entry. An optional exception names
an exact host caller method for that rule.

```kotlin
import io.mazewall.portal.codegen.PortalHostCallRule
import io.mazewall.portal.codegen.PortalJvmMethod

portalHostCalls {
    enabled.set(true)
    rules.add(
        PortalHostCallRule(
            PortalJvmMethod("example/Decoder", "parse", "([B)Lexample/Document;"),
            "document-parser",
            listOf(PortalJvmMethod("example/Diagnostics", "probe", "()V")),
        ),
    )
}
```

Enabling this wires the task into Gradle `check` and `build`. CI can run
`./gradlew portalHostCallCheck` directly with the same configured rules.
`portalCheck` remains the worker bundle preflight. The host scan covers compiled
Java and Kotlin in the main host source set and matches the symbolic target of
direct invoke instructions. Worker output is outside the scan. Dynamic dispatch
resolution, reflection, method handles, `invokedynamic`, JNI, agents and code
loaded later are outside its scope.

### Generated worker bundles

The plugin generates host stubs, worker dispatchers, immutable service manifests,
and a `portalWorkerBundle` ZIP with its SHA-256 sidecar. Configured generated
output directories must be pairwise disjoint
non-overlapping trees (including relative/symlinked aliases); overlapping
publication plans fail before modifying prior generated files. The bundle
contains only JARs under `lib/`, with a maximum of 256 entries and separate
64 MiB limits on archive bytes and expanded JAR bytes.

For a generated Gradle build, `publishPortalWorkerArtifactMetadata` publishes
opaque bundle bytes and digest-addressed resource metadata in the host artifact.
`PortalRuntimeConfig.load()` discovers those resources; the application still
supplies the required named resource profiles before opening the runtime. It can instead
provide the same `PortalWorkerArtifact(path, sha256)` through
`PortalRuntimeConfig`; a conflicting override is rejected. The runtime verifies
the archive digest, extracts it with entry and expanded-size limits, and
launches the child JVM only from the verified extracted JARs. It never uses the
host application's classpath as a fallback.

The historical worker-classpath property is test-only. Production startup must
receive the classpath derived from a verified worker bundle.

Missing manifests, generated stubs, containment support, artifacts, digest
verification, or dispatcher descriptors are startup failures. The host never
constructs the implementation as a substitute.

## Resource profiles

The generated `policyProfile` is a host-selected key. Pass a matching typed
profile to `PortalRuntimeConfig`; unknown keys fail while opening the runtime.

For services registered with `portal-compute`, call
`PortalRuntimeConfig.loadBaseline()` to select the fixed worker policy and
strict launch. The defaults are one worker per group, a 64 MiB JVM heap limit
and 64 admissions. Configure cgroup limits explicitly when the deployment
requires a kernel resource ceiling.

For a custom policy profile that requires the same startup descriptor checks,
register `PortalLaunchProfile.strict()` under its name in `launchProfiles` and
include that name in `requiredLaunchProfiles`. The strict check accepts the
expected stdio pipes, the owned control socket, the verified read-only JVM and
classpath files, and JVM entropy devices. Other live descriptors refuse
startup before guest construction. Pass application file access as declared
per-call grants after readiness.

Strict launch also starts from an empty child environment. It exports only
explicitly selected noncredential markers, and the worker checks the exact
environment before guest authorization. Keep credentials in the host and pass
only the values or capabilities a particular call needs.

`PortalLaunchProfile()` and `PortalRuntimeConfig` now default to
`PortalLaunchProfile.strict()` — starting from an empty child environment,
checking startup descriptors (`PortalStartupDescriptors.checkBrokerObserved`
runs whenever `requiresStrictDescriptors` is true), and exporting only
explicitly selected noncredential markers. Keep credentials in the host and pass
only the values or capabilities a particular call needs. To opt explicitly into
inheriting the deployment environment, pass
`PortalLaunchProfile.inheritedEnvironment()` (or `preparation = null`). An
operator preparation callback uses the operator's own environment policy.

Pre-exec direct workers launch the 5 trusted Mazewall runtime modules
(`io.mazewall.platform`, `io.mazewall.enforcer`, `io.mazewall.portal.runtime`,
`io.mazewall.portal.worker`, `kotlin.stdlib`) on `--module-path` with scoped
`--enable-native-access=io.mazewall.platform,io.mazewall.enforcer`; bundle/guest
JARs travel via `--guest-classpath` and load in a post-Seccomp `URLClassLoader`.

Use `PortalRuntime.open(config, PortalRuntimeOptions(...))` when combining
`restartBudget`, `submissionLimits`, `capacityBudget`, `observation`,
`replyGroupBytes` (256 MiB default), and `replyRuntimeBytes` (512 MiB default).

```kotlin
val profiles = mapOf(
    "baseline" to PortalWorkerProfile(),
    "restricted-parser" to PortalWorkerProfile(
        maxHeapBytes = 64L * 1024 * 1024,
        memoryMaxBytes = 128L * 1024 * 1024,
        cpuLimit = PortalCpuLimit(Duration.ofMillis(50), Duration.ofMillis(100)),
    ),
)
val runtime = PortalRuntime.open(
    PortalRuntimeConfig(
        manifests = manifests,
        workerArtifacts = artifacts,
        workerProfiles = profiles,
        cgroupRoot = delegatedCgroupRoot,
    ),
)
```

Limited profiles (`memoryMaxBytes`, `cpuLimit`, `maxTasks`, or
`resources: PortalWorkerResourceLimits.of(maxOpenFiles, blockIo)` with `blockIo`)
require a writable delegated cgroup v2 root containing the requested controllers.
Setting `maxHeapBytes` alone on `PortalWorkerProfile` no longer requires a
cgroup. Portal attaches the child PID and writes limits before worker readiness,
failing closed if that cannot happen. When `memoryMaxBytes` is set, it still
requires an explicit `maxHeapBytes` with at least 32 MiB of non-heap headroom.
Direct workers run **pre-exec Landlock (Linux 5.13+ / ABI v1+) + `TSYNC`
Seccomp** with **`selfPid`-only `kill`/`tgkill`** (`tkill`, `pidfd_send_signal`,
`rt_sigqueueinfo`, and `rt_tgsigqueueinfo` return `EPERM`). Post-exec ABI 8+
`TSYNC` is retained only for the optional `PortalIsolatedLauncherService`
daemon. Upgrade the broker runtime and worker bundle together so they agree on
the required baseline.

## Codegen-free `RawPortal`

When you do not need Gradle/KotlinPoet contract generation, `RawPortal` runs a
`RawPortalHandler` implementation inside the same pre-exec Landlock + `TSYNC`
Seccomp worker JVM with post-containment `URLClassLoader` isolation:

```kotlin
RawPortal
    .builder("example.MyHandler", workerRuntimeClasspath, listOf(handlerJar))
    .limits(PortalRuntimeLimits(workers = 1, callTimeoutMs = 5_000L))
    .open()
    .use { portal ->
        val health = portal.warmUp()
        val reply = portal.invoke("parse/v1", input, Duration.ofSeconds(2))
        val currentHealth = portal.health()
        val diag = portal.diagnostics()
    }
```

- **Validation & strictness**: `RawPortal` requires `PortalLaunchProfile.strict()`
  (unscoped `PortalGrantRoots` only), a valid `toolId`
  (`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`), and a public concrete top-level or
  static-nested `RawPortalHandler` with a public no-arg constructor loaded only
  after `TSYNC` Seccomp installs. Under strict policies
  (`PortalContainmentPolicy.LinuxKernelStrict` and `LinuxContainerSeccompOnly`),
  `workerRuntimeClasspath` accepts only non-empty regular `.jar` files with no
  symlinked ancestors (exploded directories are rejected under strict policies and
  permitted only under `CrossPlatformDevOnly` or test-only helpers;
  `handlerClasspath` rejects exploded directories under all policies).
  Under strict policies, `OTHERS_WRITE`, `setuid`, and `setgid` bits are rejected
  on non-sticky paths (root-owned sticky ancestors such as `/tmp` are permitted),
  and group-writable entries are accepted only for single-member Linux User
  Private Groups (UPGs) with no POSIX ACL extended attributes
  (`lgetxattr == ENODATA`).
- **Parity API**: `warmUp()`, `health()`, `diagnostics()`, and timeout-taking
  `invoke(toolId, payload, timeout, capabilities)` mirror `PortalRuntime` under
  the same single non-resetting monotonic deadline.

## Dedicated-identity launcher (preview)

`PortalLaunchProfile.isolated` selects the Linux operator-launcher path. Each
live worker receives one reserved UID/GID pair, becomes PID 1 in a child PID
namespace, and sees a procfs mounted for that namespace. The operator service,
not the application, selects the JDK, verified bundle/classpath, resource
profile, credential range, namespace setup, and cgroup root. A missing,
unauthorized, or incompatible service is a startup failure; this profile never
falls back to the direct launcher.

```kotlin
val socket = Path.of("/run/mazewall/portal-launcher.sock")
val config = PortalRuntimeConfig.load(
    workerProfiles = mapOf("portal-compute" to PortalWorkerProfile()),
    launchProfiles = mapOf(
        "portal-compute" to PortalLaunchProfile.isolated(
            socket,
            expectedServiceUid = 0,
            expectedServiceGid = 0,
        ),
    ),
    requiredLaunchProfiles = setOf("portal-compute"),
)
```

This is a preview deployment contract. The registry format and launcher
entrypoint are operator-facing but not yet a compatibility promise. Pin the
MazeWall version on both sides and replace the service and application as one
deployment unit.

### Installation contract

Create a dedicated root-owned run directory and cgroup v2 subtree. Reserve a
contiguous numeric UID/GID range that is absent from `/etc/passwd`,
`/etc/group`, and all live processes. Do not reuse application or service
accounts. The cgroup subtree must belong exclusively to this launcher. Install
the JDK, launcher classpath, worker bundle, and expanded worker classpath in
root-owned, non-symlinked paths that are not writable by group or others.

The root-owned mode-`0600` registry is canonical LF-delimited text. Each entry
binds one policy profile, worker-bundle digest, and isolation group to immutable
artifacts and resource limits. For example:

```text
format=1
socket=/run/mazewall/portal-launcher.sock
brokerUid=1000
brokerGid=1000
workerUidStart=61297
workerGidStart=71297
credentialCount=8
java=/opt/mazewall/jdk-25/bin/java
unshare=/usr/bin/unshare
setpriv=/usr/bin/setpriv
cgroupRoot=/sys/fs/cgroup/mazewall-portal

entry=portal-compute|<64-lowercase-hex-bundle-sha256>|digest
classpath=/opt/mazewall/workers/digest/lib/runtime.jar
classpath=/opt/mazewall/workers/digest/lib/digest-worker.jar
workerBundle=/opt/mazewall/workers/digest.zip
maxHeapBytes=67108864
memoryMaxBytes=134217728
cpuQuotaMicros=50000
cpuPeriodMicros=100000
maxTasks=64
maxOpenFiles=128
startupTimeoutMs=30000
```

Optional `blockIo=` records precede `startupTimeoutMs`; use `none` for an
unset memory, CPU, task, or open-file value. The service rejects a noncanonical
registry, mutable installation path, digest mismatch, missing cgroup v2 root,
occupied reserved identity, or unsupported timeout. The broker request contains
only registered selectors, measured generation/resource identities, a launch
nonce, and its remaining startup budget. It cannot provide a command, path,
credential, or wider timeout.

Run `io.mazewall.portal.internal.PortalIsolatedLauncherMain` from the exact installed
runtime classpath with the registry path as its sole argument. The qualified
systemd service used `Type=exec`, `KillMode=control-group`,
`NoNewPrivileges=yes`, a finite stop timeout, and this capability bounding set:

```text
CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_CHOWN
CAP_KILL CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
```

Keep the set exact unless an independently qualified platform needs less.
`CAP_SYS_ADMIN` establishes the private PID/mount/procfs view;
`CAP_SETUID`/`CAP_SETGID` establish the worker identity; the remaining
capabilities support verified observation, ownership, and cleanup. The service
clears the worker's supplementary groups and all capability sets, sets
no-new-privileges, and restores a parent-death kill signal after dropping
credentials. The worker is attached to its owned cgroup before the broker can
authorize guest entry.

### Authorization, upgrade, and recovery

The registry admits exactly one broker UID/GID. The service verifies kernel
`SO_PEERCRED`; the broker independently verifies the service UID/GID. A fresh
launch UUID, both PID views, the canonical request digest, worker generation,
and the single delivered worker socket are bound into permit and READY. The
broker's service connection remains a lifetime token: close or broker death
retires the worker and releases its credential only after process, cgroup, and
endpoint cleanup.

For an upgrade, stop application brokers, stop the launcher gracefully, verify
the dedicated cgroup root has no child cgroups, install new immutable artifacts,
atomically replace the root-owned registry, then start the matching launcher
before the application. Do not mutate artifacts named by a running registry.

A process-lifetime file lock excludes two launchers. After `SIGKILL`, restart
the same service. Startup removes only recognized empty `portal-<pid>-<sequence>`
cgroups and recognized stale `launch-*` endpoint directories after proving
every reserved identity is unused. It refuses a live cgroup, active reserved
identity, symlink, unexpected owner/mode, or unrecognized file. A refusal needs
operator investigation; deleting unknown state or widening the credential pool
is not an automatic recovery procedure.

### Boundary and residual surface

The qualified worker procfs contains its own PID namespace and excludes the
broker. Dedicated credentials add the kernel's ordinary cross-UID checks.
Workers enforce `PortalWorkerSeccompComposer` plus Landlock ABI 8 `TSYNC`, run
inside `unshare --fork --pid --ipc --net --mount-proc --propagation private --kill-child --`,
and launch with `-XX:-EnableDynamicAgentLoading`. The launcher asserts all five
capability masks (`CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb`) are zero,
`NoNewPrivs == 1`, all four columns of `Uid:`/`Gid:` match the reserved worker
identity, and `Groups:` is empty in `/proc/<pid>/status` (qualification tests
additionally assert `Seccomp == 2` and inspect `/proc/<pid>/task/*/status`).
The fixed worker Seccomp policy also returns `EPERM` for `ptrace`,
`process_vm_readv`, `process_vm_writev`, and `pidfd_getfd`; native tests execute
those syscall paths after containment. Startup descriptor validation permits
only stdio, the owned control socket, verified read-only bootstrap files, and
entropy devices.

This is process isolation, not a VM boundary. The launcher is privileged and
must be treated as part of the trusted computing base. Workers still share the
host kernel, hardware, and any explicitly readable artifacts or granted file
descriptors. Services in one worker share one confidentiality and failure
domain. The design does not claim protection from kernel vulnerabilities,
microarchitectural side channels, malicious privileged operators, or data the
application deliberately copies or grants across the Portal boundary.

## Usage rules that differ from threads

- Reuse one application-owned runtime and its bindings. Each isolation group has
  its own worker pool; creating a runtime per request repeats startup and caches.
  Public API objects (`PortalRuntime`, `RawPortal`, `Capability.ReadFd`,
  `PortalInputSnapshot`) implement `AutoCloseable.close()`, while internal
  transport/resource owners (`PortalChannel`, `Retireable`) expose `retire()` /
  `.retireAfter {}` with fatal-first cleanup semantics. Close the runtime at
  application shutdown and retain failed cleanup for retry.
  Each broker close attempt shares its configured deadline across cleanup waits
  for its workers. Retry incomplete cleanup through the same runtime.
- Call `runtime.warmUp()` to start all configured groups or `runtime.warmUp(ids)`
  to start specific groups. The returned health lists workers that reached readiness.
  Warm-up starts workers and constructs their services. It does not call application
  methods or establish steady-state JIT performance.
- Values are copied. Host object identity, static fields, DI instances, thread-local
  context and transactions do not cross. Pass required context as explicit bounded
  DTO fields; those fields do not automatically authenticate a caller.
- `STATELESS` pools workers. Each worker can reuse its service instances, statics
  and caches across calls. Calls have no worker affinity, per-call reset or
  retained-state recovery guarantee. Keep request and tenant state local to the call.
- `STATEFUL_SINGLETON` keeps one worker-side instance and admits one invocation
  at a time. If the runtime reports state loss, create a new runtime only after
  the application has decided how to recover.
- `STATELESS` pools support deterministic recycling via `PortalRecyclePolicy`
  (`Reuse`, `OneShot`, `MaxCalls(maxCalls)`, `MaxUptime(maxUptime)`, and
  `TenantLease(idleTimeout)` scoped by `PortalTenantContext`), warm
  `standbyWorkers`, and elastic `minWorkers..workers` sizing (including
  scale-to-zero). Deterministic recycles bypass `PortalRestartBudget` and do not
  emit crash reports. `STATEFUL_SINGLETON` keeps its single-worker state
  semantics and does not apply stateless recycle policies.
- A timeout or cancellation does not undo work. Use invocation evidence; never infer
  that an unknown call is safe to retry. Result delivery and physical execution end
  are different, including when a future has already completed exceptionally.
- Codecs, DTO constructors and prepared-call mappings run in the host. Keep them
  small and bounded; avoid blocking callbacks, cyclic waits and locks held across
  calls. Guest background tasks can outlive a method and consume group resources.
- Worker dependencies must work under the fixed filesystem/network/process policy.
  Use explicit file grants and worker-local construction. Qualify startup and later
  replacement under the host's policy; initial warm-up cannot authorize a later spawn.
- Consume results with a finite outstanding window and release completed handles
  and values. Neither admission counts nor encoded frame limits bound objects the
  application keeps reachable after completion.

| Situation | Portal behavior | Application responsibility |
|---|---|---|
| Sharing one runtime | Bindings in a group reuse its workers and their separate service graphs. | Own the runtime for the application lifetime. Keep request-specific authorization out of caches and use a separate group for a separate trust domain. |
| Passing request context | Generated submissions snapshot values. Each process owns its static fields and thread locals. | Pass the required correlation context explicitly, verify its meaning at the trust boundary, and keep host codec and constructor work bounded. |
| Reading a host file | A declared read grant transfers bounded access through an owned file descriptor. | Grant only the intended root and recipient. Scope the handle to the call and close it when finished. |
| Receiving a failure | Completion evidence distinguishes calls that never started, completed business errors, and unknown completion. | Base any retry on application idempotency. Wait for execution end or finish cleanup before treating capacity as released. |
| Controlling memory | Admission, frame, heap, and cgroup limits protect different parts of the deployment. | Set a finite producer and result window, release consumed values, and size the whole deployment from measurements. |

The packaged Java and Kotlin usage checks exercise context, snapshots, reuse, and
worker retirement. [Runnable consumer fixture](../../tests/consumers/portal-plugin/README.md#process-boundary-usage-check)

### Trusting a worker reply

Treat worker results and reported errors as untrusted data. Portal checks
transport correlation and structural limits, and the host's local method
contract selects reconstruction. The application owns independent business
authorization. Take roles, credentials and grants from trusted host context.
Keep ignored and process-local state out of the transfer and derive
host-owned fields locally.

A structurally valid reply can contain fabricated data. It carries no proof
that the worker ran the parser or processed the original input faithfully.
Byte and element limits cover wire data and collections. Host allocation and
execution require separate controls. An ordinary shared worker pool is one
confidentiality domain, including in `STATELESS` mode. Choose workloads that
can share that domain. See the [receiver-side trust contract](../architecture/portals.md#receiver-side-trust-contract).

### Verify a canonical Base64 result on the host

If a privileged host action needs evidence that returned bytes match a request's
canonical Base64, give that action a `CanonicalBase64Match` and have it read
the bytes through `resultBytes()`. Keep this class in host application code.
Supply a trusted submit-and-await function that forwards the provided byte array
as-is to the Portal method. The verifier submits a copy of its input snapshot
and snapshots the returned bytes before comparison.

This predicate expects the standard RFC 4648 alphabet (`A–Z`, `a–z`, `0–9`,
`+`, `/`), padding with `=` when required, zero unused bits, and no whitespace
or line breaks. The standard encoder produces the exact bytes that the verifier
compares. Use application request and reply size bounds before verification.

```kotlin
import java.util.Base64

class CanonicalBase64Match private constructor(private val result: ByteArray) {
    fun resultBytes(): ByteArray = result.copyOf()

    companion object {
        fun submitAndVerify(
            canonicalInput: ByteArray,
            submit: (ByteArray) -> ByteArray,
        ): CanonicalBase64Match? {
            val input = canonicalInput.copyOf()
            val result = submit(input.copyOf()).copyOf()
            if (!Base64.getEncoder().encode(result).contentEquals(input)) return null
            return CanonicalBase64Match(result)
        }
    }
}
```

A mismatch yields `null`. The privileged action obtains the checked bytes from
the token alone. The generated Portal method still returns the ordinary DTO
or byte array. The token stays in the host, outside the wire contract. It
attests only to the exact byte comparison. Authorization and confidentiality
remain separate application responsibilities.

### Handle a partial extraction

Use a concrete wire record for extraction results. A complete reply uses an
empty limit reason. A partial reply includes the reason the worker reports.

```java
public record ExtractionReply(String status, String document, String limitReason) {}
```

Translate the reply in host code before handing it to the application:

```kotlin
enum class ExtractionLimit { CHARACTER_LIMIT, PAGE_LIMIT }

sealed interface Extraction {
    data class Complete(val document: String) : Extraction
    data class Partial(val document: String, val reason: ExtractionLimit) : Extraction
}

fun classifyExtraction(reply: ExtractionReply): Extraction =
    when (reply.status()) {
        "complete" -> {
            require(reply.limitReason().isEmpty()) { "Complete extraction has a limit reason" }
            Extraction.Complete(reply.document())
        }
        "partial" -> {
            val reason = when (reply.limitReason()) {
                "character_limit" -> ExtractionLimit.CHARACTER_LIMIT
                "page_limit" -> ExtractionLimit.PAGE_LIMIT
                else -> throw IllegalArgumentException("Invalid extraction limit reason")
            }
            Extraction.Partial(reply.document(), reason)
        }
        else -> throw IllegalArgumentException("Invalid extraction status")
    }

fun describeExtraction(result: Extraction): String =
    when (result) {
        is Extraction.Complete -> "Worker reported complete extraction"
        is Extraction.Partial -> "Worker reported partial extraction (${result.reason})"
    }
```

Call the adapter after a successful RPC reply. Handle timeout, transport failure,
and cancellation through the invocation's failure path. The variants describe
the worker's report. Host decisions that require independently established
completeness need separate evidence.

### Submit a generated value operation

For a contract method such as `Digest.sha256(byte[])`, bind its generated
operation once and reuse the binding.

```kotlin
val digest = runtime.bind(DigestPortalStub.SHA256_OPERATION)
val call = digest.submit(input, java.time.Duration.ofSeconds(2))
```

When several implementations share a contract, pass its `PortalServiceId`
as the second argument to `bind`. Both overloads are callable from Java.
`submit` copies the supported request values before it returns. Keep the input
stable during that call. The shorter of the supplied timeout and the runtime
limit covers copying, queueing, and delivery. A blocked application getter can
outlast that deadline or delay shutdown. Once it returns, an expired or closed
operation cannot dispatch to the worker.

The runtime reserves both an admission slot and request buffer capacity before
reading arguments. `PortalSubmissionLimits` bounds these library-owned bytes per
group and across the runtime. Caller-owned DTOs and completed results have their
own application lifetime. Bindings expose broker counters through `diagnostics()`.
The broker also reserves receive and decode capacity before dispatch. With the
default 8 MiB `maxResponseBytes`, up to two concurrent calls per group and four
per runtime can hold that reservation. A smaller configured response limit
reduces the charge. Exhaustion reports `NOT_STARTED`.
Generated operations support copied values and direct read-only grants. Methods
with an annotated input stream use the synchronous stub. Existing `prepare`
mappings require stable arguments through mapping and encoding.

### Submit a read-only file grant

Configure the trusted directory with `PortalGrantRoots`, then open a regular file
relative to that root and submit it to a generated operation.

```kotlin
val digestFile = runtime.bind(DigestPortalStub.SHA256FILE_OPERATION)
val call = runtime.openReadOnly(PortalServiceId("digest"), PortalGrantRootId("inputs"), "document").use {
    digestFile.submit(it)
}
```

Submission owns a close-on-exec duplicate before it returns. You can close the
original immediately. The handle's execution end includes duplicate retirement.
The duplicate shares the file offset and sees live file contents. Open a fresh
grant for each independent traversal and keep the file stable when the guest
requires consistent input. The guest can read it in chunks with
`Capability.ReadFd.read(buffer)`, which returns zero at EOF and accepts buffers
of up to 64 KiB.

To restrict a parameter to a declared root, annotate it on the service contract.
The worker and synchronous stub still receive an owned `Capability.ReadFd`.

```kotlin
fun sha256ScopedFile(@PortalGrantFrom("inputs") input: Capability.ReadFd): ByteArray
```

In the trusted host configuration, pass the roots and their allowed recipients as
the `grantRoots` runtime setting. A root can have more than one explicit recipient.

```kotlin
val service = PortalServiceId("digest")
val inputs = PortalGrantRootId("inputs")
val grantRoots = PortalGrantRoots.scoped(
    listOf(PortalGrantRoot(inputs, inputDirectory)),
    listOf(PortalGrantRecipient(inputs, service)),
)

// After opening a runtime with grantRoots:
val operation = runtime.bind(DigestPortalStub.SHA256SCOPEDFILE_OPERATION)
val call = runtime.openReadOnly(service, DigestPortalStub.GRANT_ROOT_INPUTS, "document").use {
    operation.submit(it)
}
```

Java and Kotlin typed submissions check the declared root at compile time. The
broker also checks the actual issuing runtime, service, method, and root before
descriptor transfer, including for synchronous stubs and unchecked callers.
Unscoped grants from `PortalGrantRoots.of` can still serve ordinary parameters.
A scoped parameter requires a grant minted under `PortalGrantRoots.scoped`.
Services that must be isolated from one another's grants need separate worker
processes, since services in the same worker share its process authority.

## Host termination under systemd

If the host is killed while a guest call, background thread, or shutdown hook
is blocked, use an external service manager for the host and its workers. The
qualified systemd profile starts Java directly as `MainPID` and sets `Type=exec`,
`ExitType=main`, `KillMode=control-group`, `TimeoutStopSec=5s`, and `Restart=no`.
Keep the workers in that service's control group. Systemd owns cleanup on
abrupt host termination in this deployment.

Run the opt-in qualification with JDK 25 from a Linux host with a working
systemd user manager. The test starts its own transient units and verifies
physical process exit and cgroup removal from outside each unit.

```bash
MAZEWALL_QUALIFY_PORTAL_SUPERVISOR=1 ./gradlew :portals:runtime:integrationTest \
  --tests '*PortalHostDeathIntegrationTest'
```

Use `config.capacityPlan()` to report the process count and configured cgroup memory
ceilings of all isolation groups, including lazy groups. Pass a `PortalCapacityBudget`
to `PortalRuntime.open` to reject a deployment that exceeds its per-runtime process
or memory budget before startup. A finite memory budget requires a finite memory
ceiling for every group.

## Memory cost

Each child JVM adds its own heap, metadata, JIT/GC state, native allocations and
thread stacks. Application caches/models are duplicated per worker. Shared libraries
and compatible CDS archives can share read-only pages, but ordinary mutable heaps
remain separate. Compared with threads, expect a higher baseline; compared with a
separate JVM API service, measure the complete host-plus-server deployment.

The normal default launch uses `-Xmx64m`. This is a heap maximum, not an immediate
allocation or a process-memory limit. Custom heap/cgroup limits must be configured
together. Per-worker cgroup limits also need host/sibling headroom in the parent
deployment; OOM termination is a possible limit outcome, not successful completion.
The child is attached after launch and before guest readiness; existing bootstrap
memory charges can remain in the parent, which also needs a deployment budget.

During a call, original values, encoded copies, decoded objects and retained results
may coexist. More groups/workers and queued/retained results multiply these costs.
Use small measured pools, bounded result windows, compact DTOs and worker-local
intermediate computation. RSS sums can double-count shared pages; report PSS and
cgroup usage with their scope. See the [memory model and aggregate capacity](../architecture/portals.md#memory-model-and-aggregate-capacity)
for the capacity contract and measurement limits.

## Benchmark comparison

All numbers below come verbatim from running:

```bash
JAVA_HOME=/path/to/jdk-25 ./benchmarks/portal-comparison/run.sh /tmp/portal-comparison-candidate
```

See [benchmarks/portal-comparison/README.md](../../benchmarks/portal-comparison/README.md)
for methodology, accounting checks (`check.sh`), and aggregation (`summarize.py`).

### Environment Fingerprint

- **OS / Kernel:** `Linux` `7.3.8-x64v3-xanmod1` (`amd64`)
- **CPU:** `13th Gen Intel(R) Core(TM) i5-1335U` (`12` logical cores)
- **JDK / VM:** `25.0.4.1.1` (`25.0.4.1.1+1-LTS-jvmci-25.4-b23`)
- **Native worker binary present:** `true`
- **Source SHA:** `6de70c14516e`

### Closed-loop latency (3 forks x 1,000 samples = 3,000 per route/size)

| Route | Input | Samples | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| `direct` | 64 B | 3000 | 22.57 us | 59.62 us | 99.10 us |
| `direct` | 4096 B | 3000 | 17.84 us | 41.74 us | 86.29 us |
| `executor` | 64 B | 3000 | 67.69 us | 233.59 us | 333.22 us |
| `executor` | 4096 B | 3000 | 48.80 us | 163.26 us | 303.06 us |
| `copy` | 64 B | 3000 | 518.11 us | 1852.66 us | 3181.80 us |
| `copy` | 4096 B | 3000 | 361.50 us | 1340.14 us | 2484.68 us |
| `grant` | 64 B | 3000 | 836.62 us | 2740.51 us | 4812.38 us |
| `grant` | 4096 B | 3000 | 579.56 us | 1931.58 us | 3787.85 us |
| `http` | 64 B | 3000 | 1086.99 us | 3305.11 us | 5048.94 us |
| `http` | 4096 B | 3000 | 678.01 us | 2306.99 us | 4089.07 us |

### Wave 3/4 physics (`PortalBlob`, multiplexing, `OneShot`, Leyden AOT, GraalVM native)

| Benchmark | Mode | Payload | Samples | p50 | p95 | p99 | Cold start p50 / p95 | Worker Mem (PSS / RSS) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `portal_isolate_copy` | `bytes` | 65536 B | 500 | 984.79 us | 2126.11 us | 3333.39 us | - | 139.7 MiB RSS | `ok` |
| `portal_isolate_blob` | `memfd` | 65536 B | 500 | 1677.06 us | 4602.15 us | 5617.95 us | - | 139.7 MiB RSS | `ok` |
| `portal_isolate_copy` | `bytes` | 1048576 B | 500 | 2818.33 us | 5903.30 us | 8088.45 us | - | 154.0 MiB RSS | `ok` |
| `portal_isolate_blob` | `memfd` | 1048576 B | 500 | 2710.00 us | 5390.13 us | 7842.86 us | - | 154.0 MiB RSS | `ok` |
| `portal_isolate_mux` | `concurrency_4` | 4096 B | 500 | 1242.42 us | 2291.29 us | 3502.56 us | - | 134.7 MiB RSS | `ok` |
| `portal_oneshot` | `oneshot_cold` | 4096 B | 10 | 992900.49 us | 1084697.22 us | 1084697.22 us | - | 114.4 MiB RSS | `ok` |
| `portal_oneshot` | `oneshot_standby2` | 4096 B | 10 | 30627.33 us | 46267.22 us | 46267.22 us | - | 116.0 MiB RSS | `ok` |
| `leyden_aot` | `baseline` | 0 B | 8 | - | - | - | 1063.57 / 1170.71 ms | 114.2 MiB RSS | `ok` |
| `leyden_aot` | `tier_a_aot` | 0 B | 8 | - | - | - | 1111.43 / 1304.54 ms | 113.3 MiB RSS | `ok` |
| `native_worker` | `persistent` | 64 B | 1000 | 39.45 us | 237.08 us | 626.15 us | 13.26 / 20.47 ms | 17.4 MiB RSS | `ok` |
| `native_worker` | `persistent` | 4096 B | 1000 | 41.34 us | 78.28 us | 137.46 us | 13.26 / 20.47 ms | 17.4 MiB RSS | `ok` |
| `native_worker` | `isolate_per_call` | 64 B | 1000 | 225.19 us | 1520.42 us | 2674.02 us | 14.46 / 22.31 ms | 18.1 MiB RSS | `ok` |
| `native_worker` | `isolate_per_call` | 4096 B | 1000 | 225.61 us | 360.28 us | 693.02 us | 14.46 / 22.31 ms | 18.1 MiB RSS | `ok` |

> Notes:
> - `native_worker` sends `PortalMethod.Echo` directly over `PortalChannel` (`useEpollWait = false`) + `PreExecLandlockLauncher`, bypassing `ProcessBroker`, admission queueing, stub codec, and SHA-256. It is not directly comparable 1:1 to the JVM digest routes above.
> - `portal_isolate_blob` includes `PortalBlob.fromBytes(payload)` and `.use` close inside the timed window (ephemeral per-call blob lifecycle), whereas `portal_isolate_copy` reuses a pre-allocated `byte[]`.
> - On Oracle GraalVM 25 (`25.0.4.1.1+1-LTS-jvmci-25.4-b23`), `leyden_aot` training runs `PortalWorkerMain` with no `<socket_path>` arg (exiting `1` on CLI usage after dumping the base `worker.aot` archive), and the JVM injects `jdk.internal.vm.ci` via `JAVA_TOOL_OPTIONS` during AOT archive assembly, causing `Mismatched values for property jdk.module.addmods` and disabling optimized module handling in `tier_a_aot`; `-XX:AOTCache=` was verified in `/proc/<pid>/cmdline`.
> - `portal_oneshot` `oneshot_standby2` uses 2 s inter-call pacing so standby replenishment completes between measured calls (`30.63 ms` p50 vs `992.90 ms` p50 cold — ~32x faster).
> - GraalVM native `persistent` runs at `39.45 us` p50 (64 B) / `41.34 us` p50 (4 KiB) with `13.26 ms` p50 cold start and `17.4 MiB` RSS; `isolate_per_call` isolates heap/static state per call at `225.19 us` p50 (64 B) / `225.61 us` p50 (4 KiB) with `18.1 MiB` RSS.

### Whole-deployment memory (warm-idle, summed across host + workers)

| Shape | Host PSS | Summed PSS | Summed RSS | Per-worker marginal RSS |
|---|---:|---:|---:|---:|
| Host only | 89.6 MiB | 89.6 MiB | 147.8 MiB | - |
| 1 x 1 | 141.1 MiB | N/A (`PR_SET_DUMPABLE=0`) | 320.5 MiB | 172.7 MiB |
| 1 x 2 | 167.5 MiB | N/A (`PR_SET_DUMPABLE=0`) | 484.4 MiB | 168.3 MiB |
| 1 x 4 | 141.7 MiB | N/A (`PR_SET_DUMPABLE=0`) | 707.8 MiB | 140.0 MiB |
| 2 x 1 | 159.6 MiB | N/A (`PR_SET_DUMPABLE=0`) | 473.4 MiB | 162.8 MiB |
| 2 x 2 | 142.5 MiB | N/A (`PR_SET_DUMPABLE=0`) | 683.5 MiB | 133.9 MiB |

> Note: Contained workers set `PR_SET_DUMPABLE = 0`, which intentionally prevents non-root same-UID processes from reading child `/proc/<pid>/smaps_rollup` (`Pss:`), while `/proc/<pid>/status` (`VmRSS:`) remains readable. Summed RSS can double-count shared pages.

These are samples from one workload with the 64 MiB per-worker JVM heap cap.
The host run shared a cgroup with other processes, so the table uses process
samples. The separately delegated launch test measures its owned cgroup
under configured child and parent ceilings. Reproduce the process sampling
with the [memory matrix](../../tests/consumers/portal-plugin/README.md#matched-digest-comparison).

## Lifecycle and failure semantics

An isolation group has a stable identity, policy profile, worker artifact, and
instance mode. Stateful groups must treat worker loss as state loss; callers
must recreate the runtime/group state rather than assuming a retry is safe.
After an unknown-completion failure, the runtime rejects later stateful calls
with `PortalStateLostException`; `PortalRuntime.health()` reports the group as
`STATE_LOST`. Stateless capacity replacement never replays an indeterminate
call.

Set a replacement budget when an application needs a bounded stateless recovery
policy:

```kotlin
val restartBudget = PortalRestartBudget(3, java.time.Duration.ofMinutes(1))
val runtime = PortalRuntime.open(config, restartBudget)
```

Each stateless group gets up to three crash replacement attempts in a rolling
minute. The failed worker is retired before replacement is admitted. Alive
`CALLER_TIMEOUT` recycles do not consume crash restart budget. When the budget
window is full, the group enters cooldown until the oldest attempt rolls out of
the window instead of permanently bricking the group.

For a `STATEFUL_SINGLETON` service, calls serialize through a fair
`ReentrantLock(true)` queue. Reuse a generated binding and submit through its
queue when one caller needs enqueue order. For example, three successive
`increment.submit(Unit)` calls on a fresh counter return 1, 2, and 3 from the
same worker. A cancelled queued call that reports `ExecutionEnd.NotStarted` leaves
that worker's state usable. A returned business error leaves the worker available.
After a stateful group enters `STATE_LOST`, call `runtime.resetStatefulGroup(groupId)`
to retire and reset that single group without closing sibling groups.

Each worker also runs `PortalBrokerWatchdog` after containment, polling broker
socket disconnect every 20 ms and halting immediately (`stopPollerForHalt()` +
`Runtime.getRuntime().halt(1)`) if the broker dies, preventing orphaned workers
even when guest non-daemon threads are running.

Bindings in the same stateful isolation group share a prepared queue and can
share a worker-local collaborator through constructor injection. A cached
dictionary can parse and validate an input and return a copied summary in one
call. Independent groups construct their own collaborators. A synchronous
`get()` call that overlaps an active singleton call can return `NOT_STARTED`.
Use prepared submissions consistently when callers need to queue work.

Each stateless worker can retain its own dictionary across calls. A later
request can land on any available worker, so carry tenant and authorization
inputs in every request.

After worker loss, stop submitting to the failed group. Reconcile any
unknown-completion operation with application-owned state, then open a fresh
runtime and initialize the replacement group from an authoritative source. A new
counter begins empty. See the [published counter example](../../tests/consumers/portal-plugin/README.md#stateful-counter-check).

`PortalCallException.evidence` distinguishes a call that did not start, one
that completed with a remote reply, and one with unknown completion. Treat an
unknown completion as an application-level decision point, not a retry signal.

| Failure point | Runtime outcome |
|---|---|
| Generated stub missing or missing its broker constructor | Refuse the binding before worker acquisition and report `NOT_STARTED`. |
| Startup cannot verify the artifact, required policy, or readiness | Refuse publication and retire any acquired worker. |
| Worker unavailable before dispatch | Refuse admission. A lost singleton needs application-managed recovery. |
| Invalid reply or transport loss after dispatch | Report unknown completion and retire the affected worker. |
| Close cannot finish cleanup within its deadline | Report incomplete cleanup and retain the unfinished owner for retry through the same runtime. |

These failures surface to the application. Portal never substitutes execution of
the guest implementation in the host JVM.

Host SIGKILL bypasses application close hooks. Deployments that need cleanup
after abrupt host death must qualify their process-tree supervision. The
[systemd profile above](#host-termination-under-systemd) has its own controls
for process exit and cgroup removal.

`PortalRuntime.health()` is local and read-only. It includes each group's
resolved profile and resource contract alongside worker PIDs, state, latest
call timing, cumulative counters (`spawnCount`, `retirementCount`,
`oomKillCount`, `crashCount`), `lastCrash` (`PortalWorkerCrashReport`), and
additive lifecycle counters via `withLifecycleCounters` (`standbyHitCount`,
`standbyMissCount`, `scaleFromZeroSpawnCount`, and
`deterministicRecycleCounts` keyed by `PortalRecycleReason`); it does not
perform an RPC, restart a worker, or alter state.

When `jdk.jfr` is present on the boot layer (`requires static jdk.jfr;`, so
minimal `jlink` images without `jdk.jfr` still boot cleanly), `:portals:runtime`
emits low-frequency `io.mazewall.portal.WorkerSpawn`,
`io.mazewall.portal.WorkerRetire`, and `@Threshold("10 ms")` caller-thread
`io.mazewall.portal.Rpc` events.

For end-to-end runnable references, see the JDK-only
[portal-document-parser demo](../../demos/portal-document-parser/README.md)
and the standalone offline Maven consumer smoke test in
[tests/consumers/portal-maven](../../tests/consumers/portal-maven/README.md).

When a worker crashes or is killed mid-call, the broker samples cgroup usage,
`memory.peak`, process exit code/POSIX signal, and buffered stderr/stdout lines
**before** removing the cgroup or tearing down the output pump. The resulting
`PortalWorkerCrashReport` is attached to `PortalCallException.workerCrash`,
retained on `PortalServiceHealth.lastCrash` after replacement workers start,
logged as a warning, and emitted once as `MazewallEvents.PortalWorkerCrashed`.

When a worker-side business method throws, the host receives
`PortalRemoteCallException` with `COMPLETED` evidence, a bounded remote
exception type and message, and up to 16 sanitized `stackSummary` frames
(`className.methodName(fileName:lineNumber)`). Newly generated clients propagate
that envelope for declared and undeclared failures. Regenerate older stubs to
adopt this behavior.
Generated contracts accept built-in value scalars as map keys. Application
records, enums, collections and byte arrays are rejected as keys during generation.
Noncanonical wire encodings (boolean bytes other than `0`/`1`, malformed UTF-8,
duplicate map keys), unexpected capability counts, or trailing/unconsumed bytes
fail before service entry and before host result delivery with
`PortalMalformedPayloadException` (`UNKNOWN_COMPLETION`).

## Optional worker denial evidence

Portal enforcement works with the default `PortalRuntime.open(config)`.
Operators who already use Linux Audit can opt into a separate stream of
Landlock denial evidence:

```kotlin
val observation = PortalDenialObservation(
    socket = Path.of("/run/mazewall/portal-audit.sock"),
    collectorUser = "mazewall-audit",
    required = false,
)
PortalRuntime.open(config, observation).use { runtime ->
    runtime.warmUp()
    val reader = runtime.denials
    var cursor = reader.cursor()
    // On each poll, read the next page and keep its cursor for the next poll.
    val batch = reader.read(cursor)
    cursor = batch.next
}
```

In Java, use `PortalRuntime.open(config, observation)` and
`runtime.getDenials()`. Applications can consume `Observed`,
`CoverageChanged`, and `Gap` records in an exhaustive switch. An observed
denial identifies a worker instance and isolation group, plus the operation
and Linux Audit event ID. A worker can catch the denial and return a
successful result. A guest exception by itself supplies no denial evidence.
Use worker evidence for investigation and alerting. Decisions about an
individual user require separately trusted request attribution.

The stream covers observable Landlock denials from verified workers.
It is asynchronous and bounded. `Gap` means the source disconnected or the
reader fell behind. An empty page provides no assurance that no denial
occurred. Best-effort observation lets calls proceed while coverage is
unavailable. With `required = true`, unverified workers fail to start and
coverage loss rejects new calls with `PortalInvocationEvidence.NOT_STARTED`
once the runtime detects it. Calls already admitted keep their ordinary
lifecycle.

The [collector setup guide](../../portals/runtime/tools/README.md) lists the
host prerequisites, account permissions, and recovery steps. The application
and worker need no audit capabilities.

## Native Library & Static Native Image Backends

To isolate memory-unsafe C/C++ libraries (`ffmpeg`, `libvips`, `sqlite`, `zstd`, `libxml2`), choose between two opt-in fail-closed backends:

### Path A — Static GraalVM Native Image (`PortalNativeImageSpec`)

Configure `PortalIsolateConfig.builder().nativeImage(spec)` with an attested `PortalNativeWorkerMain` ELF binary (`binaryPath`, `sha256`, optional `isolatePerCall`, `idleTimeout`). The broker validates the regular non-symlink binary, ancestor trust chain, TOCTOU-bracketed SHA-256, and ELF64 architecture (`ElfDynamicDependencyParser`), pins `(st_dev, st_ino)` for Landlock read+execute under `ProcAccess.NONE`, spawns over an anonymous FD-3 `AF_UNIX` socketpair, and preserves strict W^X Seccomp (`allowMmapExec = false` — no post-`TSYNC` `dlopen`, no C-level `ForkServer` zygote, no arbitrary `libffi` dispatch).

### Path B — Hardened HotSpot Native Library Bundle (`PortalNativeLibrarySpec`)

Configure `PortalIsolateConfig.builder().nativeLibrary(spec)` (or `PortalRuntimeConfig.builder().nativeLibrary(spec)`) with:

- Exact immutable `.so` artifacts and SHA-256 digests (`PortalNativeLibraryArtifact`).
- Explicit build-time resolved ELF64 `DT_NEEDED` dependency closure allowlist (`allowedDependencies`), verified directly by the pure-Kotlin `ElfDynamicDependencyParser` (`PT_DYNAMIC` -> `DT_STRTAB` + `DT_NEEDED`).
- A thin explicit non-open named JPMS adapter module (`adapterModuleName`, `adapterModuleJar`, `adapterModuleSha256`) verified via SHA-256 and `java.lang.module.ModuleDescriptor.read(...)`.

Before launch, the broker stages verified `.so` files in an owner-only immutable `0500` directory, grants `LANDLOCK_ACCESS_FS_EXECUTE` exclusively on that pinned `0500` directory/files (W^X separation: never on writable `EphemeralDir` scratch directories), places only the verified adapter module JAR alongside the 5 trusted Mazewall modules on `--module-path` (`--enable-native-access=io.mazewall.platform,io.mazewall.enforcer,<adapterModuleName>`, never `ALL-UNNAMED`), and injects `-Djava.library.path=<pinned0500Dir>` and `--add-modules=<adapterModuleName>` strictly after `PortalWorkerLaunchSecurity.validateWorkerJvmArgs` passes. Caller-supplied `--enable-native-access`, `-Djava.library.path=`, and `LD_LIBRARY_PATH` remain unconditionally rejected. Untrusted guest JARs remain in the unnamed `--guest-classpath` `URLClassLoader` with zero native access.

## Inspection

Use `portalCheck` to validate generation and `portalDescribe` to print the
configured service ID, contract, implementation, group, mode, policy, and
worker-artifact key without running guest code.

## Non-goals

Portals deliberately excludes framework-specific integration modules (Spring,
Quarkus, Micronaut, Ktor, Vert.x, Guice — integrate through plain Java/Kotlin
interfaces instead), remote workers, sidecars, service discovery, bidirectional
capabilities, automatic retries, and transparent state replication.

## DTO shape rules

Boundary types are validated before any source is emitted. The table below summarises which DTO
shapes are accepted and which are rejected at resolution time (before any output is published).

| Shape | Accepted | Rejection message |
|---|---|---|
| `public record Foo(String x)` or a POJO with a public constructor and compatible public reader | ✅ | — |
| `record Names(List<String> values)` | ✅ Generic preserved | — |
| `String? name` / `@Nullable String name` | ✅ `NullableT` / `TYPE_USE` nullable component | — |
| `List<String?>` / `Map<String, String?>` (nullable generic type argument) | ❌ | Fails closed at compile time on unsupported nullable generic type argument |
| Closed `sealed` hierarchy / `data object` | ✅ Exhaustive tagged codec | — |
| Custom `PortalTypeAdapter` | ✅ | — |
| `abstract class Foo` (non-sealed) | ❌ | `abstract DTO … is not constructible` |
| Kotlin `inner class Dto` (non-static member) | ❌ | `member type … must be static` |
| Non-public outer class containing a DTO | ❌ | `enclosing class … must be public` |
| POJO with no public all-args constructor | ❌ | `need a java record or a single public all-args constructor` |

Errors include the full field path, for example:
`Service.parse parameter request field customer.name`
