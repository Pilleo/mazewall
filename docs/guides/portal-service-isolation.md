# Portal Service Isolation

Portals move a value-oriented Java or Kotlin service implementation into a
restricted local child JVM while callers retain its interface. This is a local
process-isolation mechanism, not remote execution, a general DI framework, or
a replacement for normal service boundaries.

## Quickstart & Adoption Ladder

Start small and layer hardening only when your threat model or latency budget asks for it:

### 1. 10-minute zero-codegen quickstart (`Portals.isolate` + `PortalClasspath`)

Add the host runtime and the worker runtime module (`dev.mazewall:portals-worker` on `runtimeOnly`) and pass
`--enable-native-access=ALL-UNNAMED` to the host JVM (or declare `Enable-Native-Access: ALL-UNNAMED` in a Spring Boot
`bootJar` `MANIFEST.MF` — see below). `PortalClasspath` auto-discovers the 5 trusted
Mazewall runtime modules and snapshots exploded IDE/Gradle/Maven class outputs (or Spring Boot
`BOOT-INF/classes/` + allow-listed `BOOT-INF/lib/` entries) into verified `0400` cache JARs under
`PortalCachePaths` — no manual `-D*.workerClasspath` property or codegen plugin required:

```kotlin
// build.gradle.kts (matches demos/portal-document-parser)
dependencies {
    implementation("dev.mazewall:portals-runtime:$mazewallVersion")
    runtimeOnly("dev.mazewall:portals-worker:$mazewallVersion")
}
// Host JVM argument: --enable-native-access=ALL-UNNAMED
```

> **Kotlin `@MazewallExperimental` opt-in & Java `.INSTANCE` singletons:**
> - Kotlin callers referencing `@MazewallExperimental` APIs (`PortalBlob`, `PortalLoopbackHarness`,
>   `registerDeathListener`, `PortalProtocolViolation`, `PortalSealedSpawner`) must opt in with
>   `@OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)` (Java callers do not require an
>   annotation).
> - Java callers referencing Kotlin `data object` singletons access the static `.INSTANCE` field:
>   `PortalContainmentPolicy.LinuxKernelStrict.INSTANCE`,
>   `PortalContainmentPolicy.LinuxContainerSeccompOnly.INSTANCE`,
>   `PortalContainmentPolicy.CrossPlatformDevOnly.INSTANCE`,
>   `PortalRecyclePolicy.Reuse.INSTANCE`, `PortalRecyclePolicy.OneShot.INSTANCE`,
>   `PortalScratchPolicy.Disabled.INSTANCE`, and `PortalLoopbackFault.StateLost.INSTANCE`.

Define a plain Java/Kotlin interface and passive record DTO (verbatim from
[demos/portal-document-parser](../../demos/portal-document-parser/README.md)):

```java
public interface DocumentParser {
    ParsedDocument parseImage(PortalBlob input);
}

public record ParsedDocument(
        String format, int width, int height, String sha256Hex, long scratchBytesWritten) {}
```

Open an isolated worker pool with `Portals.isolate(...)` (zero `-Ddemo.portal.workerClasspath` flag):

```java
PortalRuntimeLimits limits = PortalRuntimeLimits.builder()
        .workers(2).maxAdmissions(16)
        .callTimeout(Duration.ofSeconds(2)).startupTimeout(Duration.ofSeconds(30))
        .closeTimeout(Duration.ofSeconds(5))
        .maxRequestBytes(256 * 1024).maxResponseBytes(256 * 1024).maxCapabilities(8)
        .recyclePolicy(new PortalRecyclePolicy.MaxCalls(100))
        .standbyWorkers(1)
        .build();
PortalRuntimeOptions options = PortalRuntimeOptions.builder()
        .restartBudget(PortalRestartBudget.builder(10, Duration.ofMinutes(1)).build())
        .build();
PortalIsolateConfig config = PortalIsolateConfig.builder()
        .workerProfile(PortalWorkerProfile.builder().maxHeapBytes(64L * 1024 * 1024).build())
        .limits(limits)
        .options(options)
        .scratch(new PortalScratchPolicy.EphemeralDir())
        .build();

try (var portal = Portals.isolate(DocumentParser.class, "demo.portal.parser.DocumentParserWorker", config)) {
    portal.warmUp();
    try (PortalBlob blob = PortalBlob.fromBytes(imageBytes)) {
        ParsedDocument parsed = portal.getService().parseImage(blob);
    }
}
```

Run the reference demo directly from a repository checkout (zero extra system properties):

```bash
./gradlew :demos:portal-document-parser:run --args="--demo-once" --console=plain
```

`PortalIsolateConfig` also supports `instanceMode` (`STATELESS` or `STATEFUL_SINGLETON`, paired with
`IsolatedPortal.resetStatefulGroup()`), `grantRoots` (paired with `IsolatedPortal.openReadOnly(Path)`),
`typeAdapters` (end-to-end `PortalTypeAdapter` codecs), `options` (`PortalRuntimeOptions`),
`cacheDirectory`, `guestJarAllowlist`, `additionalJdkModules`, `containmentPolicy`, `nativeImage`,
and `nativeLibrary`.

- **Spring Boot fat JARs & uber-JARs (`PortalClasspath` & `bootJar`):** For Spring Boot nested JARs,
  `PortalClasspath` extracts `BOOT-INF/classes/` plus only the 5 trusted Mazewall modules and guest
  JARs allow-listed in `guestJarAllowlist` or `META-INF/mazewall/worker-deps.txt` (supporting
  version-resilient prefixes such as `pdfbox-`). To launch an executable Spring Boot `bootJar` with
  **zero CLI flags** under JDK 25 `--illegal-native-access=deny`, add `Enable-Native-Access: ALL-UNNAMED`
  to the JAR manifest:
  ```kotlin
  // Gradle (Spring Boot plugin):
  tasks.named<org.springframework.boot.gradle.tasks.bundling.BootJar>("bootJar") {
      manifest { attributes("Enable-Native-Access" to "ALL-UNNAMED") }
  }
  ```
  (In Maven, add `<Enable-Native-Access>ALL-UNNAMED</Enable-Native-Access>` under
  `maven-jar-plugin` / `spring-boot-maven-plugin` manifest entries.) Merged Shadow/Shade uber-JARs
  fail fast with remediation guidance because flattening destroys the JPMS `--module-path` vs
  `--guest-classpath` trust split.
- **Compile-time contract validation & Path A native codegen (`dev.mazewall:portals-processor`):** Add
  `dev.mazewall:portals-processor` (`:portals:processor`) as a JSR-269 annotation processor in Maven,
  Gradle, Bazel, or `javac`: `@PortalContract` validates contract interfaces at compile time (including
  `default` methods and all 8 nullable annotations), and `@PortalNativeEntrypoint` generates turnkey
  zero-reflection Path A `PortalNativeDispatcher` + `main(String[])` entrypoints for GraalVM Native
  Image workers (use `Portals.isolate` for host stubs and JVM workers, or `:portals:codegen` for Gradle
  JVM bundles).
- **Containment policy selection (`PortalContainmentPolicy`):**
  - `LinuxKernelStrict` (default; Java: `PortalContainmentPolicy.LinuxKernelStrict.INSTANCE`): Linux 5.13+
    pre-exec Landlock (ABI v1+) + `TSYNC` Seccomp.
  - `LinuxContainerSeccompOnly` (Java: `PortalContainmentPolicy.LinuxContainerSeccompOnly.INSTANCE`):
    opt-in for Linux container environments without Landlock; retains Linux FFM `PortalChannel`,
    `SO_PEERCRED`, and `TSYNC` Seccomp while skipping Landlock rules (rejects Landlock-dependent options
    such as `PortalScratchPolicy.EphemeralDir`, `PortalNativeImageSpec`, `PortalNativeLibrarySpec`,
    `PortalDenialObservation`, `PortalLaunchProfile.isolated`, and `PortalSealedSpawner`).
  - `CrossPlatformDevOnly` (Java: `PortalContainmentPolicy.CrossPlatformDevOnly.INSTANCE`): opt-in local
    development on macOS, Windows, or Linux wired end-to-end across `Portals.isolate`, `PortalRuntime`,
    and `RawPortal` via `JdkUnixDomainPortalChannel` (process and heap separation ONLY; zero Seccomp,
    Landlock, or cgroups; rejects kernel-only options). **Never use `CrossPlatformDevOnly` for untrusted
    inputs in production.** Set `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true` in production to hard-refuse
    it with `PortalIsolationException` on both broker and worker.

### 2. Bulk I/O, lifecycle & elasticity

Move large payloads to `PortalBlob` (dual-mode `BigBuffer`: inline over coalesced `writev` up to
`256 KiB` or under `CrossPlatformDevOnly`, sealed `memfd` above `256 KiB`; both direct inbound
parameters and direct non-null outbound returns are wired end-to-end). Enable
`maxConcurrencyPerWorker` for multiplexed stateless calls, isolate temporary worker files with
`PortalScratchPolicy.EphemeralDir(parentDirectory)` (use a sized `tmpfs` mount for aggregate byte
quotas), and tune stateless pools with `PortalRecyclePolicy` (`Reuse`, `OneShot`, `MaxCalls`,
`MaxUptime`, `TenantLease` via `PortalTenantContext`), `standbyWorkers`, and elastic
`minWorkers..workers` (including scale-to-zero). Stateful worker sessions use `@PortalHandle`
(`AutoCloseable` epoch-pinned remote handles + `PortalIdempotentTransaction`), and opt-in host
callbacks use `@PortalCallback` (`PortalCallbackLimits`, `PortalCallbackContext`); both work across
`Portals.isolate`, `:portals:codegen`, `:portals:processor`, and `:portals:testing`. Internal `pipe2`
stream helpers remain `@MazewallInternal`.

### 3. Production hardening & startup acceleration

Direct `PortalRuntime`, `Portals.isolate`, and codegen-free `RawPortal` run on **Linux 5.13+**
(Landlock ABI v1+ + `TSYNC` Seccomp). Combine `PortalSealedSpawner` (pre-lockdown FD-3 spawner) or
the optional root daemon `PortalIsolatedLauncherService` (dedicated UID/GID + PID/mount/IPC/net
namespaces + **Linux 7.0+ / Landlock ABI v8 `TSYNC`**) with OpenJDK 25 Leyden Tier A
(`-XX:AOTCache` base archive verified via `worker.aot.attest`; run on OpenJDK 25 because GraalVM's
`jdk.internal.vm.ci` module flags fail closed). For `~13–20 ms` cold starts and `~17–22 MiB` worker
RSS without a HotSpot JVM, wire Path A static GraalVM Native Image binaries directly into
`Portals.isolate(..., nativeImage)` using `PortalNativeImageSpec` and `PortalNativeWorker.run`
(see [Native Library & Static Native Image Backends](#native-library--static-native-image-backends)).

**v1.0 API surface:** Prefer `Portals.isolate`, `PortalRuntime.open(config)` /
`PortalRuntime.open(config, PortalRuntimeOptions)`, Kotlin named-arg primary constructors or Java
`.builder()` factories (`PortalRuntimeConfig`, `PortalRuntimeLimits` with `java.time.Duration`,
`PortalIsolateConfig`, `PortalWorkerProfile`, `PortalRuntimeOptions`, `PortalRestartBudget`),
`PreparedPortalOperation.call(...)`, `RawPortal.builder(handlerClassName, handlerClasspath)`, and
typed `PortalTimeoutException`.

## What crosses the boundary

Contracts copy request and response values across the `AF_UNIX` boundary. Supported value types
include primitives, `String`, byte arrays (`byte[]`/`ByteArray`), primitive arrays (`int[]`,
`long[]`, `float[]`, `double[]`), `UUID`, `java.time.*` (`Instant`, `LocalDate`, `LocalTime`,
`LocalDateTime`, `OffsetDateTime`, `ZonedDateTime`, `Duration`, `Period`), `URI`, `BigDecimal`,
bounded `BigInteger` (`<= 4,096 B`), enum names, copied `List`/`MutableList`, `Set`/`MutableSet`,
`Optional`, and `Map`/`MutableMap` (with scalar or enum keys), closed `sealed` hierarchies and empty
`data object` singletons, nullable DTO components (`T?` / `@Nullable`, excluding nullable generic
type arguments), Kotlin `suspend` functions, validated constructor-backed records/POJOs, and custom
`PortalTypeAdapter` codecs (**supported in `Portals.isolate` only**; `:portals:codegen` does not
support `PortalTypeAdapter`, and adapters must be public concrete stateless classes with a public
no-arg constructor).

For bulk payloads and host file capabilities:

- **`PortalBlob` (inbound & direct outbound):** Dual-mode bulk byte transfer (`inline` up to
  `256 KiB` or under `CrossPlatformDevOnly`; sealed `memfd` above `256 KiB`). Direct non-null
  `PortalBlob` return values use broker-minted sealable `memfd` on Linux (sealed `F_SEAL_WRITE`
  before host read, with `fdCount == 0` on replies) and inline bytes under `CrossPlatformDevOnly`.
  Nested `PortalBlob` fields inside DTOs, collections, maps, or `Optional` remain rejected.
- **`Capability.ReadFd`:** Explicit advanced inbound read-only file descriptor resolved via
  `openat2` + `RESOLVE_BENEATH`. Never returned and never flows worker-to-host.
- **`@PortalInputSnapshotAdapter(maximumBytes = …)`:** Bounded inbound `InputStream` snapshot
  (copies at most the declared count without closing the caller's stream; auto-upgrades above
  `64 KiB` to a sealed `memfd` on Linux). Separately, `PortalInputSnapshot.capture(...)` is the
  host-side spill helper whose lifecycle is owned via `close()`.

- **`@PortalHandle` (direct non-null root return):** Epoch-pinned remote `AutoCloseable` session
  interface (`1..64` business methods besides `close()`). Rejected as parameters, nullable returns,
  DTO fields, collections, sub-handles, on methods with `@PortalCallback`, and with Path A
  `PortalNativeImageSpec` or `PortalRecyclePolicy.OneShot`.
- **`@PortalCallback` (direct non-null outer parameter):** Opt-in typed host callback interface
  (`1..64` abstract non-generic, non-`suspend` methods; `1..8` callback parameters per method).
  Rejected in returns, DTOs, collections, `Optional`, `sealed`, nullable parameters, nested callbacks,
  `AutoCloseable`, `@PortalHandle` methods, and Path A `PortalNativeImageSpec`.

Paths, object identity, Java serialization, reactive streams, and unannotated `InputStream` /
`OutputStream` contracts are unsupported.

## Build and launch inputs

For a single-project Gradle build, apply the portal codegen plugin alongside
`java` or `org.jetbrains.kotlin.jvm`, then opt in with `portalCodegen.services`.
Put contracts and DTOs in `src/portalApi/java` or `src/portalApi/kotlin`, worker
implementations in `src/portalWorker/java` or `src/portalWorker/kotlin`, and the
application in `src/main`.

```kotlin
import dev.mazewall.portal.PortalInstanceMode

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
    add("portalApiImplementation", "dev.mazewall:portals-runtime:$mazewallVersion")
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

For the `digest` registration using its default isolation group, resolve the service with
`runtime.get(Digest::class.java, PortalGroups.SERVICE_DIGEST)` (Java:
`runtime.get(Digest.class, PortalGroups.getSERVICE_DIGEST())`) or bind operations with
`runtime.bind(DigestPortalStub.SHA256_OPERATION, PortalGroups.SERVICE_DIGEST)`. Pass **service IDs**
(not isolation-group IDs) to `runtime.warmUp(listOf(PortalGroups.SERVICE_DIGEST.value))` (or
`runtime.warmUp(listOf("digest"))`), and pass `PortalGroups.GROUP_DIGEST` (a `String` isolation-group
ID) to group-scoped APIs such as `runtime.resetStatefulGroup(PortalGroups.GROUP_DIGEST)`. The runtime
verifies every ID against the loaded service registry. Generated names uppercase IDs and replace
punctuation with underscores. A collision fails generation with both original names. A group shares its
configured trust, state and failure scope.

### Optional host call check

Keep worker-only libraries off the host compile classpath. If an API must remain
available to host code, opt into `portalHostCallCheck` and name the exact
prohibited overload and its intended Portal entry. An optional exception names
an exact host caller method for that rule.

```kotlin
import dev.mazewall.portal.codegen.PortalHostCallRule
import dev.mazewall.portal.codegen.PortalJvmMethod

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
(`dev.mazewall.platform`, `dev.mazewall.enforcer`, `dev.mazewall.portal.runtime`,
`dev.mazewall.portal.worker`, `kotlin.stdlib`) on `--module-path` with scoped
`--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer`; bundle/guest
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
    .builder("example.MyHandler", listOf(handlerJar)) // auto-discovers worker runtime modules
    .limits(PortalRuntimeLimits(workers = 1, callTimeout = Duration.ofSeconds(5)))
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
classpath=/opt/mazewall/workers/digest/lib/portals-runtime.jar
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

Run `dev.mazewall.portal.internal.PortalIsolatedLauncherMain` from the exact installed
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
- Call `runtime.warmUp()` to start all configured groups or `runtime.warmUp(serviceIds)` (accepting
  **service IDs**, not isolation-group IDs) to start the groups owning those specific services. The
  returned health lists workers that reached readiness. Warm-up starts workers and constructs their
  services. It does not call application methods or establish steady-state JIT performance.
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
Once the reply header arrives (before reading payload bytes), the broker reserves
receive and decode capacity against `replyGroupBytes` (`256 MiB` default) and
`replyRuntimeBytes` (`512 MiB` default) using the method's `ReplyBudgetProfile`:
`1×` for `RAW` (`RawPortal` / raw bytes), `2× + 4 KiB` for `FLAT_SCALAR`
(primitives, `byte[]` / primitive arrays, `UUID`, `Instant`, enums, `Unit` — so an
8 MiB `byte[]` reserves `~16 MiB` instead of `96.25 MiB`), and `12× + 256 KiB` for
`STRUCTURED` replies (DTOs, `String`, `BigDecimal`, collections, maps, sealed
hierarchies). Exhaustion during reply wait reports `UNKNOWN_COMPLETION`;
pre-dispatch admission and submission checks report `NOT_STARTED`.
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
- **JDK / VM:** `25.0.5.1` (`25.0.5.1+2-1-26.10.1-Ubuntu`, OpenJDK 25; GraalVM 25.0.4.1.1 `native-image` for native workers)
- **Native worker binary present:** `true`
- **Source SHA:** `6c80c3ab8e7b` (Portals v4 PR 3B candidate)

### Closed-loop latency (3 forks x 1,000 samples = 3,000 per route/size)

| Route | Input | Samples | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| `direct` | 64 B | 3000 | 22.84 us | 65.68 us | 100.16 us |
| `direct` | 4096 B | 3000 | 14.22 us | 35.67 us | 85.65 us |
| `executor` | 64 B | 3000 | 68.57 us | 238.38 us | 364.29 us |
| `executor` | 4096 B | 3000 | 57.13 us | 155.03 us | 292.48 us |
| `copy` | 64 B | 3000 | 590.30 us | 2025.34 us | 3208.79 us |
| `copy` | 4096 B | 3000 | 420.36 us | 1162.70 us | 2781.78 us |
| `grant` | 64 B | 3000 | 938.25 us | 3033.39 us | 4572.69 us |
| `grant` | 4096 B | 3000 | 668.54 us | 1721.19 us | 3869.84 us |
| `http` | 64 B | 3000 | 1210.99 us | 3477.17 us | 4951.05 us |
| `http` | 4096 B | 3000 | 901.61 us | 1974.56 us | 4045.09 us |

### Wave 3/4 physics (`PortalBlob`, multiplexing, `OneShot`, Leyden AOT, GraalVM native)

| Benchmark | Mode | Payload | Samples | p50 | p95 | p99 | Cold start p50 / p95 | Worker Mem (PSS / RSS) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `portal_isolate_copy` | `bytes` | 65536 B | 500 | 1357.42 us | 3055.37 us | 4431.78 us | - | 139.8 MiB RSS | `ok` |
| `portal_isolate_blob` | `inline` | 65536 B | 500 | 552.39 us | 2926.97 us | 4231.57 us | - | 139.8 MiB RSS | `ok` |
| `portal_isolate_copy` | `bytes` | 1048576 B | 500 | 2970.32 us | 4657.30 us | 6392.29 us | - | 160.2 MiB RSS | `ok` |
| `portal_isolate_blob` | `memfd` | 1048576 B | 500 | 2394.75 us | 3328.65 us | 5168.70 us | - | 160.2 MiB RSS | `ok` |
| `portal_isolate_mux` | `concurrency_4` | 4096 B | 500 | 1750.33 us | 2950.77 us | 5002.73 us | - | 140.0 MiB RSS | `ok` |
| `portal_oneshot` | `oneshot_cold` | 4096 B | 10 | 944749.80 us | 1254619.08 us | 1254619.08 us | - | 116.6 MiB RSS | `ok` |
| `portal_oneshot` | `oneshot_standby2` | 4096 B | 10 | 31146.37 us | 54553.31 us | 54553.31 us | - | 121.8 MiB RSS | `ok` |
| `leyden_aot` | `baseline` | 0 B | 8 | - | - | - | 1127.67 / 1401.15 ms | 119.5 MiB RSS | `ok` |
| `leyden_aot` | `tier_a_aot` | 0 B | 8 | - | - | - | 1062.90 / 1487.47 ms | 113.7 MiB RSS | `ok` |
| `native_worker` | `persistent` | 64 B | 1000 | 42.23 us | 98.64 us | 179.27 us | 12.97 / 24.48 ms | 18.3 MiB RSS | `ok` |
| `native_worker` | `persistent` | 4096 B | 1000 | 89.52 us | 287.77 us | 445.46 us | 12.97 / 24.48 ms | 18.3 MiB RSS | `ok` |
| `native_worker` | `isolate_per_call` | 64 B | 1000 | 6570.83 us | 13193.96 us | 15061.96 us | 15.23 / 26.18 ms | 19.0 MiB RSS | `ok` |
| `native_worker` | `isolate_per_call` | 4096 B | 1000 | 4004.03 us | 11235.03 us | 15884.59 us | 15.23 / 26.18 ms | 19.0 MiB RSS | `ok` |
| `portal_isolate_native` | `path_a_sha256` | 64 B | 1000 | 118.56 us | 298.44 us | 514.64 us | 38.50 / 55.89 ms | 18.3 MiB RSS | `ok` |
| `portal_isolate_native` | `path_a_sha256` | 4096 B | 1000 | 113.79 us | 239.69 us | 387.41 us | 38.50 / 55.89 ms | 18.3 MiB RSS | `ok` |

> Notes:
> - `portal_isolate_native` (`path_a_sha256`) measures the full end-to-end Path A stack (`Portals.isolate(..., nativeImage)` -> `ProcessBroker` -> `PortalIo` shared arena + 1-read buffered replies -> `PortalNativeWorker.run` -> `PortalCodec` + SHA-256): **`113.8–118.6 us` p50**, **`38.5 ms` p50** cold start, and **`18.3 MiB` RSS** — roughly 3.7–5× faster RTT, ~29× faster cold start, and ~7.6× lower RSS than HotSpot JVM workers.
> - `native_worker` sends raw `PortalMethod.Echo` directly over `PortalChannel` (`useEpollWait = false`) + `PreExecLandlockLauncher`, bypassing `ProcessBroker`, admission queueing, stub codec, and SHA-256 (`42.2 us` p50 at 64 B, `12.97 ms` p50 cold start, `18.3 MiB` RSS). In `isolate_per_call` mode, `GraalNativeIsolateExecutor` allocates and scrubs the full `8 MiB` `maxResponseBytes` `UnmanagedMemory` buffer in `finally` (never trusting child-written length counters), accounting for the `4.0–6.6 ms` p50 per-call cost.
> - `portal_isolate_blob` includes `PortalBlob.fromBytes(payload)` and `.use` close inside the timed window (ephemeral per-call blob lifecycle), whereas `portal_isolate_copy` reuses a pre-allocated `byte[]`. At `64 KiB` (`<= 256 KiB` `BigBuffer` threshold), `PortalBlob` stays `inline` inside coalesced `writev` (`552.39 us` p50 vs `1357.42 us` copied `byte[]`); at `1 MiB`, it spills to a sealed `memfd` (`2394.75 us` p50 / `3328.65 us` p95 vs `2970.32 us` / `4657.30 us`).
> - On OpenJDK 25 (`25.0.5.1`), `leyden_aot` trains cleanly with zero `jdk.internal.vm.ci` mismatch against the exact materialized `--module-path` (`12.1 MiB` `worker.aot`), lowering cold-start p50 from `1127.67 ms` to `1062.90 ms` and worker RSS from `119.5 MiB` to `113.7 MiB` (`-XX:AOTCache=` verified in `/proc/<pid>/cmdline`).
> - `portal_oneshot` `oneshot_standby2` uses 2 s inter-call pacing so standby replenishment completes between measured calls (`31.15 ms` p50 vs `944.75 ms` p50 cold — ~30x faster).

### Whole-deployment memory (warm-idle, summed across host + workers)

| Shape | Host PSS | Summed PSS | Summed RSS | Per-worker marginal RSS |
|---|---:|---:|---:|---:|
| Host only | 40.9 MiB | 40.9 MiB | 63.3 MiB | - |
| 1 x 1 | 134.5 MiB | N/A (`PR_SET_DUMPABLE=0`) | 277.1 MiB | 213.8 MiB |
| 1 x 2 | 134.8 MiB | N/A (`PR_SET_DUMPABLE=0`) | 406.2 MiB | 171.4 MiB |
| 1 x 4 | 131.7 MiB | N/A (`PR_SET_DUMPABLE=0`) | 680.3 MiB | 154.2 MiB |
| 2 x 1 | 134.9 MiB | N/A (`PR_SET_DUMPABLE=0`) | 416.5 MiB | 176.6 MiB |
| 2 x 2 | 132.2 MiB | N/A (`PR_SET_DUMPABLE=0`) | 677.8 MiB | 153.6 MiB |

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
val runtime = PortalRuntime.open(config, PortalRuntimeOptions(restartBudget = restartBudget))
```

Each stateless group gets up to three crash replacement attempts in a rolling
minute (with optional exponential backoff, jitter, `HalfOpen` single-probe recovery,
and separate `maxBootRestarts` vs per-tenant `maxCallRestarts` budgets). The failed
worker is retired before replacement is admitted. Alive `CALLER_TIMEOUT` recycles do
not consume crash restart budget. When the budget window is full, the group enters
cooldown until the oldest attempt rolls out of the window instead of permanently
bricking the group.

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
call timing, `lastCrash` (`PortalWorkerCrashReport`), and cumulative counters
directly on `PortalServiceHealth` (`spawnCount`, `retirementCount`,
`oomKillCount`, `crashCount`, `protocolViolationCount`, `standbyHitCount`,
`standbyMissCount`, `scaleFromZeroSpawnCount`, and `deterministicRecycleCounts`
keyed by `PortalRecycleReason`); it does not perform an RPC, restart a worker,
or alter state.

### Live worker logs (`PortalWorkerLogSink`) & death events (`PortalDeathEvent`)

- **`PortalWorkerLogSink`:** Configure via `PortalRuntimeOptions.builder().logSink(...)`
  (defaults to `null` — disabled; opt in via `PortalWorkerLogSink.systemLogger()` or a custom sink).
  Inside workers, `PortalWorkerLogBridge` (`julHandler()` / `JsonSystemLoggerFinder`) writes flat JSON
  lines that the host drainer sanitizes, group-stamps (`PortalWorkerLogEntry`), and
  rate-limits (`64` lines/s, `64 KiB`/s, tracking `droppedSinceLast`) off the IPC hot
  path with exception isolation so a failing sink never stops draining worker output.
- **`PortalDeathEvent` (`@MazewallExperimental`):** Subscribe via `runtime.registerDeathListener(listener)`
  or `portal.registerDeathListener(listener)` (returns an `AutoCloseable` handle; Kotlin callers require
  `@OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)`) to receive immutable,
  broker-authoritative worker death notifications (`isolationGroup`, `workerPid`, `workerEpoch: Int`,
  `reason`, `exitCode`, `signal`, `oomKilled`, `crashReport`, `timestamp`) dispatched asynchronously off
  `PortalIo`.

### Fast in-memory contract testing (`PortalLoopbackHarness`)

Add `dev.mazewall:portals-testing` (`:portals:testing`) on `testImplementation` for sub-millisecond unit
tests without spawning OS worker processes. Kotlin tests using `@MazewallExperimental` types opt in with
`@OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)`. `PortalLoopbackHarness.open(MyService::class.java, implClassName)`
(or `open(MyService::class.java, testFakeInstance)`) executes the real runtime-synthesized
stub, `PortalCodec`, `ReplyBudgetProfile`, `PortalDeclaredExceptionMapper`,
`PortalProtocolViolation`, `PortalBlob`, and `openReadOnly(Path)` against an isolated
child `URLClassLoader`, and supports deterministic fault injection via
`PortalLoopbackFault` (`WorkerCrash`, `MalformedPayload`, `StateLost`,
`UnknownCompletion`, `CallbackReentrancy`; Java callers use `.INSTANCE` for `data object` faults such as
`PortalLoopbackFault.StateLost.INSTANCE`). `dev.mazewall:portals-testing` is strictly test-only
and is never exposed as a production containment policy.

When `jdk.jfr` is present on the boot layer (`requires static jdk.jfr;`, so
minimal `jlink` images without `jdk.jfr` still boot cleanly), `:portals:runtime`
emits low-frequency `dev.mazewall.portal.WorkerSpawn`,
`dev.mazewall.portal.WorkerRetire`, and `@Threshold("10 ms")` caller-thread
`dev.mazewall.portal.Rpc` events.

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
Contracts accept built-in value scalars and contract enums as map keys.
Application records, collections, and byte arrays are rejected as map keys.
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
val options = PortalRuntimeOptions.builder().observation(observation).build()
PortalRuntime.open(config, options).use { runtime ->
    runtime.warmUp()
    val reader = runtime.denials
    var cursor = reader.cursor()
    // On each poll, read the next page and keep its cursor for the next poll.
    val batch = reader.read(cursor)
    cursor = batch.next
}
```

In Java, use `PortalRuntime.open(config, PortalRuntimeOptions.builder().observation(observation).build())`
and `runtime.getDenials()` (or pass `options` on `PortalIsolateConfig.builder().options(options)`).
Applications can consume `Observed`, `CoverageChanged`, and `Gap` records in an exhaustive switch.
When `PortalDenialObservation` is active, workers also enable `SECCOMP_FILTER_FLAG_LOG` alongside
`SECCOMP_FILTER_FLAG_TSYNC` (never `NEW_LISTENER`), so `WorkerPolicyDenial.source` reports both
`PortalDenialSource.LANDLOCK` and `PortalDenialSource.SECCOMP` (`AUDIT_SECCOMP` records). An observed
denial identifies a worker instance and isolation group, plus the operation and Linux Audit event ID.
A worker can catch the denial and return a successful result. A guest exception by itself supplies no
denial evidence. Use worker evidence for investigation and alerting. Decisions about an individual
user require separately trusted request attribution.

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

### Path A — Static GraalVM Native Image (`@PortalNativeEntrypoint`, `PortalNativeImageSpec` & `PortalNativeWorker`)

Add `implementation("dev.mazewall:portals-worker:$mazewallVersion")` plus `dev.mazewall:portals-processor`
on `annotationProcessor` (`<annotationProcessorPaths>` in Maven, `java_plugin` in Bazel) and annotate
your implementation class (or a 2-line Java binding class with `implementation = MyKotlinImpl.class`)
with `@PortalNativeEntrypoint(contract = MyService.class)`. At `javac` time,
`PortalNativeEntrypointProcessor` generates a zero-reflection `<Contract>NativeWorkerMain` in the
annotated element's package with compile-time `SCHEMA_FINGERPRINT` and `*_METHOD_ID` constants, static
enum switches, recursive deferred DTO construction before `requireExhausted()`, `PortalAuxiliaryCodec`
cleanup, and `PortalDeclaredExceptionMapper.wrapDeclared(...)` catch ladders — requiring **zero
hand-written codec/dispatch code, zero `reflect-config.json`, and zero `--initialize-at-build-time`**.

Extract the bundled pthread trampoline C source from classpath resource
`META-INF/mazewall/native/portal_native_pthread_entry.c` (packaged inside `portals-worker.jar`),
compile it with `gcc -c -O2 -fPIC -Wall -Wextra -Werror -fstack-protector-strong`, and link it via
`-Wl,--wrap=main -Wl,-z,noexecstack -lpthread` so SubstrateVM starts cleanly under `ProcAccess.NONE`.
On the host, load the binary and its `.sha256` sidecar via `PortalNativeImageSpec.fromDigestFile(...)`
(optionally customizing via `.toBuilder()`) and call the 2-argument `Portals.isolate(MyService.class, config)`
overload:

```kotlin
// Native worker module build.gradle.kts:
dependencies {
    implementation("dev.mazewall:portals-worker:$mazewallVersion")
    compileOnly("dev.mazewall:portals-processor:$mazewallVersion")
    annotationProcessor("dev.mazewall:portals-processor:$mazewallVersion")
}
```

```java
// Native worker implementation — javac generates MathServiceNativeWorkerMain automatically
// (0 LOC hand-written codec/dispatch, 0 reflect-config.json, 0 --initialize-at-build-time):
@PortalNativeEntrypoint(contract = MathService.class)
public final class MathServiceImpl implements MathService {
    @Override
    public int add(int a, int b) {
        return a + b;
    }
}

// Host call site (loads binary + sibling <binary>.sha256 with symlink/UPG/basename verification):
var spec = PortalNativeImageSpec.fromDigestFile(binaryPath)
        .toBuilder()
        // Optional extra shared library DT_NEEDED entries beyond the glibc baseline:
        // .addAllowedDependency("libssl.so.3")
        .build();
var config = PortalIsolateConfig.builder().nativeImage(spec).build();
try (var portal = Portals.isolate(MathService.class, config)) {
    int sum = portal.getService().add(17, 25);
}
```

`Portals.isolate` passes `--expected-schema-fingerprint <sha256:...>` to Path A workers; generated
binaries pass their compiled `SCHEMA_FINGERPRINT` to `PortalNativeWorker.run(args, SCHEMA_FINGERPRINT,
dispatcher)` and fail closed before containment if host and binary contracts diverge (hand-written
2-arg `PortalNativeWorker.run(args, dispatcher)` workers using `PortalNativeWorker.methodId(...)` and
Java `read*`/`write*` aliases remain supported). Path A rejects `PortalTypeAdapter`, `@PortalHandle`,
and `@PortalCallback` contracts fail-closed.

#### Turnkey Gradle DSL (`portalCodegen.nativeWorkers`, zero `kapt`)

For Gradle builds (including pure Kotlin contracts, `data class` / `@JvmRecord` DTOs, `sealed`
hierarchies, `data object`, nullable `T?`, inherited generics, `default` methods, and `suspend fun`
with **zero `kapt`**), apply `dev.mazewall.portal.codegen` and register each native worker under
`portalCodegen.nativeWorkers`:

```kotlin
plugins {
    id("org.jetbrains.kotlin.jvm")
    id("dev.mazewall.portal.codegen")
}

dependencies {
    implementation("dev.mazewall:portals-worker:$mazewallVersion")
}

portalCodegen {
    nativeWorkers {
        register("math") {
            contractClass.set("example.MathService")
            implementationClass.set("example.MathServiceImpl")
            binaryName.set("math-worker") // defaults to spec name
            extraNativeImageArgs.add("-Ob") // optional GraalVM flags
            // allowedDependencies.add("libzstd.so.1") // optional extra DT_NEEDED entries
            // nativeLinkerOptions.add("-Wl,--as-needed")
        }
    }
}
```

- `generatePortalNativeWorkers` (`@CacheableTask`) adapts compiled Kotlin/JVM contracts directly into
  `:portals:processor`'s shared `PortalNativeDispatcherEmitter` (zero duplicated codec codegen, zero
  reflection tokens), and `compilePortalNativeWorkersJava` compiles the generated Java entrypoint.
- `buildPortalNativeWorkerMath` (`PortalNativeWorkerBuildTask`, Gradle 9 Configuration-Cache safe)
  unpacks `META-INF/mazewall/native/portal_native_pthread_entry.c` into the task's private
  `temporaryDir`, compiles it with hardened `gcc` flags, invokes GraalVM `native-image` with all
  mandatory flags (`--enable-native-access=ALL-UNNAMED`, `-H:-UseContainerSupport`,
  `-Wl,--wrap=main`, `-Wl,-z,noexecstack`, `-lpthread`), runs build-time ELF64
  `PT_INTERP`/`DT_NEEDED`/`DT_RUNPATH` preflight via `PortalNativeImageElfCheck`, sets `0500`
  permissions before atomic publish, and writes `build/native/portal-workers/<binary>.sha256`
  directly consumable by `PortalNativeImageSpec.fromDigestFile(...)`.
- Projects using JSR-269 `@PortalNativeEntrypoint` can also drive `PortalNativeWorkerBuildTask`
  without `contractClass`/`implementationClass` by setting only `entrypointClassName`.

The broker validates the regular non-symlink binary (honoring single-member Linux User Private Groups
`0775` binaries/ancestors without POSIX ACLs, consistent with `PortalNativeLibraryBundle`), TOCTOU-bracketed
SHA-256, and ELF64 `PT_DYNAMIC`/`PT_INTERP`/baseline `DT_NEEDED` closure (`PortalNativeImageElfCheck` /
`ElfDynamicDependencyParser`, plus any opt-in `PortalNativeImageSpec.allowedDependencies`), pins
`(st_dev, st_ino)` for Landlock read+execute under `ProcAccess.NONE`, spawns over an anonymous FD-3
`AF_UNIX` socketpair, and preserves strict W^X Seccomp (`allowMmapExec = false` — no post-`TSYNC`
`dlopen`, no C-level `ForkServer` zygote, no arbitrary `libffi` dispatch). Startup failures throw
`PortalWorkerStartupException` carrying the worker's stderr tail and an explicit `-Wl,--wrap=main` hint
if SubstrateVM reports `Failed to create the main Isolate` / `code 32`.

> **Honest `isolatePerCall(true)` scope:** `PortalNativeWorker.run(args, dispatcher)` fails closed at
> startup with `UnsupportedOperationException` when `isolatePerCall(true)` is enabled because an
> outer-isolate `PortalNativeDispatcher` cannot run inside a child Graal `Isolate`. `isolatePerCall(true)`
> requires a `ServiceLoader`-registered `NativeIsolateExecutor` handling each method ID (scrubbing full
> `UnmanagedMemory` buffers in `finally`, while OS FDs/Seccomp/Landlock remain process-wide). Standard
> Path A `PortalNativeWorker.run` dispatchers should leave `isolatePerCall = false` and use
> `PortalRecyclePolicy.OneShot` (Java: `PortalRecyclePolicy.OneShot.INSTANCE`) for fresh-process
> per-call isolation.

### Path B — Hardened HotSpot Native Library Bundle (`PortalNativeLibrarySpec`)

Configure `PortalIsolateConfig.builder().nativeLibrary(spec)` (or per-group via
`PortalRuntimeConfig.builder().nativeLibrary(groupId, spec)` / `.nativeLibraries(map)`) with:

- Exact immutable `.so` artifacts and SHA-256 digests (`PortalNativeLibraryArtifact`).
- Explicit build-time resolved ELF64 `DT_NEEDED` dependency closure allowlist (`allowedDependencies`), verified directly by the pure-Kotlin `ElfDynamicDependencyParser` (`PT_DYNAMIC` -> `DT_STRTAB` + `DT_NEEDED`).
- One or more thin explicit non-open named JPMS adapter modules (`adapterModuleName`, `adapterModuleJar`, `adapterModuleSha256`, plus `.addAdapterModule(...)` / `additionalAdapterModules` for multi-adapter stacks) verified via SHA-256 and `java.lang.module.ModuleDescriptor.read(...)`. Verification errors report caller-supplied paths/filenames rather than internal staged temp paths.

Before launch, the broker stages verified `.so` files in an owner-only immutable `0500` directory, grants `LANDLOCK_ACCESS_FS_EXECUTE` exclusively on that pinned `0500` directory/files, places only the verified adapter module JARs alongside the 5 trusted Mazewall modules on `--module-path` (`--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer,<adapterModules...>`, never `ALL-UNNAMED`), injects `-Djava.library.path=<pinned0500Dir>` and broker-owned `LD_LIBRARY_PATH=<pinned0500Dir>` strictly after stripping caller/host injection variables (so `SymbolLookup.libraryLookup("libfoo.so", Arena.global())` and sibling `.so` `DT_NEEDED` dependencies resolve automatically without manual topological preloading or `DT_RUNPATH`), and sets the guest `URLClassLoader` as `Thread.currentThread().contextClassLoader` during guest instantiation and dispatch (restored in `finally`) so `DriverManager` / `ServiceLoader` discover guest providers cleanly.

- **W^X & `MS_NOEXEC` scratch invariant:** Combining `PortalNativeLibrarySpec` with `PortalScratchPolicy.EphemeralDir` fails closed (`PortalIsolationException`) unless the scratch parent filesystem is mounted `noexec` (`ST_NOEXEC`), because `LANDLOCK_ACCESS_FS_EXECUTE` does not block `dlopen`/`mmap(PROT_EXEC)` under HotSpot W^X. Use `PortalScratchPolicy.Disabled` (Java: `PortalScratchPolicy.Disabled.INSTANCE`), mount a `noexec` `tmpfs` scratch parent, or use Path A `PortalNativeImageSpec`. For read-only/in-memory SQLite without WAL/SHM scratch files, open databases with `?vfs=unix-none` (or point scratch at a `noexec` `tmpfs`).
- **Safe opt-in JDK platform modules (`additionalJdkModules`):** Request additional safe non-network/non-privileged JDK modules via `PortalIsolateConfig.builder().additionalJdkModules(Set.of("java.sql", "java.xml"))` (closed allowlist: `java.sql`, `java.xml`, `java.logging`, `java.naming`, `java.desktop`, `java.datatransfer`, `java.prefs`, `java.transaction.xa`). The broker emits them via broker-owned `--add-modules`; unsafe modules (`jdk.attach`, `jdk.compiler`, `java.instrument`, `jdk.unsupported`, `java.net.http`, etc.) and caller raw `--add-modules`, `--enable-native-access`, `-Djava.library.path=`, or `LD_LIBRARY_PATH` remain unconditionally rejected.
- **Safe `-D` flags in `STRICT` mode:** Pass reviewed JVM properties from Java or Kotlin via `PortalLaunchProfile.strict(markers, activeProcessorCount, jvmArgs)` or `PortalLaunchProfile.strict().withJvmArgs(List.of("-Dapp.prop=val"))`. Untrusted guest JARs remain in the unnamed `--guest-classpath` `URLClassLoader` with zero native access.

## Stateful remote handles (`@PortalHandle`) and `PortalIdempotentTransaction`

Use `@PortalHandle` when a worker owns stateful resources across multiple calls (parsed documents,
streaming decoders, index cursors) without holding a `STATEFUL_SINGLETON` worker permanently.
Annotate a `public` top-level or `public static` nested, non-generic, non-`sealed` interface
extending `AutoCloseable` with `1..64` business methods besides `close()`, and return it directly
(non-null) from a root service method.

- **Epoch-pinned lifecycle:** Each handle binds `(workerEpoch, slotId)` to its owning worker slot
  (`maxHandlesPerWorker` defaults to `1,024`). Pinned workers never recycle, scale in, or evict
  across tenants while handles are open; worker crashes fail subsequent calls with
  `PortalStateLostException` (`NOT_STARTED`).
- **Deterministic close + leak reclamation:** Always wrap handles in Kotlin `.use { ... }` or Java
  `try-with-resources`. Calling `close()` dispatches `HANDLE_RELEASE` cleanly (or enqueues on a
  coalesced deferred drainer when invoked from a callback thread); leaked handles are logged and
  reclaimed via a JVM `Cleaner`.
- **Inspection & retry:** Use `PortalHandles.isLive(handle)`, `PortalHandles.workerEpoch(handle)`,
  and `PortalHandles.onDeath(portal, listener)` to inspect handle state. Wrap idempotent handle
  workflows in `PortalIdempotentTransaction` (single non-resetting monotonic `totalDeadline`,
  per-attempt guaranteed `close()`, `retryOnUnknownCompletion = false` by default).

**Kotlin:**

```kotlin
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalHandles
import dev.mazewall.portal.PortalIdempotentTransaction
import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.Portals
import java.time.Duration

@PortalHandle
public interface DocumentSession : AutoCloseable {
    public fun pageCount(): Int
    public fun extractPage(page: Int): String
}

public interface DocumentService {
    public fun open(documentBytes: ByteArray): DocumentSession
}

val config = PortalIsolateConfig(
    limits = PortalRuntimeLimits.builder()
        .workers(2)
        .maxHandlesPerWorker(128)
        .build(),
)
Portals.isolate(DocumentService::class.java, "example.DocumentServiceImpl", config).use { portal ->
    val tx = PortalIdempotentTransaction(
        maxRetries = 2,
        totalDeadline = Duration.ofSeconds(10),
    )
    val firstPage = tx.execute(
        init = { portal.service.open(pdfBytes) },
        action = { session ->
            check(PortalHandles.isLive(session))
            session.extractPage(0)
        },
    )
}
```

**Java:**

```java
import dev.mazewall.portal.PortalIdempotentTransaction;
import dev.mazewall.portal.PortalIsolateConfig;
import dev.mazewall.portal.PortalRecyclePolicy;
import dev.mazewall.portal.PortalRuntimeLimits;
import dev.mazewall.portal.Portals;
import java.time.Duration;

var config = PortalIsolateConfig.builder()
        .limits(PortalRuntimeLimits.builder()
                .workers(2)
                .recyclePolicy(PortalRecyclePolicy.Reuse.INSTANCE)
                .maxHandlesPerWorker(128)
                .build())
        .build();
try (var portal = Portals.isolate(DocumentService.class, "example.DocumentServiceImpl", config)) {
    var tx = PortalIdempotentTransaction.builder()
            .maxRetries(2)
            .totalDeadline(Duration.ofSeconds(10))
            .build();
    String firstPage = tx.execute(
            () -> portal.getService().open(pdfBytes),
            session -> session.extractPage(0));
}
```

## Opt-in typed host callbacks (`@PortalCallback`)

Use `@PortalCallback` when an isolated worker needs a narrow, typed callback to the host during a
single RPC (progress reporting, custom lookups, policy checks) without granting network or
filesystem capabilities to the worker. Annotate a `public` top-level or `public static` nested,
non-generic, non-`sealed`, non-`AutoCloseable` interface (`1..64` abstract non-generic, non-`suspend`
methods with value-only params/returns) and accept it directly as a non-null parameter (`1..8` per
method). Non-callback methods pay zero overhead and reject unsolicited `CallbackYield` frames with
`PROTOCOL_VIOLATION`.

- **Fail-closed reentrancy & confused-deputy guards:** `PortalCallbackLimits.defaults()` sets
  `maxCallbackDepth = 1`, denying **all** nested portal calls from inside a worker callback
  (`NOT_STARTED`). Raising `maxCallbackDepth` (`2..8`) enables strictly acyclic, dual-consent
  cross-portal calls clamped to the outer monotonic deadline. Privileged host services can check
  `PortalCallbackContext.isInsideWorkerCallback()` and `PortalCallbackContext.currentCallbackDepth()`
  to reject ambient operations on behalf of an untrusted worker.
- **Zero-secret error handling:** Declared callback exceptions marshal only their ordinal and a
  sanitized message (`<= 256` chars, no control characters or stack trace). Undeclared host
  exceptions or callback response overflow send a 0-byte `HOST_ABORT` frame so honest workers
  survive without leaking host internals.

**Kotlin:**

```kotlin
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalCallbackContext
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.Portals

@PortalCallback
public fun interface ProgressListener {
    public fun onProgress(percent: Int, label: String): Boolean
}

public interface AnalysisService {
    public fun analyze(input: ByteArray, listener: ProgressListener): String
}

val config = PortalIsolateConfig(
    limits = PortalRuntimeLimits.builder()
        .callbackLimits(
            PortalCallbackLimits.builder()
                .maxCallbacksPerCall(128)
                .maxCallbackDepth(1)
                .build(),
        ).build(),
)
Portals.isolate(AnalysisService::class.java, "example.AnalysisServiceImpl", config).use { portal ->
    val summary = portal.service.analyze(payload) { percent, label ->
        check(PortalCallbackContext.isInsideWorkerCallback())
        percent < 100 && label.isNotEmpty()
    }
}
```

**Java:**

```java
import dev.mazewall.portal.PortalCallbackContext;
import dev.mazewall.portal.PortalCallbackLimits;
import dev.mazewall.portal.PortalIsolateConfig;
import dev.mazewall.portal.PortalRuntimeLimits;
import dev.mazewall.portal.Portals;

var config = PortalIsolateConfig.builder()
        .limits(PortalRuntimeLimits.builder()
                .callbackLimits(PortalCallbackLimits.builder()
                        .maxCallbacksPerCall(128)
                        .maxCallbackDepth(1)
                        .build())
                .build())
        .build();
try (var portal = Portals.isolate(AnalysisService.class, "example.AnalysisServiceImpl", config)) {
    String summary = portal.getService().analyze(payload, (percent, label) -> {
        if (!PortalCallbackContext.isInsideWorkerCallback()) {
            throw new IllegalStateException("expected callback scope");
        }
        return percent < 100 && !label.isEmpty();
    });
}
```

Both `@PortalHandle` and `@PortalCallback` are validated at compile time by `:portals:processor`
(`@PortalContract`) and supported with wire/fingerprint parity in `:portals:codegen` and
`:portals:testing` (`PortalLoopbackHarness`). Combining `@PortalHandle` and `@PortalCallback` on
the same method, sub-handles, and Path A (`@PortalNativeEntrypoint` / `portalCodegen.nativeWorkers`)
handles/callbacks fail closed and are deferred to v5.1. Note that `PortalBlob` remains
`@MazewallExperimental` (Kotlin callers add `@OptIn(MazewallExperimental::class)`).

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
| Custom `PortalTypeAdapter` | ✅ (`Portals.isolate` only; unsupported in `:portals:codegen`) | — |
| `abstract class Foo` (non-sealed) | ❌ | `abstract DTO … is not constructible` |
| Kotlin `inner class Dto` (non-static member) | ❌ | `member type … must be static` |
| Non-public outer class containing a DTO | ❌ | `enclosing class … must be public` |
| POJO with no public all-args constructor | ❌ | `need a java record or a single public all-args constructor` |

Errors include the full field path, for example:
`Service.parse parameter request field customer.name`
