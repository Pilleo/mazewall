# mazewall-kernelhound (`:kernelhound`)

Cooperative OS-boundary verification library for JUnit/JVM tests on **Linux `x86_64`** and **JDK 25+**, built on `:platform` and `:enforcer` (with separate experimental bridge modules `:kernelhound-sbob` and `:kernelhound-portals`).

> **Cooperative test sensor — not an ACE boundary.** For production containment use `:enforcer` (`ProcessLockdown` / Landlock) or `:portals`; see [security-model.md](../docs/architecture/security-model.md).

## Coordinates & Setup

Maven Central is **not published yet** (release/staging automation is ready; use local `0.1.0-SNAPSHOT` builds until the first tagged release):

```bash
./gradlew :platform:publishToMavenLocal :enforcer:publishToMavenLocal :kernelhound:publishToMavenLocal
```

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    testImplementation("dev.mazewall:kernelhound:0.1.0-SNAPSHOT")
    // Optional experimental bridge modules:
    // testImplementation("dev.mazewall:kernelhound-sbob:0.1.0-SNAPSHOT")
    // testImplementation("dev.mazewall:kernelhound-portals:0.1.0-SNAPSHOT")
}

tasks.named<Test>("test") {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED") // or dev.mazewall.platform on --module-path
    forkEvery = 1 // or forkEvery = 0 with KernelHound.resetToIdle() between classes
}
```

### Maven Surefire

```xml
<dependency>
  <groupId>dev.mazewall</groupId>
  <artifactId>kernelhound</artifactId>
  <version>0.1.0-SNAPSHOT</version>
  <scope>test</scope>
</dependency>

<plugin>
  <groupId>org.apache.maven.plugins</groupId>
  <artifactId>maven-surefire-plugin</artifactId>
  <configuration>
    <argLine>--enable-native-access=ALL-UNNAMED</argLine>
    <forkCount>1</forkCount>
    <reuseForks>false</reuseForks> <!-- or true with KernelHound.resetToIdle() between classes -->
  </configuration>
</plugin>
```

### Cross-Platform Defaults & Lifecycle

- **Native access:** Always pass `--enable-native-access=ALL-UNNAMED` (classpath) or `--enable-native-access=dev.mazewall.platform` (`--module-path`).
- **Isolation:** Use `forkEvery = 1` / `reuseForks = false` for per-class JVM isolation, or reuse a fork and call `KernelHound.resetToIdle()` between classes (`@AfterAll`). Keep `KernelHound` tests in a separate fork from `ProcessLockdown.install(...)` tests.
- **Unsupported platforms:** `OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX` (default) skips on macOS/Windows and fails closed on unsupported Linux environments. Use `OnUnsupportedPlatform.SKIP_ALWAYS` if running in unprivileged containers without `seccomp_unotify`/Landlock support, or `FAIL_ALWAYS` to enforce hard failure everywhere.
- **Parallelism:** Annotate profiler test classes with JUnit `@ResourceLock("mazewall-profiler")`.

## Layer 1 — `ScopedProfiler` (container-safe, graduated core)

Zero-privilege, in-process `/proc/self/fd` + `SO_COOKIE` + `TCP_INFO` byte conservation (works under Docker/K8s `RuntimeDefault` seccomp; no `@OptIn` required):

```java
Assumptions.assumeTrue(ScopedProfiler.isSupported());

ScopedProfiler.capture("warm-cache", () -> service.findCached(1L))
        .assertNoTcp();

ScopedProfiler.capture("checkout-tx", () -> service.placeOrder(1L))
        .assertOnlyTcpTo("127.0.0.1", dbPort)
        .assertMaxActiveSockets(dbPort, 1);
```

## Layer 2 — `KernelHound` (graduated core)

Out-of-process multiplexed `seccomp_unotify` supervisor (`TestSupervisorDaemonMain --fd3`) launched under pre-exec read-only Landlock ABI v1+ (no `@OptIn` required). Public specs (`IoBoundarySpec`, `NonBlockingSpec`, `ContentionBudgetSpec`, `SyscallBarrier`, `SyscallFault`) use `Builder` factories with closed Policy ADTs (`DiskPolicy`, `NetworkPolicy`, `DescendantPolicy`, `ThreadLeakPolicy`), closed `SyscallTarget`/`StackFrameFilter`/`SyscallMatcher`, unified `DescriptorIdentity` (`SocketIdentity`/`RegularFileIdentity`), sealed `FaultErrno`, and standard JDK `java.time.Duration` and `java.util.regex.Pattern` types. All void/`*Value` methods follow the universal convention (base name = void action; `*Value` = value-returning): `observeIoBoundary`/`observeIoBoundaryValue`, `withBarrier`/`withBarrierValue`, `withBarrierControl`/`withBarrierControlValue`, `withFault`/`withFaultValue`. Pure evaluators, guards, wire codecs, and state machines are gated by `:kernelhound:pitest` in the nightly `kernelhound` mutation shard:

```java
IoBoundarySpec spec = IoBoundarySpec.builder()
        .scopeName("checkout-tx")
        .networkPolicy(NetworkPolicy.allowOnlyPorts(dbPort))
        .diskPolicy(DiskPolicy.forbidden())
        .maxActiveDbSockets(1)
        .forbidFdLeaks(true)
        .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX)
        .build();

KernelHound.assertIoBoundary(spec, () -> service.placeOrder(1L));
```

## Optional Experimental Bridge Modules (`@MazewallExperimental`)

- **`:kernelhound-sbob`** (`dev.mazewall.kernelhound.sbob.api.SbobKernelHound`): compiles static `JvmEffect`, `SbobLibraryManifest`, and `XrayEnforcementReadiness` ceilings (fail-closed `allowIoUring(false)`) and reconciles live syscall observations against `SinkSiteManifest` (`SbobEscapeAssertionError` extends `BridgeAssertionError`).
- **`:kernelhound-portals`** (`dev.mazewall.kernelhound.portals.api.PortalKernelHound`): adapts `PortalLoopbackHarness` and `Capability.ReadFd` `(st_dev, st_ino)` grants into fail-closed `workerBoundarySpec` / `assertWorkerIoBoundary`/`assertWorkerIoBoundaryValue` and two-domain `assertTwoDomainIoBoundary`/`assertTwoDomainIoBoundaryValue` / `wrapCallback` checks.

## Documentation

- [Testing with Mazewall guide](../docs/guides/testing-with-mazewall.md)
- [Layer 1 architecture (`ScopedProfiler`)](../docs/architecture/scoped-sbob-profiling.md)
- [Layer 2 architecture (`KernelHound`)](../docs/architecture/proposal-testing-profiler.md)
