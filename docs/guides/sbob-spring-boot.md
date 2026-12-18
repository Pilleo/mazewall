# SBoB for Spring Boot 4 AOT

This guide covers building, sealing, launching, and verifying **Spring Boot 4.2+ AOT**
applications with mazewall's static SBoB pipeline (`io.mazewall.sbob`, `:sbob:agent`,
and `:sbob:spring-boot`) on **JDK 25+** and **Linux `x86_64`**.

For full design details, exit codes, and threat-model invariants, see
[proposal-sbob-static-generator.md](../architecture/proposal-sbob-static-generator.md)
and [ADR-001 (Landlock Before Seccomp)](../decisions/ADR-001-landlock-before-seccomp.md).
For GraalVM Native Image builds, see
[proposal-sbob-graalvm-native.md](../architecture/proposal-sbob-graalvm-native.md).

## Linux Kernel Compatibility Matrix

SBoB follows a fail-closed two-stage kernel lock: `-javaagent` installs **Stage K0**
before `main()`, and Spring Boot ratchets into **Stage K1** on `ApplicationReadyEvent`
(`Ordered.HIGHEST_PRECEDENCE`).

| Profile / Feature | Minimum Linux Kernel | Landlock ABI Requirement | Behavior When Unavailable |
| --- | --- | --- | --- |
| Stage K0 (`W0` / `W1` write profiles, no path-scoped writes) | Linux 6.x (or 5.13+ for Landlock baseline) | ABI v1–v7 (Seccomp `TSYNC` always required) | Starts with Landlock (if present) + Seccomp `TSYNC`; fails closed with `Exit Code 24` when Seccomp `TSYNC` is unavailable |
| Stage K1 `W2` (path-scoped writable mounts) | **Linux 7.0+** | **Landlock ABI v8+ (`LANDLOCK_RESTRICT_SELF_TSYNC`)** | **Fails closed (`Exit Code 24`)** under the default `REQUIRE_TSYNC_FOR_PATH_SCOPED_K1` policy |
| Per-task `io_uring` restriction (`JVM_EFFECT_IO_URING`) | **Linux 7.0+** | `IORING_REGISTER_RESTRICTIONS` | **Fails closed (`Exit Code 24`)** |

> **Pre-7.0 kernel fallback:** `LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8` is
> intentionally **not** exposed in the CLI or Gradle plugin defaults. Production
> `W2` path-scoped deployments stay locked to Linux 7.0+ (Landlock ABI v8+ `TSYNC`).
> That enum constant is used only inside test fixtures such as
> `SbobRealSpringBootJdbcIntegrationTest` so pre-7.0 development and CI hosts can
> still exercise Spring Boot AOT, JDBC, Jackson, enclave, and Seccomp enforcement.

## Gradle Build Setup

Apply `org.springframework.boot` and `io.mazewall.sbob` in your Spring Boot 4.2+
application build. When both plugins are applied, `io.mazewall.sbob` auto-wires
`bootJar`'s archive output into `sbob.inputJar`:

```kotlin
plugins {
    java
    id("org.springframework.boot") version "4.2.0"
    id("io.mazewall.sbob") version mazewallVersion
}

dependencies {
    implementation("io.mazewall:sbob-annotations:$mazewallVersion")
    implementation("io.mazewall:sbob-spring-boot:$mazewallVersion")
}

sbob {
    profileName.set("orders-service")
    containerJarPath.set("/app/orders-service.jar")
    waiversFile.set(layout.projectDirectory.file("sbob-waivers.yaml"))
    assertVendor.set(true)
    // embedSpringAotProperty defaults to true (writes BOOT-INF/classes/spring.properties
    // into the sealed archive only, leaving build/resources/main untouched).
    // strictLibraryClassLoading defaults to false.
}
```

Run the AOT build and seal the Fat JAR:

```bash
./gradlew processAot bootJar sealSbob
```

`sealSbob` writes `build/libs/app-sbob-sealed.jar` containing the closed set of six
required `META-INF/sbob/*` files (`sbob.base.yaml`, `sbob-jvm.yaml`,
`sbob-classes.allow`, `sbob-proxies.allow`, `sbob-loader.sha256`, `sbob-seal.yaml`)
plus archive-only `BOOT-INF/classes/spring.properties` with `spring.aot.enabled=true`.
`generateSbob` writes the same unpacked artifacts into `build/generated/sbob/`.

If an AOT-processed Spring Boot app is built without `-javaagent` active at AOT
processing time, `SbobAgentApplicationContextInitializer` (registered via
`META-INF/spring.factories` in `:sbob:spring-boot`) activates the Stage K1 runtime
context, `SbobStageK1RatchetListener`, and `SbobEnclaveDispatcher` automatically
whenever the `-javaagent` is present at launch.

### Standalone Offline Plugin Verification

The repository ships a standalone Gradle consumer fixture at
`tests/consumers/sbob-plugin` verified offline by:

```bash
./gradlew :sbob:gradle-plugin:functionalTest --configuration-cache --console=plain
```

## Runtime Layouts and Launch Commands

Both supported JVM layouts are verified by `SealVerifier` before `main()` runs and
reject active HotSpot AOT Cache / AppCDS flags (`-XX:AOTCache*`, `-XX:AOTMode!=off`,
`-XX:SharedArchiveFile*`, `-Xshare:on`) with `Exit Code 22`.

### `FAT_JAR` (Default)

Place `sbob-agent.jar` outside the application root and launch with `-javaagent`:

```bash
java -javaagent:/opt/sbob/sbob-agent.jar \
  -jar /app/orders-service-sealed.jar
```

### `EXTRACTED_LAUNCHER` (Layered / Container Extraction)

Extract the sealed archive with Spring Boot's tools mode and mount the destination
directory **read-only (`ST_RDONLY`)**:

```bash
java -Djarmode=tools -jar /app/orders-service-sealed.jar \
  extract --launcher --destination /app/extracted

java -javaagent:/opt/sbob/sbob-agent.jar \
  -cp /app/extracted \
  org.springframework.boot.loader.launch.JarLauncher
```

At startup, `ArchiveLayoutDetector` enforces:

- A read-only mount (`statfs(2)` `ST_RDONLY`); writable directories fail closed with
  **`Exit Code 21`**.
- No symlinks anywhere under the extracted root (`NOFOLLOW_LINKS`, `Exit Code 21`).
- Launcher layout (`BOOT-INF/` and `org/springframework/boot/loader/`); thin extracts
  or multi-entry classpaths fail closed with **`Exit Code 23`**.

The canonical digest (`canonicalContentSha256`) matches identically between `FAT_JAR`
and `EXTRACTED_LAUNCHER`.

## Native Driver Waivers (`JNI_NATIVE_SUMMARY`)

When a dependency contains `ACC_NATIVE` methods (for example a binary JDBC driver),
static analysis fails closed with `Exit Code 15` unless covered by a bounded
`JNI_NATIVE_SUMMARY` waiver in `sbob-waivers.yaml`.

Use `allowedTargets` to admit native `FindClass` upcall targets into Pass A static
closure without widening reflection rules globally:

```yaml
schemaVersion: "0.4.0"
waivers:
  - id: "SQLITE-JDBC-JNI-01"
    caller: "org/sqlite/core/NativeDB#*"
    escapeKind: "JNI_NATIVE_SUMMARY"
    allowedTargets:
      - "org/sqlite/BusyHandler"
      - "org/sqlite/Collation"
      - "org/sqlite/Function"
      - "org/sqlite/Function$Aggregate"
      - "org/sqlite/Function$Window"
      - "org/sqlite/ProgressHandler"
      - "org/sqlite/core/DB$ProgressObserver"
    declaredEffects:
      - "JVM_EFFECT_FS_READ"
      - "JVM_EFFECT_FS_WRITE_MUTATE"
      - "JVM_EFFECT_NATIVE_LIB_LOAD"
    steadyStateEffects:
      - "JVM_EFFECT_FS_READ"
      - "JVM_EFFECT_FS_WRITE_MUTATE"
    justification: "Bundled SQLite 3.55.0.0 JNI driver (NativeDB methods)"
    expiresOnUtc: "2028-12-31"
    phase0PreInitClass: "org/sqlite/SQLiteJDBCLoader"
```

Wildcard callers (`owner#*` or `pkg/sub/**`) are permitted only for
`JNI_NATIVE_SUMMARY` and require a non-blank `justification`. Expired waivers fail
closed with `Exit Code 19` against `referenceDateUtc` (or `SOURCE_DATE_EPOCH`).

## Scoped Enclaves (`@SbobScope` and Explicit Dispatch)

`@SbobScope` carries `@Retention(RetentionPolicy.CLASS)`. It is **build-time metadata
only**: it instructs static analysis to slice the annotated method's bean-scoped
subgraph into `scopedEntrypoints` inside `sbob-jvm.yaml`. There is **no** Spring AOP
auto-interception at runtime.

Inject `SbobEnclaveDispatcher` (or construct `SbobEnclaveRunner` outside Spring) and
dispatch explicitly using the declared entrypoint ID:

```java
@RestController
class OrdersController {
    private final SbobEnclaveDispatcher dispatcher;

    OrdersController(SbobEnclaveDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    @SbobScope(id = "orders.summarize", allowedEffects = {})
    public String summarize(String raw) {
        return dispatcher.execute("orders.summarize", () -> raw.trim().toUpperCase(Locale.ROOT));
    }
}
```

`SbobEnclaveDispatcher.execute(entrypointId, action)` verifies that Stage K1 has
completed, resolves the precompiled thread-local policy for `entrypointId` (failing
closed if undeclared), and executes the callable on an isolated ephemeral platform
thread via `ContainedThreadEnclaveExecutor`.

### Why Spring AOP Auto-Interception Is Not Used

1. **Zero ABI break:** `@SbobScope` remains `@Retention(RetentionPolicy.CLASS)`, so
   compiled artifacts carry no runtime reflection requirement for the annotation.
2. **No proxy-synthesis coupling:** Spring Boot AOT avoids generating extra CGLIB
   subclass proxies that expand bytecode/reflection surfaces.
3. **No silent self-invocation bypasses:** Calling a method via `this.method()` cannot
   accidentally skip an enclave boundary; every confined invocation is explicit at
   the call site.

## Deferred Items

The following items are documented for future waves (see
[ROADMAP.md](../plans/ROADMAP.md)):

- **Cryptographic Sigstore verification:** Structural binding for detached
  `META-INF/sbob/sbob-seal.yaml.sigstore.json` is reserved in `SbobSealManifest`, but
  live Fulcio/Rekor certificate-chain and signature verification is deferred.
- **Offline Reachability Metadata Repository (`--metadata-repo`):** Bundling or
  pointing offline builds at a local GraalVM Reachability Metadata mirror is deferred.
- **Per-task `io_uring` restriction (`IORING_REGISTER_RESTRICTIONS`):** Deferred until
  Linux 7.0+ CI runners are available for live verification.
- **Additional Spring stack fixtures:** Spring Data JPA, Spring Security, and WebFlux
  live AOT fixtures follow once Jackson 3 DTOs, `ProblemDetail`, `EXTRACTED_LAUNCHER`,
  and JDBC coverage stabilize.
