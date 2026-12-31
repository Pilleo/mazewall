# SBoB for Spring Boot 4 AOT

This guide covers building, sealing, launching, and verifying **Spring Boot 4.2+ AOT**
applications with mazewall's static SBoB pipeline (`dev.mazewall.sbob`, `:sbob:agent`,
and `:sbob:spring-boot`) on **JDK 25+** and **Linux `x86_64`**.

For full design details, exit codes, and threat-model invariants, see
[proposal-sbob-static-generator.md](../architecture/proposal-sbob-static-generator.md),
[ADR-001 (Landlock Before Seccomp)](../decisions/ADR-001-landlock-before-seccomp.md), and
[ADR-007 (Library Capability Summaries Over Bytecode Heuristics)](../decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md).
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

Apply `org.springframework.boot` and `dev.mazewall.sbob` in your Spring Boot 4.2+
application build. When both plugins are applied, `dev.mazewall.sbob` auto-wires
`bootJar`'s archive output into `sbob.inputJar`:

```kotlin
plugins {
    java
    id("org.springframework.boot") version "4.2.0"
    id("dev.mazewall.sbob") version mazewallVersion
}

dependencies {
    implementation("dev.mazewall:sbob-annotations:$mazewallVersion")
    implementation("dev.mazewall:sbob-spring-boot:$mazewallVersion")
}

sbob {
    profileName.set("orders-service")
    containerJarPath.set("/app/orders-service.jar")
    waiversFile.set(layout.projectDirectory.file("sbob-waivers.yaml"))
    // Optional: offline GraalVM Reachability Metadata Repository mirror or flat overlay directory.
    // metadataRepos.from(layout.projectDirectory.dir("graalvm-reachability-metadata"))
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

### Offline Reachability Metadata Repository (`--metadata-repo` / `sbob.metadataRepos`)

Point offline builds at one or more local GraalVM Reachability Metadata Repository
mirrors (`metadata/index.json` or unpacked release `index.json`) or flat overlay
directories via `--metadata-repo <dir>` in `:sbob:cli` or `sbob.metadataRepos` in the
Gradle plugin (available on `generateSbob`, `sealSbob`, and `generateGraalvmSbob`).

- **Catalog resolution:** Matches `META-INF/maven/.../pom.properties` coordinates first,
  then falls back to corroborated Gradle-built JAR basenames (`<artifactId>-<version>.jar`
  verified against `Automatic-Module-Name`, `Bundle-SymbolicName`, or library package
  prefixes) so libraries that omit `pom.properties` (such as Hibernate ORM 7+ and H2)
  resolve through `tested-versions`, `default-for`, and `latest` entries along with
  transitive `requires` closure.
- **Flat overlays:** Directories without an `index.json` are walked recursively for
  `reachability-metadata.json`, `reflect-config.json`, `jni-config.json`, and
  `proxy-config.json`.
- **Fail-closed containment:** Missing paths, non-directories, invalid JSON, malformed
  `default-for` regexes, and symlinks or paths escaping the repository root fail closed
  with **`Exit Code 10`**.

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

### Published Agent Bundle Coordinates

GitHub Packages and preview builds publish all `:sbob:*` modules using `sbob-*`
coordinates (preserving `:sbob:schema` as `schema`), including:

- Standalone `-javaagent` bundle: `dev.mazewall:sbob-agent:<version>:agent` (`agent` classifier JAR)
- Gradle plugin marker: `dev.mazewall.sbob` (`dev.mazewall.sbob:dev.mazewall.sbob.gradle.plugin`)
- Spring Boot integration: `dev.mazewall:sbob-spring-boot:<version>` and `dev.mazewall:sbob-annotations:<version>`
- CLI generator & sealer: `dev.mazewall:sbob-cli:<version>`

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

## Verified Spring Boot 4.2 AOT Stacks & Hibernate ORM 7+ Setup

The live kernel-confined integration suites (`SbobRealSpringBootJdbcIntegrationTest`
`SbobRealSpringBootSecurityIntegrationTest`, `SbobRealSpringBootWebFluxIntegrationTest`, and `SbobRealSpringBootJpaIntegrationTest`) verify these real Spring Boot 4.2 AOT
stacks under `-javaagent` Stage K0 and Spring Stage K1 lockdown:

- **Spring Web + JDBC (`sqlite-jdbc`)** — both `FAT_JAR` and `EXTRACTED_LAUNCHER`,
  covering HikariCP, Jackson 3 DTO records, `application/problem+json` `ProblemDetail`,
  enclave dispatch, `/probe/exec`, and `/probe/poison`.
- **Spring Security 7.2** — `@EnableMethodSecurity`, `@PreAuthorize`, HTTP Basic auth
  (`401` / `403` / `200`), BCrypt, and `sqlite-jdbc`.
- **Spring WebFlux + Reactor Netty 4.2** — Epoll native transport without Tomcat
  under Stage K0/K1 enforcement, denying `JVM_EFFECT_PROCESS_EXEC` at the ceiling
  (live `/probe/exec` blocked), dropping `JVM_EFFECT_NET_BIND_LISTEN` and
  `JVM_EFFECT_NATIVE_LIB_LOAD` in steady state via coordinate-matched Netty capability
  summaries, verifying `@SbobScope` enclave isolation and poison-class blocking, and
  preserving safe `.so` basenames per digest for Netty's `dladdr` check.
- **Spring Data JPA + Hibernate ORM 7.4 + H2** — closed-world `NoOpBytecodeProvider`
  (no runtime ByteBuddy `defineClass` proxies) plus offline metadata catalog resolution.

### Library Capability Summaries

Built-in, offline-repository (`capability-summary.json`), and user-defined coordinate
summaries cap what well-known library families (parsers, logging, reactive core, Netty,
Tomcat, HTTP clients, JDBC drivers, HikariCP, Security, Data, Hibernate ORM) can emit
at startup and after Stage K1 without skipping Pass A bytecode closure or capping
application callbacks / explicit waivers. Applied summaries and capped effects are
recorded deterministically under `audit.appliedLibrarySummaries` in `sbob-jvm.yaml`.
For the design rationale — including why custom Wave 6 WebFlux/Pass B bytecode heuristics
were dropped in favor of coordinate-matched summaries — see
[ADR-007](../decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md).

- **Gradle DSL:**
  ```kotlin
  sbob {
      libraryCapabilities {
          useBuiltinCatalog.set(true)
          // policyFile.set(layout.projectDirectory.file("sbob-library-capabilities.yaml"))
          allow("ch.qos.logback:*", dev.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
          // allowStartupOnly("com.example:lib", dev.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
          // disable("com.example:raw-lib")
      }
  }
  ```
- **CLI flags:** `--library-capabilities <file>` and `--no-builtin-library-summaries`
  (plus `capability-summary.json` files inside `--metadata-repo` catalogs or flat overlays).

### Explainability & Troubleshooting (`sbob explain` / `explainSbob`)

When a sealed build succeeds with an unexpected effect (for example, an unsummarized
third-party JAR retaining `JVM_EFFECT_PROCESS_EXEC` or blocking a steady-state drop), run
`explain` to inspect per-effect witness chains, matched summaries, and copy-pasteable
`sbob.libraryCapabilities` / `capability-summary.json` suggestions:

```bash
./gradlew explainSbob
# report written to build/reports/sbob/explain.txt

sbob explain --jar build/libs/app.jar --format json --output build/reports/sbob/explain.json --max-witnesses 5
```

Both commands reuse the exact same offline static pipeline (`SbobGenerator.explain`),
attribute each witness to `application` or `jar:<name>`, and list unsummarized library
JARs emitting startup or steady-state effects alongside their suggested `groupId:artifactId`.

### Staging Observe Mode (`kernelMode=observe`)

For staging soak runs before turning on strict `kernelMode=enforce`, `-javaagent` supports
an **explicitly opt-in, non-enforcing** observe mode that logs and deduplicates missing
classes, unauthorized proxy tuples, hidden-class violations, and denied native library
loads in a single run instead of poisoning or throwing on the first gap:

```bash
java -javaagent:/opt/sbob/sbob-agent.jar=kernelMode=observe,observeReport=/tmp/sbob-observe.json \
  -jar /app/orders-service-sealed.jar
```

> **Staging only — never use in production:** `kernelMode=observe` disables kernel
> Seccomp/Landlock enforcement, bytecode poisoning, and native-library load rejection,
> printing a prominent `[SBOB-AGENT OBSERVE]` warning at startup. It does **not** weaken
> default `kernelMode=enforce` or `kernelMode=dry-run` behavior. Supplying `observeReport`
> outside `kernelMode=observe` fails closed with `Exit Code 10`.

On clean JVM shutdown, `observeReport` writes deterministic JSON containing deduplicated
`missingClasses`, `missingProxyTuples`, `unauthorizedHiddenClasses`,
`otherBytecodeViolations`, `deniedNativeLibraries`, and `suggestedReachabilityMetadata`
ready to fold into an offline `--metadata-repo` / `reachability-metadata.json` file.

### Hibernate ORM 7+ Closed-World Configuration

Because Hibernate's default ByteBuddy provider emits runtime proxy classes via
`defineClass`, configure `BytecodeProviderImpl` (no-op) via both:

1. A `META-INF/services/org.hibernate.service.spi.ServiceContributor` entry registering
   `new org.hibernate.bytecode.internal.none.BytecodeProviderImpl()` for
   `BytecodeProvider.class` on `StandardServiceRegistryBuilder`.
2. A `@Bean HibernatePropertiesCustomizer` setting
   `BytecodeSettings.BYTECODE_PROVIDER_INSTANCE` to `new BytecodeProviderImpl()`.

Then pass an offline GraalVM Reachability Metadata Repository (`--metadata-repo` /
`sbob.metadataRepos`) declaring `"allPublicConstructors": true` for Hibernate's
reflectively instantiated persisters (`SingleTableEntityPersister`,
`JoinedSubclassEntityPersister`, `UnionSubclassEntityPersister`,
`BasicCollectionPersister`, `OneToManyPersister`).

## Deferred Items

The following items are documented for future waves (see
[ROADMAP.md](../plans/ROADMAP.md)):

- **Runtime syscall narrowing inside the static ceiling:** Staging `kernelMode=observe`
  collects missing classes, proxies, hidden-class violations, and native-library loads;
  automated runtime syscall-set narrowing inside the static capability ceiling remains deferred.
- **Cryptographic Sigstore verification:** Structural binding for detached
  `META-INF/sbob/sbob-seal.yaml.sigstore.json` is reserved in `SbobSealManifest`, but
  live Fulcio/Rekor certificate-chain and signature verification is deferred.
- **Per-task `io_uring` restriction (`IORING_REGISTER_RESTRICTIONS`):** Deferred until
  Linux 7.0+ CI runners are available for live verification.
