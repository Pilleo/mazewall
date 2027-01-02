---
status: proposal
owner_packages: ["dev.mazewall.sbob.schema", "dev.mazewall.sbob.core", "dev.mazewall.sbob.agent", "dev.mazewall.enforcer.api", "dev.mazewall.spring"]
last_verified: 2026-12-25
---

# SBoB Static Generator — Architecture & Implementation Specification

* **Document ID:** `docs/architecture/proposal-sbob-static-generator.md`
* **Specification Version:** `1.7.0` (Universal JVM Core + App X-Ray + Library SBoBs + `CLASSPATH_DIR` + `:sbob:adapters`; Reconciled with Mazewall & SBoB `0.4.0`)
* **Target SBoB Standard:** `k8sstormcenter/sbob-spec` **v0.4.0** (`apiVersion: profiles.sbob/v1beta1`, `kind: RuntimeProfile`, Document Producer conformance class, pinned to `sbob-spec@725ca01` & `sbob-go@eadb9fc`)
* **Components:** `:sbob:annotations` (`sbob-annotations`), `:sbob:schema` (`schema`), `:sbob:core` (`sbob-core`), `:sbob:graalvm-feature` (`sbob-graalvm-feature`), `:sbob:runtime` (`sbob-runtime`), `:sbob:agent` (`sbob-agent`), `:sbob:spring-boot` (`sbob-spring-boot` — ships `SpringBootAotFrameworkAdapter`), `:sbob:adapters` (`sbob-adapters` — ships `QuarkusFastJarFrameworkAdapter` & `MicronautAotFrameworkAdapter`), `:sbob:cli` (`sbob-cli`), `:sbob:gradle-plugin` (`sbob-gradle-plugin`) (plus shared confinement primitives in `:enforcer` and `:platform`)
* **Supported Deployment Layouts:** Plain/shaded/Multi-Release and nested-launcher `FAT_JAR` (`java -jar`), `EXTRACTED_LAUNCHER` (`jarmode=tools extract [--layers] --launcher` / Paketo `JarLauncher`), `CLASSPATH_DIR` (Gradle `installDist`, Jib `/app/{classes,resources,libs}`, Quarkus `quarkus-app/` multi-entry/wildcard classpath sharing a sealed `appRoot`), and `GRAALVM_NATIVE` (`NATIVE_BINARY`, see [proposal-sbob-graalvm-native.md](proposal-sbob-graalvm-native.md))
* **Sealed Output Set (`META-INF/sbob/`):**
  1. `sbob.base.yaml` — Standard SBoB v0.4.0 vendor `base` fragment
  2. `sbob-jvm.yaml` — Companion JVM & Mazewall behavioral enforcement contract (`schemaVersion: "1.7.0"`, with `environmentContract` and runtime completeness invariants)
  3. `sbob-classes.allow` — Sorted UTF-8 internal class-name allowlist (`C_AOT`)
  4. `sbob-proxies.allow` — Sorted UTF-8 allowed JDK dynamic proxy interface tuples
  5. `sbob-loader.sha256` — Sorted SHA-256 manifest of nested launcher bytecode (empty for plain/shaded JARs and `CLASSPATH_DIR` distributions)
  6. `sbob-seal.yaml` — Companion JAR integrity & digest manifest for detached signing (alongside optional SBoB v0.4.0 Chapter 5 `bundle-manifest.json` `{root, leaves[]}`)
  7. `sbob-seal.yaml.sigstore.json` *(optional post-signing attachment)* — Detached Sigstore/Cosign signature bundle
  8. `sbob-library.yaml` *(standalone library JARs only)* — Exported-API capability manifest produced by `generate-library` / `seal-library` and automatically consumed by `LibraryCapabilityResolver`
* **Design Posture:** **Fail-Closed ("No Contract, No SBoB")** — non-compliant archives, unsupported JVM caches, flags, or packaging layouts, insufficient kernel synchronization primitives, unmodeled native methods, tampered metadata, or unwaived dynamic escape hatches abort with disjoint non-zero exit codes (`10`–`25`).

---

## 1. System Boundary & Core Responsibilities

`:sbob:core` is an offline, deterministic, cross-platform, **framework-agnostic** static analysis engine with zero runtime Linux kernel, FFM, or framework dependencies. Plain, shaded, Multi-Release, and nested-launcher JVM JARs analyze, seal, and enforce on `APP_CLASSLOADER` out of the box using only `META-INF/MANIFEST.MF` (`Main-Class`), `META-INF/services/*`, standard `logback.xml`/`log4j2.xml`, and universal `:sbob:annotations` (`@SbobScope`, `@SbobReflectiveCaller`). Framework-specific contracts, entrypoints, annotations, logging descriptors, and pre-seal property injection are plugged in via the `ServiceLoader`-discovered **`SbobFrameworkAdapter`** SPI (`--adapter-jar` in `:sbob:cli`, `sbobAdapter` configuration and lazy `runtimeClasspath` auto-discovery in `:sbob:gradle-plugin`), starting with `SpringBootAotFrameworkAdapter` in `:sbob:spring-boot`. Given a JVM archive or exploded classpath ([ExplodedAotUniverse](proposal-sbob-graalvm-native.md)) and a target JDK runtime image, it computes a static over-approximation of five behavioral surfaces:

1. **Reachable Class Universe (`C_AOT`):** Application and third-party internal class names reachable from the entrypoint (`Main-Class` or `SbobFrameworkAdapter` contribution), `META-INF/services/*`, static logging configurations, and declared reachability metadata (Virtual Dead Code Elimination).
2. **Process-Wide & Steady-State Effect Ceilings (`JVM_EFFECT_*`):** Which OS-facing JDK and modeled JNI effect domains are reachable across the full process (`Pass A`), which remain reachable in steady state after startup (`Pass B` — defaulting to `Pass A` roots + `@SbobScope` when no adapter supplies separate steady-state roots), which are unreachable from startup (`absentAndDenied`, enforced at Stage K0), and which drop at the steady-state ratchet (`steadyStatePostStartupDrop`, enforced at Stage K1).
3. **Standard SBoB v0.4.0 `RuntimeProfile` Fragment (`sbob.base.yaml`):** Workload-level container assertions (`architectures`, `capabilities`, `execs`, `opens`, `egress`, `endpoints`, and `spec.subtract`) conforming to `k8sstormcenter/sbob-spec` v0.4.0 (`spec/sbob-v0.4.0.md`) and validated directly against `k8sstormcenter/sbob-go`.
4. **Scoped Entrypoint Subgraphs (`scopedEntrypoints`):** Per-handler effect ceilings (covering universal `@SbobScope` enclaves plus adapter-contributed `AI_TOOL`, `WEB_ENDPOINT`, and `MESSAGE_LISTENER` triggers) computed via Bean-Scoped Local Rapid Type Analysis (`T_alloc_scope`).
5. **Minimal JDK Module Closure (`appJdkModules` & `jlinkModules`):** Bytecode-referenced `java.*` / `jdk.*` modules plus required `ServiceLoader` provider modules to produce a stripped `jlink` runtime omitting unused gadget modules (`java.naming`, `java.rmi`, `java.scripting`, `jdk.attach`, `java.management.rmi`, `jdk.management.agent`).

**Explicit Out-of-Scope Boundary:** HotSpot-internal background syscalls—including GC virtual-memory mappings (such as Generational ZGC `memfd_create` / `fallocate` / `ftruncate`), C1/C2 JIT code-cache `mprotect`, safepoint `futex` traffic, NUMA memory policies (`get_mempolicy`, `set_mempolicy`, `mbind`), HugePages (`madvise(MADV_HUGEPAGE)`, `mmap(MAP_HUGETLB)`), `rseq`, and CET `arch_prctl`—are intentionally excluded from JAR bytecode analysis and permitted by the downstream runtime enforcer's base JVM floor profile.

---

## 2. Target Project & Deployment Requirements ("No Contract, No SBoB")

### 2.1 Mandatory Platform, Packaging & JVM Matrix

The table below defines the v1.5.4 baseline contract grounded in Mazewall's Java 25 / Gradle 9.9.4 / Kotlin 2.4.21 / Spring Boot 4.2.0 baseline; configurable version bounds (such as `--max-classfile-major`) can be adjusted via CLI flags as newer JDK releases ship.

| Requirement | Mandatory Baseline | Technical Justification |
| --- | --- | --- |
| **Generator Runtime JDK** | **Java 25 LTS** (`25.0.5+`) or newer | Uses `java.lang.classfile` (JEP 484) in `java.base` to parse classfiles up to major `69` without external ASM lag. |
| **App Bytecode (`BOOT-INF/classes/`)** | **Java 21 LTS – Java 25 LTS** (Classfile major `65`–`69`) | Matches enterprise LTS baselines while supporting modern `invokedynamic` records and FFM descriptors. |
| **Library Bytecode (`BOOT-INF/lib/*.jar`)** | **Up to Java 25 LTS** (Classfile major `45`–`69`) | Permits Java 8 (`52`) and Java 11 (`55`) transitive dependencies (`kotlin-stdlib`, JDBC drivers, SLF4J, Netty) while rejecting unsupported newer bytecode. |
| **Spring Boot Version** | **Spring Boot 4.0.0+** (`4.2.x` recommended) | Standardizes on unified `reachability-metadata.json`, Jackson 3 defaults, Servlet 6.1 (`Tomcat` / `Jetty`), and Spring Data AOT repositories. |
| **Spring AOT Bytecode** | **`processAot` packaged + `spring.aot.enabled=true`** | Replaces runtime `@ComponentScan` and `@ConditionalOn*` reflection with `{Start-Class}__ApplicationContextInitializer`; enabled via `-Dspring.aot.enabled=true`, `JAVA_TOOL_OPTIONS`, or archive-sealed `BOOT-INF/classes/spring.properties`. |
| **Mazewall Runtime Starter (AOT Classpath)** | **`sbob-spring-boot` present during `processAot`** | Because `spring.aot.enabled=true` skips runtime `AutoConfiguration.imports` evaluation, `sbob-spring-boot` (`SbobStageK1RatchetListener` at `Ordered.HIGHEST_PRECEDENCE`, `SbobEnclaveDispatcher`, and `SbobRuntimeContext`) should sit on `compileClasspath` / `runtimeClasspath` during `processAot` so Spring generates its `*__BeanDefinitions` and `:sbob:core` captures those classes in `C_AOT` / `sbob-classes.allow`. |
| **GC & Runtime JVM Flags** | **Standard GCs & Generational ZGC supported; C++ file-writer flags restricted** | G1, Parallel, Serial, Shenandoah, and Generational ZGC (`-XX:+UseZGC`) are supported without changing the sealed SBoB. Under Write Profiles W0 and W1, C++ JVM file-writer flags (`-Xlog` file output, disk JFR, heap dumps, `-XX:ErrorFile=`, `-XX:+LogVMOutput`, `-XX:LogFile=`, `-XX:+PerfDataSaveToFile`, `-XX:+DumpPerfMapAtExit`, `-XX:AllocateHeapAt=`) are rejected (`Exit Code 25`) unless a Profile W2 writable directory is configured. |
| **HotSpot Leyden AOT Cache / AppCDS** | **Active cache/CDS flags forbidden** (`-XX:AOTMode=off` and `-Xshare:off` allowed) | Under JEP 483/514/515, HotSpot AOT caches pre-link classes prior to `ClassFileLoadHook` and conflict with `AddToBootstrapClassLoaderSearch`. Active flags abort `premain` (`Exit Code 22`). |
| **Supported Packaging Layouts** | **`FAT_JAR` or `EXTRACTED_LAUNCHER` (`JarLauncher` / `WarLauncher`), or `NATIVE_BINARY`** | Preserves `BOOT-INF/` (including directory entries such as `BOOT-INF/classes/` needed by `JarUrlClassLoader`) and `AppClassLoader` vs. `LaunchedClassLoader` isolation on HotSpot. `PropertiesLauncher` (`Exit Code 17`) and thin extractions without `--launcher` (`Exit Code 23`) are rejected. `EXTRACTED_LAUNCHER` requires a read-only mount (`ST_RDONLY`, `Exit Code 21`) and no post-seal buildpack symlinks (Paketo requires `BP_SPRING_CLOUD_BINDINGS_DISABLED=true` and `BP_JVM_CDS_ENABLED=false`). |
| **Dynamic Escape Policy** | **Option 2A strict app / bounded library default** | Unwaived application escapes, unmodeled non-JDK `ACC_NATIVE`, unsafe Jackson default typing, and unwaived `Linker.downcallHandle` abort generation (`Exit Code 14`/`15`). Under default `strictLibraryClassLoading = false`, unwaived third-party library `Class.forName`/`defineClass` sites are bounded into `audit.boundedLibraryEscapes` and gated at runtime by `sbob-classes.allow`. |

### 2.2 Required Target Gradle Configuration (`build.gradle.kts`)

When `org.springframework.boot` is applied, `dev.mazewall.sbob` auto-wires `sbob.inputJar` from `bootJar.archiveFile`. When a Dockerfile renames the artifact (for example `COPY build/libs/*.jar /app/app.jar`) or extracts layers with `--launcher`, set `containerJarPath` and `packagingLayout` explicitly. `embedSpringAotProperty` injects `BOOT-INF/classes/spring.properties` **only** inside the sealed output JAR (leaving `build/resources/main` untouched so `processAot` and `test` tasks run normally):

```kotlin
plugins {
    java // or kotlin("jvm") + kotlin("plugin.spring") version "2.4.+"
    id("org.springframework.boot") version "4.2.0"
    id("org.springframework.boot.aot") version "4.2.0"
    id("dev.mazewall.sbob") version "0.1.0"
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

dependencies {
    // Provides SbobStageK1RatchetListener, SbobEnclaveDispatcher, and SbobRuntimeContext
    implementation("dev.mazewall:sbob-spring-boot:0.1.0")
}

sbob {
    // Set to exact container path when Dockerfile renames the JAR (e.g., "/app/app.jar")
    containerJarPath.set("/app/app.jar")
    // FAT_JAR (default: java -jar) | EXTRACTED_LAUNCHER (jarmode=tools extract --layers --launcher / Paketo)
    packagingLayout.set(dev.mazewall.sbob.gradle.PackagingLayout.FAT_JAR)
    // Injects BOOT-INF/classes/spring.properties (spring.aot.enabled=true) into sealed archive only
    embedSpringAotProperty.set(true)
    // Optional: set true to fail build on unwaived third-party library Class.forName / defineClass
    strictLibraryClassLoading.set(false)
}
```

### 2.3 Required Target Maven Configuration (`pom.xml`) *(Deferred Plugin Follow-Up)*

Maven projects can invoke `:sbob:cli` (`sbob seal-jar`) directly after `spring-boot:repackage` during `package`. First-class `sbob-maven-plugin` Mojo packaging is deferred until `:sbob:gradle-plugin` and `:sbob:cli` pass the full acceptance suite.

### 2.4 Caller-to-Target Reflection & Escape Binding (`@SbobReflectiveCaller` & `sbob-waivers.yaml`)

1. **Application Code (`@SbobReflectiveCaller`):** Standard `Constructor#newInstance` and `Method#invoke` calls on already-resolved `Class` objects are bounded by `C_AOT` and `reachability-metadata.json`. When application code resolves a class by runtime string variable (`Class.forName(pluginClass)`), the caller method must carry `@SbobReflectiveCaller` (`:sbob:annotations`, `RetentionPolicy.CLASS`) alongside `RuntimeHintsRegistrar`:

```java
package dev.mazewall.sbob.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Retention(RetentionPolicy.CLASS)
@Target({ElementType.METHOD, ElementType.CONSTRUCTOR})
public @interface SbobReflectiveCaller {
    Class<?>[] allowedTargets();
    String reason() default "";
}
```

2. **Third-Party Escape & JNI Waivers (`sbob-waivers.yaml`):** Passed as an external build-time file (`--waivers sbob-waivers.yaml`) or packaged under `BOOT-INF/classes/META-INF/sbob-waivers.yaml` (covered by `canonicalContentSha256`). Raw waiver files are forbidden inside `META-INF/sbob/**`; applied waivers are copied with SHA-256 digests into signed `sbob-jvm.yaml` (`audit.appliedWaivers`). All class identifiers use JVM internal slash notation:

```yaml
schemaVersion: "1.5.4"
waivers:
  - id: "WAIVER-PLUGIN-001"
    caller: "com/acme/orders/plugin/PluginLoader#load(Ljava/lang/String;)Lcom/acme/orders/plugin/Plugin;"
    escapeKind: "DYNAMIC_CLASS_FOR_NAME" # DYNAMIC_CLASS_FOR_NAME | JNI_NATIVE_SUMMARY | FFI_DOWNCALL
    allowedTargets:
      - "com/acme/orders/plugin/StripePlugin"
      - "com/acme/orders/plugin/AdyenPlugin"
    declaredEffects:
      - "JVM_EFFECT_NET_CONNECT_TCP"
    justification: "Payment provider selected by tenant config; bounded to two compiled implementations."
    approvedBy: "appsec@acme.com"
    expiresOn: "2027-06-30"
```

3. **Binary / JDBC Driver JNI Waivers (`JNI_NATIVE_SUMMARY`):** Netty 4.2 Epoll, Netty 4.2 `io_uring`, and embedded Tomcat 11 (`org/apache/tomcat/jni/`, optional `tcnative` OpenSSL wrapper) ship as built-in `JniLibraryCatalog` models. Every other bundled native driver (`sqlite-jdbc`, DuckDB, RocksDB, `zstd-jni`, vendor JDBC drivers) is admitted through an explicit waiver. `JNI_NATIVE_SUMMARY` waivers accept three `caller` forms; all other escape kinds accept exact signatures only:
   * **Exact** `owner#name(desc)ret` — one native method.
   * **Class-wide** `owner#*` — every native method declared by `owner` (package-qualified, no `*` or `#` in `owner`).
   * **Package prefix** `pkg/sub/**` — every native method whose owner starts with `pkg/sub/` (at least two non-blank package segments; `org/duck/**` does not cover `org/duckdb/`).
   * Wildcard waivers require a non-blank `justification`; violations fail with `ERR_INVALID_CONFIGURATION`. When several waivers match, an exact caller wins, then the longest pattern.
   * Optional `steadyStateEffects` (a subset of `declaredEffects`) splits phases: Pass A uses `declaredEffects`, Pass B uses `steadyStateEffects`, so startup-only effects (for example `.so` unpack writes and `NATIVE_LIB_LOAD`) land in `steadyStatePostStartupDrop`. An empty list drops every declared effect after startup; omitting the key keeps `declaredEffects` in both phases.
   * Optional `phase0PreInitClass` adds the named loader class to `classUniverse.phase0PreInitClasses` when the waiver covers a reachable native method; optional `allowedTargets` instantiates and enqueues JNI `FindClass` upcall target classes into Pass A when the waiver covers a reachable native method.
   * `audit.appliedWaivers[].sha256` is the SHA-256 of the entry's canonical YAML encoding; wildcard waivers additionally record the sorted `coveredMethods` they resolved.

```yaml
  - id: "WAIVER-DUCKDB"
    caller: "org/duckdb/**"
    escapeKind: "JNI_NATIVE_SUMMARY"
    declaredEffects: ["JVM_EFFECT_FS_READ", "JVM_EFFECT_FS_WRITE_MUTATE", "JVM_EFFECT_NATIVE_LIB_LOAD"]
    steadyStateEffects: ["JVM_EFFECT_FS_READ", "JVM_EFFECT_FS_WRITE_MUTATE"]
    phase0PreInitClass: "org/duckdb/DuckDBNative"
    justification: "Embedded DuckDB; audited JNI surface limited to the data directory."
```

---

## 3. Five-Stage Static Analysis Pipeline

### 3.1 Disjoint Exit Code Registry (`10`–`25`)

Each build-time rejection or runtime `premain` / ratchet abort returns a dedicated exit code; configurable version bounds follow CLI overrides when supplied.

| Exit Code | Symbolic Name | Stage / Component | Trigger Condition |
| --- | --- | --- | --- |
| `10` | `ERR_NOT_SPRING_BOOT_FATJAR` | Stage 0 | Missing `META-INF/MANIFEST.MF`, `Start-Class`, `Spring-Boot-Classes`, or `Spring-Boot-Lib` (or invalid exploded layout root). |
| `11` | `ERR_UNSUPPORTED_SPRING_BOOT_VERSION` | Stage 0 | `Spring-Boot-Version` below `4.0.0`. |
| `12` | `ERR_AOT_NOT_GENERATED` | Stage 0 / `JarSealer` / Agent `premain` | Build: missing `{Start-Class}__ApplicationContextInitializer.class`, missing `META-INF/spring/aot.factories`, or existing `spring.properties` sets `spring.aot.enabled=false`. Runtime: effective `spring.aot.enabled` is not `"true"`. |
| `13` | `ERR_AOT_METADATA_MISSING` | Stage 0 | Zero `META-INF/native-image/**/reachability-metadata.json` files under `BOOT-INF/classes/` (or exploded AOT resource dirs). |
| `14` | `ERR_UNSOUND_DYNAMIC_ESCAPE` | Stage 4 | Unwaived variable `Class.forName`/`loadClass`, `defineClass`, `Linker.downcallHandle`, unsafe Jackson polymorphic typing, or dynamic Logback external include. |
| `15` | `ERR_UNMODELED_JNI_NATIVE_METHOD` | Stage 4/5 | Reachable non-JDK `ACC_NATIVE` method (or SubstrateVM `@CFunction`) absent from `JniLibraryCatalog` / `SvmCFunctionSinkCatalog` and `sbob-waivers.yaml`. |
| `16` | `ERR_OUTER_JAR_SIGNED` | Stage 0 | Outer Fat JAR contains `META-INF/*.SF`, `*.RSA`, `*.DSA`, or `*.EC` signature files when `--seal-jar` is requested. |
| `17` | `ERR_UNSUPPORTED_LAUNCHER` | Stage 0 | `Main-Class` is `PropertiesLauncher` or outside `org.springframework.boot.loader.launch.{JarLauncher,WarLauncher}`. |
| `18` | `ERR_AMBIGUOUS_AOT_PROFILES` | Stage 2 / Stage K1 | Build: `@Profile`-conditional beans exist under `STRICT` policy without `--compiled-profiles` (or `--allow-default-profile`). Runtime: active Spring profiles diverge from `compiledActiveProfiles` under `STRICT` policy. |
| `19` | `ERR_WAIVER_EXPIRED` | Stage 4 | Applied waiver `expiresOn` precedes `referenceDate` (`--reference-date` → `SOURCE_DATE_EPOCH` → UTC today) in `strict` mode. |
| `20` | `ERR_UNSUPPORTED_CLASSFILE_VERSION` | Stage 0/1 | Application classfile major outside `[65, 69]`, or library JAR classfile major above `69`. |
| `21` | `ERR_SBOB_INTEGRITY_VERIFICATION_FAILED` | `verify-digest` / Agent `premain` | Digest mismatch across `sbob-seal.yaml`, `sbob.base.yaml`, `sbob-jvm.yaml`, allowlists, or `canonicalContentSha256`; unexpected entry in `META-INF/sbob/**`; symlink, writable `EXTRACTED_LAUNCHER` mount, duplicate, or unnormalized entry; or invalid signature. |
| `22` | `ERR_UNSUPPORTED_JVM_AOT_OR_CDS_CACHE` | Agent `premain` | JVM launched with active Leyden AOT cache or AppCDS flags (`-XX:AOTCache*`, `-XX:AOTConfiguration*`, `-XX:AOTMode` with value other than `off`, `-XX:SharedArchiveFile*`, `-XX:ArchiveClassesAtExit*`, or `-Xshare:on`/`-Xshare:dump`). |
| `23` | `ERR_UNSUPPORTED_PACKAGING_LAYOUT` | Agent `premain` | Multi-entry `java.class.path`, thin `jarmode=tools extract` layout without `--launcher`, missing `BOOT-INF/` structure, or layout mismatch against `runtimeInvariants.allowedPackagingLayouts`. |
| `24` | `ERR_KERNEL_CAPABILITY_INSUFFICIENT` | Agent `premain` / Stage K1 | Seccomp `TSYNC` failure, kernel Landlock ABI version below required threshold under `runtimeInvariants.landlockTsyncPolicy`, missing per-task `IORING_REGISTER_RESTRICTIONS` when `JVM_EFFECT_IO_URING` is required, or `SqThread:` detected on an `io_uring` FD at Stage K1. |
| `25` | `ERR_UNSUPPORTED_JVM_RUNTIME_FLAG` | Agent `premain` / Stage K1 | (a) Under Write Profiles W0 or W1 without an operator-supplied Profile W2 Landlock writable directory, `premain` / native startup detected file-writing JVM flags in `getInputArguments()` **or** effective `HotSpotDiagnosticMXBean` values (`-Xlog` output outside `stdout`/`stderr`, `-Xloggc:`, `-XX:StartFlightRecording` / `-XX:+FlightRecorder` without explicit `disk=false` or with `filename=`/`dumponexit=true`, `-XX:FlightRecorderOptions` with `repository=`/`dumppath=`, `-XX:+HeapDumpOnOutOfMemoryError`, `-XX:+HeapDumpBeforeFullGC`, `-XX:+HeapDumpAfterFullGC`, `-XX:HeapDumpPath=`, `-XX:ErrorFile=`, `-XX:+LogVMOutput`, `-XX:+LogCompilation`, `-XX:LogFile=`, `-XX:+PerfDataSaveToFile`, `-XX:+DumpPerfMapAtExit`, or `-XX:AllocateHeapAt=`); (b) `UsePerfData` enabled without `PerfDisableSharedMem` while `requirePerfDataDisabled: true`; (c) `DisableAttachMechanism` not `true` while `JVM_EFFECT_JVM_ATTACH_JMX` is in `absentAndDenied`; or (d) a file-logging override (`LOGGING_FILE_*`, `LOGGING_CONFIG`, `-Dlogging.file.*`, `-Dlogging.config`, `SPRING_APPLICATION_JSON` logging keys, or Stage K1 `ConfigurableEnvironment` `logging.file.name` / `logging.file.path` / `logging.config`) while `forbidFileLoggingEnvOverride: true`. |

### 3.2 Stage 0 & Stage 1: Gatekeeper & Abstract `ClasspathUniverse` (`ContractValidator` → `FatJarUniverse` / `ExplodedAotUniverse`)

1. **ZIP Central Directory Hygiene (`FatJarUniverse`):** Scan raw Central Directory headers upfront; reject archives containing duplicate entry paths, backslashes (`\`), leading slashes (`/`), or relative path segments (`.` or `..`).
2. **Launcher Isolation (`sbob-loader.sha256`):** Hash every regular `.class` entry under `org/springframework/boot/loader/**` into `META-INF/sbob/sbob-loader.sha256` (sorted lexicographically). `JarLauncher` is excluded from application RTA roots so Spring Boot's own `LaunchedClassLoader#defineClass` bootstrap code does not trip Stage 4's application `defineClass` ban.
3. **Abstract `ClasspathUniverse` & Multi-Release Overlays:**
   * **`FatJarUniverse`:** Indexes `BOOT-INF/classes/` first, followed by uncompressed (`STORED`) `BOOT-INF/lib/*.jar` entries in exact `BOOT-INF/classpath.idx` order using memory-mapped slices without `/tmp` extraction. First-wins shadowing matches `LaunchedClassLoader`.
   * **`ExplodedAotUniverse` (GraalVM Path A):** Indexes compiled `main` + `aot` class/resource directories and `runtimeClasspath` dependency JARs directly after `processAot` / `compileAotJava` before `nativeCompile`. See [proposal-sbob-graalvm-native.md](proposal-sbob-graalvm-native.md).
   * For nested library JARs declaring `Multi-Release: true` and target JDK feature version `V` (taken from the indexed `--target-jdk`, e.g. `25`), each class resolves to its `META-INF/versions/{v}/` overlay with the highest `v <= V`, falling back to the base entry; overlay-only classes join the library class set. Overlays never override a class shadowed by an earlier classpath entry, `versions/*/module-info.class` is ignored, and `canonicalContentSha256` stays computed over the raw archive (unaffected by resolution). Overlays in JARs without `Multi-Release: true` are ignored, matching the JDK.
4. **Target JDK `jrt:/` Indexing & Hidden-Class Caller Discovery:**
   * Mount `jrt:/` from `--target-jdk` (via `FileSystems.newFileSystem(URI.create("jrt:/"), Map.of("java.home", targetJdkPath))`, defaulting to the running JDK 25 runtime) and index `java.*` and `jdk.*` modules.
   * Scan `jrt:/modules/java.base` for every internal class containing a constant-pool `MethodRefEntry` to `MethodHandles$Lookup#defineHiddenClass` or `defineHiddenClassWithClassData` (excluding `java/lang/invoke/MethodHandles$Lookup` itself) to populate `classUniverse.allowedJdkHiddenClassCallers` directly from the target JDK binary.
5. **Offline Metadata Repository, Factory Maps & Native Binary Inventory:**
   * Match nested JAR `META-INF/maven/*/*/pom.properties` coordinates against an optional embedded or CLI-supplied `--metadata-repo` ZIP snapshot, merging with bundled `reachability-metadata.json` or legacy `reflect-config.json` / `jni-config.json`.
   * Index `META-INF/spring/aot.factories`, `META-INF/spring.factories`, and `META-INF/services/*` mappings, and record SHA-256 digests of embedded Linux shared objects (`*.so`, versioned `*.so.N[.M…]`, and Linux-qualified `*.so_linux_<arch>` / `*.so_linux_musl_<arch>` via `NativeLibraryClassifier.isLinuxSharedLibraryName`). Non-Linux entries (`*.so_macos_*`, `*.so_windows_*`, `*.so_freebsd_*`, `*.so_linux_android_*`, `*.dylib`, `*.jnilib`, and `*.dll`) in multi-platform driver JARs can never load on the Linux target and are ignored (they do not set `nativeLibraries.startupScratchUnpack`).

### 3.3 Stage 2: Root Set, Bean Graph, Profile Policy & Static Logging Analysis

1. **Unconditional Pass A Roots:**
   * `{Start-Class}#main(String[])`, `{Start-Class}__ApplicationContextInitializer` constructor (`init`), and `{Start-Class}__ApplicationContextInitializer#initialize`.
   * Unconditional entries inside `BOOT-INF/classes/META-INF/native-image/**/reachability-metadata.json` (or exploded AOT resource dirs).
   * `AutoConfiguration.imports` is ignored (`processAot` already pruned inactive `@ConditionalOn*` branches into `*__BeanDefinitions`). `META-INF/spring.factories` and `META-INF/spring/aot.factories` are parsed via `java.util.Properties` (preserving line continuations and seeding non-AOT-processor runtime factories into `C_AOT` and Pass A instantiated types).
2. **Conditional Metadata & `ServiceLoader` Triggers:**
   * `ReachabilityMetadataParser` supports unified `reachability-metadata.json` (`typeReached` / legacy `typeReachable`) and legacy `reflect-config.json` / `jni-config.json` / `proxy-config.json`. A condition on `X` activates as soon as `X` **or any subtype of `X`** enters `C_AOT`.
   * Library-level metadata activates only when at least one class from that nested JAR enters `C_AOT`. `META-INF/services/{SPI}` providers (for example `java.sql.Driver` implementations) are Pass A root classes and are added to `T_alloc` in both passes, so interface dispatch from steady-state code (`DriverManager` → `Driver#connect`) resolves to them. Types listed in the `"jni"` array that exist in the universe are likewise seeded into both passes as JNI upcall targets; unknown types are ignored. Unconditional reflection seeds only apply to global Pass A/B runs (`PassSeeds.NONE` excludes them from isolated `ScopedEntrypoint` slices).
3. **Normative `reachability-metadata.json` → RTA State Rules:**

| Metadata Construct | Effect on `C_AOT` | Effect on `T_alloc` | Effect on `M_reach` |
| --- | --- | --- | --- |
| Unmet `"condition"` (`typeReached` / `typeReachable`) | Dormant until `X` or subtype of `X` enters `C_AOT`. | None while dormant. | None while dormant. |
| `"type": "com.acme.Foo"` (base entry) | Add `com/acme/Foo` + supertypes to `C_AOT`. | Not added from base type alone. | Enqueue static initializer (`clinit`) of `Foo` and superclasses. |
| `"allDeclaredConstructors": true`, `"allPublicConstructors": true`, `"methods"` with `init`, `"unsafeAllocated": true`, or `"serializable": true` | Add `com/acme/Foo` to `C_AOT`. | **Add `com/acme/Foo` to `T_alloc`** (activates waiting virtual call sites). | Enqueue matching constructors (`init`) into `M_reach` (omitted for `"unsafeAllocated": true` alone). |
| Explicit `"methods": [...]` entries | Add method parameter & return types to `C_AOT`. | None. | **Enqueue matching overloads (`name` + `parameterTypes`) across supertypes via `HierarchyIndex.resolveReflectiveMethods`** into `M_reach` (broad `"allDeclaredMethods"` / `"allPublicMethods"` wildcards are not expanded). |
| `"queriedMethods": [...]`, `"fields": [...]`, `"allDeclaredClasses": true` | Add referenced parameter, return, inner-class, and field types to `C_AOT`. | None. | **Excluded from `M_reach`** (descriptor inspection does not invoke method bodies). |
| `"type": {"proxy": ["I1", "I2"]}` | Add `I1`, `I2`, and synthetic `$SbobProxy$hash` to `C_AOT`; write sorted tuple to `sbob-proxies.allow`. | **Add `$SbobProxy$hash` to `T_alloc`**. | If tuple contains `SpringProxy`, wire to `JdkDynamicAopProxy#invoke`; else wire to concrete `InvocationHandler` subtypes in the declaring JAR/module (falling back to non-JDK `InvocationHandler` types in `T_alloc_global` only when zero module-local handlers exist). |

4. **`AotBeanGraphExtractor` & `ProfilePolicy`:**
   * Parse `*__BeanDefinitions` and `*__Autowiring` classes in application classes to construct `BeanTypeMap` mapping requested injection types (including `ObjectProvider` and collections) to concrete bean implementation classes.
   * Scan application classes for `@Profile` / `ProfileCondition`: if absent, set `profilePolicy: "CONFIG_ONLY"`; if present, set `profilePolicy: "STRICT"` and require `--compiled-profiles={csv}` forwarded from the build plugin (`Exit Code 18` if omitted without `--allow-default-profile`).
5. **Static `LoggingConfigAnalyzer`:**
   * Parse `logback-spring.xml`, `logback.xml`, `log4j2*.{xml,yaml,json}`, and `application*.{yml,yaml,properties}` (with XXE disabled). Register referenced appender, encoder, layout, filter, and `conversionRule` classes into `C_AOT`. Reject external file `include` directives or variable class attributes (`class="${...}"`) with `Exit Code 14`.
   * If no logging XML/YAML exists and no packaged `application*` defines `logging.file.name` or `logging.file.path`, model Spring Boot's default `ConsoleAppender`-only baseline and emit `runtimeInvariants.forbidFileLoggingEnvOverride: true`.
   * If any configuration defines a file or socket appender (`FileAppender`, `RollingFileAppender`, `RandomAccessFileAppender`, `SocketAppender`, `SyslogAppender`), add `JVM_EFFECT_FS_WRITE_MUTATE` or `JVM_EFFECT_NET_CONNECT_TCP` to Pass A and Pass B, and propagate into `ScopedEntrypoints` unless wrapped exclusively inside `AsyncAppender` / Log4j2 Async Logger.

### 3.4 Stage 3: Two-Pass RTA Call-Graph Engine (`RtaCallGraphEngine` → `CallGraphView`)

All class and method symbols are interned and indexed with memoized supertype/subtype/method-resolution caches (`HierarchyIndex`); method bodies (`CodeModel`) are decoded via `ClassFile.of().parse(bytes)`. Stage 3 produces an immutable **`CallGraphView`** shared with Stage 4 and Stage 5 (allowing GraalVM Path B's `SbobNativeImageFeature` to plug directly into Stage 4/5 via `PointsToGraphSnapshot : CallGraphView`).

1. **Instruction, Structural Closure & Edge Resolution:**
   * **JVMS §5 Structural Closure (`ClassStructureTypeExtractor` & `StaticProxyTupleExtractor`):** Adding any non-JDK class to `C_AOT` recursively allows its direct superclass, superinterfaces, nest host, field/method descriptors, `Exceptions`, generic signatures, runtime-visible annotations (`ClassLoader.defineClass` closure), and annotation `@interface` enum defaults without prematurely firing `<clinit>`. `GETSTATIC`/`PUTSTATIC`/`INVOKESTATIC`/`NEW`/method entry call `initializeClass` (JVMS §5.5), which additionally extracts constant-pool `ClassEntry`, `NameAndTypeEntry`, and `MethodTypeEntry` descriptor references for HotSpot bytecode verification (`JVMS §5.4.1`). Reachable `@interface` annotations (`[ann]` and `[ann, SynthesizedAnnotation]`) and constant `Proxy.newProxyInstance` / `Proxy.getProxyClass` interface arrays (propagated intra-procedurally and from `<clinit>` `static final Class<?>[]` constants) are closed statically into `sbob-proxies.allow`.
   * **`clinit` Rule:** First initialization of a class via `NEW`, static member access/invocation, method entry, or active metadata initializes direct superclasses and enqueues own static initializer (`clinit`).
   * **Virtual Dispatch (`INVOKEVIRTUAL` / `INVOKEINTERFACE`):** Resolves overriding implementations in subtypes intersected with `T_alloc` via indexed ancestor lookups and registers a `VirtualWaitlist` listener for subtypes entering `T_alloc` later.
   * **`INVOKEDYNAMIC`:** For `LambdaMetafactory`, `StringConcatFactory`, and `SwitchBootstraps`, adds the caller internal name to `hiddenClassLambdaHosts`; `LambdaMetafactory` wires direct call edges to bootstrap target `MethodHandle` `[1]` and traces `MethodType`/`ClassDesc` descriptors. Callable `DirectMethodHandleDesc` targets (both `LambdaMetafactory` method references and `ldc` `CONSTANT_MethodHandle` constants) are classified against `SinkCatalog` (conservatively `{FS_READ, FS_WRITE_MUTATE}` for `OPEN_OPTIONS` / `RAF_MODE`) and Stage 4 escape rules.
   * **Constant-String Lookup Folding:** Track bounded stack constants flowing into 1-arg and 3-arg `Class.forName` and `org/springframework/util/ClassUtils#{forName,resolveClassName,isPresent}` (alongside `AotFactoriesLoader`/`SpringFactoriesLoader`). Constant strings resolve statically (`isPresent` on absent classes evaluates safely to `false`); non-constant callers are recorded for Stage 4 (while Mazewall TCB & build-time AOT processor methods are isolated from app escape scanning).
   * **Synthetic Type-Coupled Reflection Edges:** Whenever reachable method `m` references type `T` and `T` carries registered reflective members, `@JsonSubTypes`, or Java `PermittedSubclassesAttribute` sealed subtypes, insert directed edge `m -> ReflectiveMembers(T)`.
2. **Pass A (`M_reach_process`) vs. Pass B (`M_reach_steady` — Post-`ApplicationReadyEvent`):**
   * **Pass A** executes from Stage 2 unconditional roots to fixed point (including `phaseAInstantiatedClasses` from `spring.factories`), producing `C_AOT`, `T_alloc_global`, `M_reach_process`, and `Effects_process`. Phase 0 spans `main()`, `*__ApplicationContextInitializer`, `SmartLifecycle#start`, `ApplicationRunner#run`, `CommandLineRunner#run`, and startup listeners.
   * **Pass B** freezes `T_alloc_global` (plus types allocated within Pass B) and traces steady-state reachability after `ApplicationReadyEvent` (`Ordered.HIGHEST_PRECEDENCE`) from **`R_phase1`**, comprising:
     * Discovered `ScopedEntrypoints`, servlet `Filter#doFilter`, reactive `WebFilter#filter`, `HandlerInterceptor` methods, `@Scheduled` methods, `@Async` methods, non-startup `@EventListener` methods (excluding `ApplicationContextEvent` and `SpringApplicationEvent` subclasses), `SmartLifecycle#stop`, `@PreDestroy`, and `DisposableBean#destroy`.
     * Concrete `Runnable#run`, `Callable#call`, `ForkJoinTask#exec`, `TimerTask#run`, reactive `CoreSubscriber` / `Scheduler$Worker`, and `CompletableFuture#supplyAsync`-supplied `Supplier#get` implementations in `T_alloc_global`—explicitly covering Tomcat `NioEndpoint` pollers/acceptors, Jetty `ManagedSelector`, Netty 4.2 `MultiThreadIoEventLoopGroup` / `SingleThreadIoEventLoop` + `IoHandler` hierarchy (`io/netty/channel/nio/NioIoHandler`, `io/netty/channel/epoll/EpollIoHandler`, `io/netty/channel/uring/IoUringIoHandler`) alongside legacy `NioEventLoop` / `EpollEventLoop`, and worker pools—**excluding** global `Supplier#get` (which backs Phase-0 `*__BeanDefinitions` `InstanceSupplier` factories) and synthetic lambdas or anonymous tasks lexically hosted in Phase-0 bootstrap classes (`{Start-Class}`, `*__ApplicationContextInitializer`, `*__BeanDefinitions`, `*__Autowiring`, `*__BeanFactoryRegistrations`, `SpringApplication*`, `org/flywaydb/**`, `liquibase/**`) unless stored in a non-bootstrap bean field or passed to `Runtime#addShutdownHook`, `Thread#start`, or `ScheduledExecutorService`.
   * **`phase0PreInitClasses` `clinit` Cut-Point:** Static initializers performing one-time Phase-0 bundled `.so` extraction and `dlopen` (such as `io/netty/channel/epoll/Epoll#clinit` and `io/netty/channel/uring/IoUring` / `Native` when reachable) are recorded in `classUniverse.phase0PreInitClasses` and omitted from Pass B. Stage K1 initializes every class in `phase0PreInitClasses` before stacking steady-state kernel restrictions so `clinit` does not re-execute in Phase 1 (JVMS §5.5).
   * `steadyStatePostStartupDrop = Effects_process \ Effects_steady`.

### 3.5 Stage 4: Escape-Hatch Detector (`UnsoundnessGuard`)

Scans all non-JDK methods in `M_reach_process` and aborts with a shortest-path BFS witness chain from `{Start-Class}__ApplicationContextInitializer` on any unwaived violation:

| Escape Category | Monitored Bytecode Sinks | Enforcement Policy |
| --- | --- | --- |
| **Runtime Bytecode Synthesis** | `ClassLoader#defineClass*`, `MethodHandles$Lookup#defineClass`, non-JDK `Lookup#defineHiddenClass*`, `Unsafe#defineAnonymousClass` | **Hard Fail (`Exit Code 14`)** in application classes or when `strictLibraryClassLoading = true`. Third-party library `defineClass` defaults to Option 2A recording in `audit.boundedLibraryEscapes`, runtime-gated by `sbob-classes.allow`. |
| **Unbounded Class Resolution** | Non-constant `Class.forName`, `ClassLoader.loadClass`, non-constant `MethodHandles.Lookup#findClass`, `MethodHandles.Lookup#{findStatic,findVirtual,findConstructor,findSpecial,bind,unreflect,unreflectSpecial,unreflectConstructor}`, non-constant `ClassUtils` lookups (except safe `isPresent`), and `Class::forName` / `ClassUtils` / `Lookup` method-handle references | **Hard Fail (`Exit Code 14`)** in application classes, when `strictLibraryClassLoading = true`, or when a library `Lookup` references a known JDK sink class unless covered by `@SbobReflectiveCaller` or `DYNAMIC_CLASS_FOR_NAME` waiver; other third-party library lookups record in `audit.boundedLibraryEscapes` (`DYNAMIC_CLASS_FOR_NAME:*` or `DYNAMIC_METHOD_HANDLE_LOOKUP:*`). |
| **Unsafe Polymorphic Jackson** | `activateDefaultTyping*` (Jackson 3 `tools.jackson.databind.*` & Jackson 2 `com.fasterxml.jackson.databind.*`) or `@JsonTypeInfo(use = Id.CLASS | Id.MINIMAL_CLASS)` (use `Id.NAME` + `@JsonSubTypes` instead) | **Hard Fail (`Exit Code 14`)** unconditionally (app and library); otherwise Jackson's internal `TypeFactory#findClass` is marked benign. |
| **FFM Downcalls** | Non-JDK `java.lang.foreign.Linker#downcallHandle` | **Hard Fail (`Exit Code 14`)** unconditionally unless covered by an `FFI_DOWNCALL` waiver declaring explicit `JVM_EFFECT_*` consequences. |
| **Native Library Unpackers** | Non-constant `System.load*`, `Runtime.load*`, `SymbolLookup.libraryLookup` | Permitted only inside recognized Phase-0 unpackers when matching binaries exist in Stage 1's JAR inventory and runtime `NativeLibraryLoadGuard` verifies SHA-256 + `lib-<sha256>/<basename>` staging (with `lib-<sha256>.so` fallback; `Exit Code 15` on unmodeled non-JDK `ACC_NATIVE`). |
| **Dynamic Scripting & JNDI** | `javax.script.ScriptEngine#eval`, `javax.naming.Context#lookup`, `StandardEvaluationContext` SpEL | **Hard Fail (`Exit Code 14`)** unconditionally in application classes or when `strictLibraryClassLoading = true` (use `SimpleEvaluationContext` for SpEL). Third-party library sites record in `audit.boundedLibraryEscapes` (`DYNAMIC_EVAL_OR_JNDI:*`), runtime-bounded by `sbob-classes.allow` and kernel confinement. |
| **Waiver Expiration** | `waiver.expiresOn` in `sbob-waivers.yaml` | Evaluated at **build time only** against `--reference-date` → `SOURCE_DATE_EPOCH` → UTC today; expired waivers fail `--mode=strict` with **`Exit Code 19`** (warn within 30 days). Ignored at runtime. |

### 3.6 Stage 5: Multi-OS Sink Catalog, JNI Modeling & Scoped Slicing (`CapabilityProjector`)

1. **`JVM_EFFECT_*` Multi-OS Sink Catalog (12 Effect Domains):** The public-API sink table lives in the shared resource `dev/mazewall/sbob/core/jdk-sink-catalog.tsv` (`EXACT`, `OPEN_OPTIONS`, `RAF_MODE` rows) consumed byte-identically by Path A (`SinkCatalog`) and GraalVM Path B (`GraalBytecodeSinkLookup`); every row must be declared verbatim in the JDK 25 `jrt:/` image and is guarded by a live OpenJDK 25 backward-reachability audit (`JdkSinkCatalogDeriver` + `jdk-native-chokepoints.tsv` + `jdk-sink-audit-exclusions.tsv`, with supertype/interface dispatch across `FileSystemProvider`, `FileSystem`, `SocketImpl`, `URLStreamHandler`, `HttpClient`, `SocketFactory`, and `ServerSocketFactory`). Run `./gradlew :sbob:core:generateJdkSinkCatalog` to re-derive candidate sinks when moving to a newer JDK. Because `javac` emits the static receiver type as the call owner, Path A also matches a non-constructor call against the same name and descriptor declared on the owner's supertypes (for example `SSLSocketFactory#createSocket(String,int)` → `SocketFactory`). For offline audit and coverage-gated CI without altering sealed `META-INF/sbob/sbob-jvm.yaml`, `SbobGenerator.sinkSites` (and Gradle task `sinkSitesSbob`) emits a three-tier `SinkSiteManifest` (`APPLICATION`, `LIBRARY_BOUNDARY` excluding Spring AOT-generated boilerplate and synthetic `$$SpringCGLIB$$` hooks, and aggregated `LIBRARY_INTERNAL`, with BCI/line locations, jump-bounded `StaticHoleArgument` literal hints via `SinkLiteralExtractor`, `@Scheduled` attribution roots, and O(V) `witnessParents`). `SinkSiteReconciler` (and CLI `sbob reconcile --trace <json> [--admission-draft-out <yaml>] [--fail-on-escape] [--min-coverage <pct>] [--min-steady-state-coverage <pct>]` / Gradle task `reconcileSbob`) reconciles both `:profiler` `ProfileDocument` v1 (including `connectEndpoint` on `CONNECT` stack entries) and `mw-jvm-enricher` (`DeltaDocument` string-array `open_flags` + `class: "fs"` and single-shot integer bitmask `open_flags`, filtering non-JVM frames, demangling OTel HotSpot method signatures, and extracting `new_path` for `rename*`) traces into five closed states (`ScopedWitness`, `SharedAsyncWitness`, `UnattributedAmbient`/`INFERRED`, `JdkImplicitPlumbing`, `OutOfModelEscape`), tracks steady-state (non-`PHASE_A_STARTUP_ONLY`) coverage separately, attaches advisory per-site `CorridorEnforcementAdvice` (`EnforcementTargetRecommendation`: `MODE_B_LIVE_CANDIDATE`, `PORTAL_ISOLATION_REQUIRED`, `TIER1_LANDLOCK_ONLY`, `UNEXERCISED_STEADY_STATE`, `STARTUP_ONLY_UNEXERCISED`) with mandatory `EnforcementPrecondition` guardrails (`MODE_B_LIVE_CANDIDATE` restricted strictly to read-only NIO `open0`/`openat0` corridors on synchronous platform threads under eligible non-AI roots, routing legacy `libjava`/`libzip` reads, `SPRING_AI_TOOL`, async witnesses, non-read-only effects, and native JNI/FFM to `:portals:*`, and propagating `RESOLVE_OUT_OF_MODEL_ESCAPES_FIRST` whenever escapes appear), and synthesizes non-governing SBoB v0.4.0 `admission` draft fragments (`AdmissionDraftSynthesizer`, `sbob.mazewall.dev/policy-eligibility: "false"`, never setting `sbob/managed-by: User`) exclusively from observed `ScopedWitness` and `SharedAsyncWitness` evidence:

| Effect ID | OpenJDK 21–25 Boundary Sinks & Rules | Runtime Enforcement Meaning |
| --- | --- | --- |
| `JVM_EFFECT_PROCESS_EXEC` | `ProcessImpl#{forkAndExec,create}`, `ProcessHandleImpl#*` | When absent, Stage K0 blocks `execve`, `execveat`, `fork`, `vfork`, `clone3` (`ENOSYS`), non-`CLONE_THREAD` `clone`, and `LANDLOCK_ACCESS_FS_EXECUTE`. |
| `JVM_EFFECT_NET_BIND_LISTEN` | `Net#{bind0,listen}`, `UnixDomainSockets#bind0` | Phase-0 server port binding; separated from `accept` so Stage K1 blocks `bind`/`listen` (Landlock `NET_BIND_TCP` + `SECCOMP_FILTER_FLAG_TSYNC`). |
| `JVM_EFFECT_NET_ACCEPT` | `ServerSocketChannelImpl#accept0`, `Net#accept`, `UnixDomainSockets#accept0` | Accepting inbound connections on already-bound server sockets in steady state. |
| `JVM_EFFECT_NET_CONNECT_TCP` | `Net#connect0` | Outbound TCP socket egress (JDBC, HTTP clients, Redis). |
| `JVM_EFFECT_NET_DATAGRAM` | `DatagramChannelImpl#{send0,receive0}`, `DatagramDispatcher#*`, `Inet4AddressImpl#lookupAllHostAddr`, `Inet6AddressImpl#lookupAllHostAddr` | Outbound UDP traffic and DNS lookups. |
| `JVM_EFFECT_NET_UNIX_SOCKET` | `UnixDomainSockets#connect0` | Local UNIX domain socket client connections. |
| `JVM_EFFECT_FS_READ` | **Tier 1 (Cut-Points):** `FileInputStream#open0`, `Files#{newInputStream,readAllBytes,readString,readAllLines,lines,list,walk,find}`, `Files#copy(Path, OutputStream)J`, `*NativeDispatcher#{opendir0,stat0,lstat0,readlink0,access0}`, `*FileSystem#{getBooleanAttributes*,getLength*,getLastModifiedTime*,list*,checkAccess*,canonicalize*}` | Filesystem open-for-read outside pre-opened JAR file descriptors (`*NativeDispatcher#open0` is not mapped directly). |
| `JVM_EFFECT_FS_WRITE_MUTATE` | **Tier 2 (Cut-Points):** `FileOutputStream#open0`, `Files#{newOutputStream,write,writeString,createFile,createDirectory*,createTemp*,move,delete*}`, `Files#copy(InputStream, Path, CopyOption[])J`, `Files#copy(Path, Path, CopyOption[])Path`, `*NativeDispatcher#{unlink*,mkdir*,rmdir*,rename*,chmod*,chown*,utimes*,futimens*,symlink*,link*}`, `FileDispatcherImpl#truncate0`, `*FileSystem#{createFileExclusively*,delete*,createDirectory*,rename*,setPermission*,setLastModifiedTime*,setReadOnly*}`, `File#createTempFile*`<br><br>**Tier 3 (Universal Caller Check):** Every reachable call site (across app, lib, and JDK modules outside Tier-1/2 cut-points) to `RandomAccessFile#init`, `FileChannel#open`, `Files#newByteChannel`, `AsynchronousFileChannel#open` is inspected: `LDC "r"` or read-only/empty `StandardOpenOption` → `FS_READ`; `"rw"`/`"rws"`/`"rwd"`, `StandardOpenOption.{WRITE,APPEND,CREATE,CREATE_NEW,TRUNCATE_EXISTING,DELETE_ON_CLOSE}`, or non-local variable options → `FS_WRITE_MUTATE` (+ `FS_READ` unless write-only). | Filesystem creation, write, truncation, attribute mutation, or deletion. |
| `JVM_EFFECT_NATIVE_LIB_LOAD` | `ClassLoader$NativeLibrary#load0`, `RawNativeLibraries#load0` | `dlopen` shared-object loading (typically Phase-0-only and dropped at Stage K1). |
| `JVM_EFFECT_FFI_DOWNCALL` | `Linker#downcallHandle`, `NativeEntryPoint#make` (+ waiver `declaredEffects`) | Native C ABI invocation via JDK FFM. |
| `JVM_EFFECT_JVM_ATTACH_JMX` | `jdk/internal/agent/Agent#startAgent`, `VMManagementImpl#*`, `javax/management/remote/rmi/**` | Dynamic management/RMI surface; when absent, requires `-XX:+DisableAttachMechanism`. |
| `JVM_EFFECT_IO_URING` | `io/netty/channel/uring/**` JNI methods in `JniLibraryCatalog` or explicit `sbob-waivers.yaml` entries (stock OpenJDK 21–25 NIO does not use `io_uring`) | When absent, Stage K0 Seccomp and `spec.subtract.syscalls` deny `io_uring_setup`, `io_uring_enter`, and `io_uring_register` (`ENOSYS`; always denied on `ScopedEntrypoint` threads). When required, requires Linux 7.0+ (`REQUIRE_ABI_V8` + per-task `IORING_REGISTER_RESTRICTIONS` with `fd = -1` installed in Stage K0). |

2. **Fail-Closed Non-JDK `ACC_NATIVE` Modeling (`JniLibraryCatalog`):**
   * Every reachable non-JDK `ACC_NATIVE` method must resolve in `JniLibraryCatalog` or an `sbob-waivers.yaml` `JNI_NATIVE_SUMMARY` entry; unmodeled `ACC_NATIVE` methods abort with **`Exit Code 15`**.
   * Curated `JniLibraryCatalog` entries propagate effects into Pass A, Pass B, and `ScopedEntrypoints`:
     * Netty Epoll (`io/netty/channel/unix/Socket` / `Epoll`): `#{bind*,listen*}` → `JVM_EFFECT_NET_BIND_LISTEN`; `#accept*` → `JVM_EFFECT_NET_ACCEPT`; `#connect*` → `JVM_EFFECT_NET_CONNECT_TCP`; `#{sendTo*,recvFrom*}` → `JVM_EFFECT_NET_DATAGRAM`; `#newSocketDomain*` → `JVM_EFFECT_NET_UNIX_SOCKET`.
     * Netty 4.2 `io_uring` (`io/netty/channel/uring/{IoUring,IoUringIoHandler,Native}`): ring initialization/submission/wait → `JVM_EFFECT_IO_URING` (+ underlying socket/network effects matching active Netty server/client channels).
     * Other native drivers (RocksDB, `zstd-jni`, `sqlite-jdbc`, DuckDB, `netty-tcnative`) have no built-in model and require `JNI_NATIVE_SUMMARY` waivers (§2.4 item 3).
3. **Bean-Scoped Local RTA (`ScopedEntrypoints`):**
   * Discovers methods annotated with `@RequestMapping` meta-annotations, `@KafkaListener`, `@RabbitListener`, `@JmsListener`, Spring AI `@Tool`, or `@SbobScope`.
   * Runs a local RTA pass per entrypoint `E` on bean `B`, seeding `T_alloc_scope` exclusively with: `B`, `B`'s transitive dependencies in `BeanTypeMap`, active container parameter wrappers (`ServletInputStream`, `ReactorNettyInputStream`, `ByteArrayInputStream`, `StandardMultipartFile`), concrete parameter types intersected with `T_alloc_global`, in-memory JDK collection/value implementations (Hibernate `Persistent*` types enter only if an `@Entity` or repository is reachable in `B`'s bean subgraph), and types allocated via `NEW` or synthetic reflection edges inside `E`.
   * When active logging appenders are console-only or `AsyncAppender`-wrapped, `org.slf4j.Logger.*`, `System.Logger.*`, and `MeterRegistry.*` act as effect-neutral cut-points after evaluating argument expressions.
   * `SPRING_AI_TOOL` and `SBOB_SCOPE` emit `executionModel: "DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS"`. `WEB_ENDPOINT` and `MESSAGE_LISTENER` emit both `handlerEffects` (method body) and `envelopeEffects` (`handlerEffects` + `@Transactional` `PlatformTransactionManager` commit/rollback + Jackson 2/3 request/response serialization across `@JsonSubTypes` and sealed hierarchies). `deniedEffects` enumerates the set complement of `envelopeEffects` across all **12** `JVM_EFFECT_*` identifiers.
4. **JDK Module Closure (`appJdkModules` vs. `jlinkModules`):**
   * `appJdkModules` records strict bytecode-referenced JDK modules.
   * `jlinkModules` adds required runtime/provider modules: `java.instrument` (for `-javaagent` enforcement), `java.management` + `jdk.management` (always required by `premain` for `RuntimeMXBean#getInputArguments()` and `HotSpotDiagnosticMXBean#getVMOption`; neither exposes remote JMX, which stays in the excluded `java.management.rmi` / `jdk.management.agent` modules), `jdk.crypto.ec` (when `javax.net.ssl.*`, `KeyStore`, or `Signature` is reachable), `jdk.charsets` (when `Charset#forName` is reachable), `jdk.zipfs` (when ZIP/JAR NIO filesystems are reachable), and optional `jdk.localedata` via `--include-locales`.

---

## 4. SBoB v0.4.0 Dual-YAML Output, Cryptographic Integrity Chain & Runtime Contract

### 4.1 SBoB v0.4.0 `RuntimeProfile` Projection (`META-INF/sbob/sbob.base.yaml`)

`:sbob:core` implements the **Document Producer** conformance class of `k8sstormcenter/sbob-spec` **v0.4.0** (`spec/sbob-v0.4.0.md` + `spec/01-document.md` + `spec/02-grammar.md` + `spec/appendix-a-regex.md`, `apiVersion: profiles.sbob/v1beta1`, `kind: RuntimeProfile`, `subject: container`, `sbob/spec-version: "0.4.0"`, with `subtract` nested under `spec.subtract`). `:sbob:schema` validates every generated fixture directly through `k8sstormcenter/sbob-go`'s `profile.Validate` and `match` packages.

**Normative SBoB v0.4.0 Pattern Rules (`spec/02-grammar.md` & `spec/appendix-a-regex.md`):**

* **Paths (`execs[].path`, `opens[].path`):** `*` as a path segment is the zero-or-more mid-path / one-or-more trailing wildcard (Clauses 2.2.5–2.2.7, A.1.3). `⋯` as a segment or inside a segment pattern (Clause 2.2.10, e.g., `hsperfdata_⋯`) renders as `[^/]+`. `⋯⋯` inside a path is literal / unmatchable (Clause 2.10) and **must not** be emitted in path fields.
* **Executable Subtract Path Scope:** Because `CompareDynamic("sh", "/bin/sh")` in `0.4.0` is `false` (unanchored literal without wildcard segments), `spec.subtract.execs` uses **`*/sh`**, **`*/bash`**, etc. (paired with `args: [⋯⋯]` to deny all invocations regardless of argv under both `R0001` `SurfaceExecPath` and `R0040` `SurfaceExec`).
* **Argument Vectors (`execs[].args`, anchored `^...$`):** `*` is literal in every argument (A.2.3). Standalone `⋯` matches 1 argument; standalone `⋯⋯` matches **0 or more arguments**. Inside an embedded path argument token (Clause 2.3.6, containing `/` segments such as `"/tmp/⋯⋯"` or `"-javaagent:/tmp/⋯⋯"`), at most one `⋯⋯` segment matches 1+ path segments (emitting two `⋯⋯` segments inside one embedded argument token is unmatchable per Clauses 2.3.7 / 2.10.1 and rejected by `SbobPatternRenderer`).

| `RuntimeProfile` Section | Static Analysis Condition | Emitted `sbob.base.yaml` Structure (`v0.4.0`) |
| --- | --- | --- |
| `metadata.labels` & `metadata.annotations` | Default vs. `--mode=strict --assert-vendor` | Labels: `sbob/subject-type: container`, `sbob/fragment-class: base`. Annotations: `sbob/spec-version: "0.4.0"`, plus `sbob/managed-by: User` **only** on asserted governing vendor artifacts (`--assert-vendor`); non-governing local drafts omit `sbob/managed-by` (Clause 1.2.3) and carry `sbob/completion: partial` + `sbob/status: completed`. |
| `spec.architectures` | Pure bytecode vs. arch-specific `.so` | `[amd64, arm64]` by default; narrowed to `[amd64]` or `[arm64]` when bundled `.so` binaries cover one architecture. |
| `spec.capabilities` | Unprivileged ports (default) | `capabilities: []` + `spec.subtract.capabilities` denying `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_BPF`, `CAP_SYS_MODULE`, `CAP_NET_ADMIN`, `CAP_NET_RAW`. |
| `spec.execs` | `FAT_JAR` vs. `EXTRACTED_LAUNCHER` vs. `NATIVE_BINARY` (when `PROCESS_EXEC` absent) | • **`FAT_JAR`:** `{path: /*/bin/java, args: [⋯⋯, "-jar", "<containerJarPath>", ⋯⋯]}` when `--container-jar-path` is configured; if unset, emits two fallback entries matching `"/⋯⋯/<jarName>"` and `"<jarName>"`.<br><br>• **`EXTRACTED_LAUNCHER`:** `{path: /*/bin/java, args: [⋯⋯, "org.springframework.boot.loader.launch.JarLauncher", ⋯⋯]}` (or `WarLauncher`).<br><br>• **`NATIVE_BINARY`:** `{path: "<containerBinaryPath>", args: [⋯⋯]}` (see [proposal-sbob-graalvm-native.md](proposal-sbob-graalvm-native.md)).<br><br>• `-Dspring.aot.enabled=true` is omitted from `args` so `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, and `spring.properties` launches match cleanly. |
| `spec.subtract.execs` | `JVM_EFFECT_PROCESS_EXEC` absent (`HOTSPOT_AOT`) | Deny shells/fetchers & JDK tools (`*/sh`, `*/bash`, `*/dash`, `*/curl`, `*/wget`, `*/javac`, `*/jshell`, `*/jcmd`, `*/jattach`, both path-only and `args: [⋯⋯]`), scratch-directory execution across `-jar`, `-cp`, `--class-path`, and JEP 330 single-file source launch (`[⋯⋯, "/tmp/⋯⋯", ⋯⋯]`, `[⋯⋯, "/var/tmp/⋯⋯", ⋯⋯]`, `[⋯⋯, "/dev/shm/⋯⋯", ⋯⋯]`, `[⋯⋯, "--source", ⋯⋯]`), scratch agents and argfiles (`[⋯⋯, "-javaagent:/tmp/⋯⋯", ⋯⋯]`, `[⋯⋯, "-javaagent:/dev/shm/⋯⋯", ⋯⋯]`, `[⋯⋯, "-agentpath:/tmp/⋯⋯", ⋯⋯]`, `[⋯⋯, "-agentpath:/dev/shm/⋯⋯", ⋯⋯]`, `[⋯⋯, "@/tmp/⋯⋯", ⋯⋯]`, `[⋯⋯, "@/dev/shm/⋯⋯", ⋯⋯]`), and AOT bypass (`[⋯⋯, "-Dspring.aot.enabled=false", ⋯⋯]`). |
| `spec.opens` & `spec.subtract.opens` | Read/write effects & `hsperfdata` policy | Leave `spec.opens` absent when runtime config/data files are read (composed via deployment `admission` fragment); emit explicit JRE/app read-only baseline when both `FS_READ` and `FS_WRITE_MUTATE` are absent (adding `/tmp/hsperfdata_⋯/*` RW only when `--allow-hotspot-perfdata` is set). Scope `spec.subtract.opens` write denials to immutable trees (`/app/*`, `/workspace/*`, `/usr/*`, `/lib/*`, `/etc/*`) and sensitive files (`/etc/shadow`, `/etc/gshadow`, `/proc/kcore`, `/var/run/docker.sock`). |
| `spec.egress` | `CONNECT_TCP` & `DATAGRAM` both absent vs. present | Emit `egress: []` when both are absent; omit `spec.egress` when outbound peers come from runtime config (`admission` fragment). |
| `spec.endpoints` | Discovered `@RequestMapping` / WebFlux routes | Inbound entries using port-agnostic `:0/{path}` by default (`--pin-endpoint-port={port}` optional), mapping `{param}` → `⋯` and `{*rest}` → `*`. |
| `spec.subtract.syscalls` | HotSpot Linux baseline + `JVM_EFFECT_IO_URING` policy | Always deny `ptrace`, `bpf`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `mount`, `umount2`, `pivot_root`, `chroot`, `acct`, `swapon`, `swapoff`, `userfaultfd`, `perf_event_open`; also add `io_uring_setup`, `io_uring_enter`, and `io_uring_register` whenever `JVM_EFFECT_IO_URING` is in `absentAndDenied`. |

### 4.2 Archive-Only `spring.properties` Injection, Layout-Invariant `canonicalContentSha256` & Integrity Chain

1. **Archive-Only `BOOT-INF/classes/spring.properties` Injection (`--embed-spring-aot-property`):**
   * When enabled (default `true` in Gradle plugin and `sbob seal-jar`), `JarSealer` inspects `BOOT-INF/classes/spring.properties` inside the archive being sealed—without writing to `build/resources/main` or `target/classes`.
   * If `BOOT-INF/classes/spring.properties` already sets `spring.aot.enabled=false`, `JarSealer` aborts with `Exit Code 12`. Otherwise, it writes or merges `spring.aot.enabled=true` (deterministic UTF-8 LF formatting and fixed DOS epoch timestamp) into the sealed output archive **prior** to computing `canonicalContentSha256`.
2. **Regular-File-Only `canonicalContentSha256` (Invariant Across `FAT_JAR` and `EXTRACTED_LAUNCHER`):**
   * Pure directory entries (ZIP entries ending in `/` or filesystem directories) and all entries under `META-INF/sbob/**` are skipped.
   * All remaining regular entries are sorted lexicographically by normalized POSIX relative UTF-8 path and streamed into SHA-256 as `uint32_be(pathByteLen) || utf8(path) || uint64_be(uncompressedSize) || sha256(uncompressedBytes)`.
3. **Two-Path Digest Closure & Closed-Set `META-INF/sbob/**` Invariant:**

```text
Detached Signature (META-INF/sbob/sbob-seal.yaml.sigstore.json)
  └── signs ──► META-INF/sbob/sbob-seal.yaml
                  ├── binds subject.canonicalContentSha256  ──► Every regular file outside META-INF/sbob/**
                  ├── binds sha256(sbob.base.yaml)          ──► annotations["sbob.mazewall.dev/jvm-profile-sha256"]
                  │                                               └── binds sha256(sbob-jvm.yaml)
                  ├── binds sha256(sbob-jvm.yaml)
                  │     ├── subject.canonicalContentSha256  ──► Every regular file outside META-INF/sbob/**
                  │     ├── classUniverse.loaderDigestSha256   ──► META-INF/sbob/sbob-loader.sha256
                  │     ├── classUniverse.allowlistSha256      ──► META-INF/sbob/sbob-classes.allow
                  │     └── classUniverse.proxyAllowlistSha256 ──► META-INF/sbob/sbob-proxies.allow
                  ├── binds sha256(sbob-loader.sha256)
                  ├── binds sha256(sbob-classes.allow)
                  └── binds sha256(sbob-proxies.allow)
```

* Only the 6 required files (`sbob.base.yaml`, `sbob-jvm.yaml`, `sbob-classes.allow`, `sbob-proxies.allow`, `sbob-loader.sha256`, `sbob-seal.yaml`) plus optional `sbob-seal.yaml.sigstore.json` (and optional SBoB v0.4.0 Chapter 5 `bundle-manifest.json` `{root, leaves[]}` when bundle-publishing is enabled) may exist under `META-INF/sbob/` (`sbob-proxies.allow` is written as a 0-byte entry when empty). Any unexpected entry under `META-INF/sbob/**` triggers `Exit Code 21`.
* `--seal-jar` does not modify `META-INF/MANIFEST.MF` (rejecting outer signed JARs with `Exit Code 16`). `audit.referenceDateUtc` is omitted from `sbob-jvm.yaml` whenever `appliedWaivers` is empty unless `--reference-date` or `SOURCE_DATE_EPOCH` is set.

### 4.3 Two-Stage Runtime Enforcement Contract (`:enforcer` `SbobKernelLockdown` + `:sbob:agent`)

#### 4.3.1 `premain` Sequence & Shared Stage K0 (`ADR-001` Landlock-Before-Seccomp Ordering)

`:sbob:agent` `premain` executes Steps 1–5 strictly in order before `main()` runs (`sbob-agent.jar` resides outside `<appRoot>`). Step 4 delegates to `:enforcer`'s runtime-agnostic **`SbobKernelLockdown.installStageK0(...)`** (with zero `java.lang.instrument` dependency so GraalVM Native Image startup invokes the identical Stage K0 lockdown):

1. **Step 1 — Reject Active HotSpot AOT Cache & AppCDS Modes (`Exit Code 22`):**
   * Inspect `ManagementFactory.getRuntimeMXBean().getInputArguments()` **before** calling `appendToBootstrapClassLoaderSearch`. Abort with `Exit Code 22` on `-XX:AOTCache*`, `-XX:AOTConfiguration*`, `-XX:AOTMode` != `"off"`, `-XX:SharedArchiveFile*`, `-XX:ArchiveClassesAtExit*`, `-Xshare:on`, or `-Xshare:dump` (`-XX:AOTMode=off` and `-Xshare:off` allowed).
2. **Step 2 — Bootstrap Injection, Booted-Root Discovery & Mount Check (`Exit Code 21` / `23`):**
   * Append agent archive via `inst.appendToBootstrapClassLoaderSearch`. Require single-entry `java.class.path` (`Exit Code 23`).
   * Classify `FAT_JAR` (single `ZipFile` handle, Central Directory uniqueness/normalization) vs. `EXTRACTED_LAUNCHER` (`BOOT-INF/`, `org/springframework/boot/loader/`, `NOFOLLOW_LINKS` symlink rejection, `statfs(2)` `ST_RDONLY` check via `:platform`, `Exit Code 21`/`23`).
3. **Step 3 — In-Memory Cryptographic Verification (`Exit Code 21` / `23`):**
   * Verify closed-set `META-INF/sbob/`, read companion artifacts into `byte[]` buffers, verify all SHA-256 cross-links, verify layout in `runtimeInvariants.allowedPackagingLayouts`, and verify `canonicalContentSha256`.
4. **Step 4 — Engage Stage K0 Kernel Lock via `SbobKernelLockdown` (Strictly Following [ADR-001](../decisions/ADR-001-landlock-before-seccomp.md): Landlock BEFORE Seccomp):**
   1. **Platform-Thread Check:** Require `!Thread.currentThread().isVirtual()`.
   2. **Positive-Allowlist Landlock Ruleset Creation (`landlock_create_ruleset`, `O_PATH`, `landlock_add_rule`):**
      * Omit `READ_FILE | READ_DIR` from `handled_access_fs` across Profiles W0, W1, and W2 (`handled_access_fs` subset invariant).
      * Handle `LANDLOCK_ACCESS_FS_EXECUTE` with zero path rules when `JVM_EFFECT_PROCESS_EXEC` is absent.
      * Handle `LANDLOCK_ACCESS_NET_BIND_TCP` (ABI v4+) with zero port rules when `JVM_EFFECT_NET_BIND_LISTEN` is in `absentAndDenied`.
      * Configure write bits by profile (`W0`: `/dev/{null,stdout,stderr}`; `W1`: + `java.io.tmpdir`; `W2`: only when concrete deployment writable paths are supplied).
   3. **Enable `NO_NEW_PRIVS` & `landlock_restrict_self`:** Call `prctl(PR_SET_NO_NEW_PRIVS, 1)` then `landlock_restrict_self` (`LANDLOCK_RESTRICT_SELF_TSYNC` on ABI v8+; Stage K0 fails closed with `Exit Code 24` whenever a write-allowlist is compiled and Landlock ABI v1+ is unavailable; on ABI 1–7, Stage K1 fails closed with `Exit Code 24` for W2 path-scoped writes under default `REQUIRE_TSYNC_FOR_PATH_SCOPED_K1`).
   4. **`io_uring` Per-Task Confinement (When `JVM_EFFECT_IO_URING` Is Required):** Require Linux 7.0+ (`Exit Code 24`) and install per-task `io_uring_register(-1, IORING_REGISTER_RESTRICTIONS, ...)` allowing only Netty 4.2 data-plane SQE opcodes and excluding `IORING_OP_SOCKET`, VFS path/mutation opcodes, `BIND`/`LISTEN`, and `URING_CMD`.
   5. **Stage K0 Seccomp-BPF (`SECCOMP_FILTER_FLAG_TSYNC`):**
      * Block baseline kernel-abuse syscalls (`ptrace`, `bpf`, `kexec_*`, `*_module`, `mount`, `umount2`, `pivot_root`, `chroot`, `acct`, `swap*`, `userfaultfd`, `perf_event_open`).
      * Restrict `socket(args[0])` to `{AF_UNIX, AF_INET, AF_INET6, AF_NETLINK}` and `socketpair(args[0])` to `{AF_UNIX}` (`EAFNOSUPPORT`).
      * When `JVM_EFFECT_IO_URING` is absent: return `ENOSYS` on `io_uring_{setup,enter,register}`. When required: filter `io_uring_register` (`0x7fffffff` bit-31 mask denying `IORING_REGISTER_PERSONALITY = 9`, reject non-zero upper 32 bits, deny `fd == -1` for `CVE-2026-99802`).
      * Enforce absent effects (`PROCESS_EXEC`, `NET_BIND_LISTEN`, W0 write-flag `openat`/`open`/`openat2`→`ENOSYS`), preserve ZGC `memfd_create`/`ftruncate`/`fallocate`, and keep `landlock_*` + `openat(O_PATH)` permitted during Phase 0 so Stage K1 can stack Landlock before final Seccomp (ADR-001). For `RuntimeProfile.NATIVE_IMAGE`, also deny `mmap`/`mprotect(PROT_EXEC)` unless Truffle JIT is declared.
   6. **Eagerly Pre-Link Stage K1 FFM Downcall Handles** (via `:platform`'s `PlatformDowncallCatalog`) before HotSpot `ClassFileTransformer` is registered.
5. **Step 5 — `SpringProperties`-Compatible AOT Check (`Exit Code 12`), JVM Runtime Flag Guard (`Exit Code 25`), Warm-Up & Transformer Registration:**
   * Check `spring.aot.enabled`, `RuntimeMXBean#getInputArguments()` + `HotSpotDiagnosticMXBean#getVMOption` cross-check (`hasForbiddenJvmFileWriterFlag`, including `ErrorFile`/`AllocateHeapAt` and structured JFR option parsing), `UsePerfData`/`DisableAttachMechanism`/logging env overrides (`Exit Code 25`), warm up `StackWalker`/`ClassFile`, and register `ClassFileTransformer`. System properties (`sbob.agent.*`) cannot downgrade `kernelMode`, disable `requireReadOnlyMount`, widen `writablePaths`, or enable `observeReport`; pass those explicitly via `-javaagent` arguments.

```java
static boolean hasForbiddenJvmFileWriterFlag(List<String> vmArgs) {
    for (String arg : vmArgs) {
        if (arg.startsWith("-XX:AllocateHeapAt=")
                || arg.startsWith("-XX:ErrorFile=")
                || arg.equals("-XX:+HeapDumpOnOutOfMemoryError")
                || arg.equals("-XX:+HeapDumpBeforeFullGC")
                || arg.equals("-XX:+HeapDumpAfterFullGC")
                || arg.startsWith("-XX:HeapDumpPath=")
                || arg.equals("-XX:+LogVMOutput")
                || arg.equals("-XX:+LogCompilation")
                || arg.startsWith("-XX:LogFile=")
                || arg.equals("-XX:+PerfDataSaveToFile")
                || arg.equals("-XX:+DumpPerfMapAtExit")
                || arg.startsWith("-Xloggc:")) {
            return true;
        }
        if (arg.startsWith("-XX:StartFlightRecording")) {
            boolean diskDisabled = arg.contains("disk=false");
            boolean writesFile = arg.contains("filename=") || arg.contains("dumponexit=true");
            if (!diskDisabled || writesFile) {
                return true;
            }
        }
        if (arg.startsWith("-XX:FlightRecorderOptions")
                && (arg.contains("repository=") || arg.contains("dumppath="))) {
            return true;
        }
        if (arg.equals("-Xlog") || arg.startsWith("-Xlog:")) {
            if (xlogTargetsFile(arg)) {
                return true;
            }
        }
    }
    return false;
}

private static boolean xlogTargetsFile(String arg) {
    if (arg.equals("-Xlog")) return false;
    String body = arg.substring("-Xlog:".length());
    if (body.isEmpty() || body.equals("help") || body.equals("disable")
            || body.equals("async") || body.equals("async:drop") || body.equals("async:stall")) {
        return false;
    }
    int firstColon = body.indexOf(':');
    if (firstColon < 0) return false;
    int secondColon = body.indexOf(':', firstColon + 1);
    String output = (secondColon < 0)
            ? body.substring(firstColon + 1)
            : body.substring(firstColon + 1, secondColon);
    if (output.length() >= 2 && output.startsWith("\"") && output.endsWith("\"")) {
        output = output.substring(1, output.length() - 1);
    }
    return !(output.isEmpty() || output.equals("stdout") || output.equals("stderr"));
}
```

#### 4.3.2 Bytecode, Proxy & Hidden-Class Guard (`ClassFileTransformer`)

* `ThreadLocal<Boolean> IN_TRANSFORM` re-entrancy guard (`null` for bootstrap/agent loader, `POISON_CLASS` otherwise), `classBeingRedefined != null` → `POISON_CLASS`, `sbob-loader.sha256` on `AppClassLoader` (rejecting unauthorized unnamed-module non-loader classes while allowing boot-layer named JDK modules and allowlisted proxy tuples), `sbob-classes.allow` + `sbob-proxies.allow` on `LaunchedClassLoader`, and 3-check JEP 371 hidden-class validation (failing closed on unparseable classfiles even on bootstrap loaders).

#### 4.3.3 Unified Stage K1 Steady-State Ratchet (`ApplicationReadyEvent`)

Root-context `SbobStageK1RatchetListener` (`ApplicationListener<ApplicationReadyEvent>`, `Ordered.HIGHEST_PRECEDENCE`) locks Stage K1 immediately on `ApplicationReadyEvent` (registered either via `SbobStageK1AutoConfiguration` or, when offline `processAot` ran without `-javaagent`, at startup by pure-Java `SbobAgentApplicationContextInitializer` via `META-INF/spring.factories`; no custom servlet/WebFlux traffic filters or MQ deferral post-processors required; any listener running at `Ordered.HIGHEST_PRECEDENCE` or later executes after the Stage K1 ratchet) in exact `ADR-001` order:
1. Validate `ConfigurableEnvironment` (`Exit Code 18` / `25`).
2. Initialize `phase0PreInitClasses` via root `event.getApplicationContext().getClassLoader()` (`LaunchedClassLoader`).
3. Verify zero `SqThread:` in `/proc/self/fdinfo/*` when `JVM_EFFECT_IO_URING` is required (`Exit Code 24`).
4. **Stack Stage K1 Landlock first** (`LANDLOCK_RESTRICT_SELF_TSYNC` on ABI v8+, revoking startup `java.io.tmpdir` write rights and `NET_BIND_TCP`; apply `landlockTsyncPolicy` on ABI < 8).
5. **Stack Stage K1 Seccomp-BPF (`SECCOMP_FILTER_FLAG_TSYNC`) second**, dropping `steadyStatePostStartupDrop` (or `Runtime.getRuntime().halt(exitCode)` on failure when `haltOnFailure = true`).

#### 4.3.4 Process Write-Allowlist Landlock & Native Library Load Guard

- **Process Write-Allowlist Landlock (`ProcessLockdown.installWriteAllowlist`)**: `MazewallKernelEnforcementBackend` delegates Stage K0 (thread-local or non-narrowed startup) and Stage K1 (`TSYNC` process-wide on Linux Landlock ABI v8+) write-allowlist enforcement to `ProcessLockdown.installWriteAllowlist`. Only filesystem write/mutation rights (plus `LANDLOCK_ACCESS_FS_EXECUTE` when `JVM_EFFECT_PROCESS_EXEC` is denied/dropped and `LANDLOCK_ACCESS_NET_BIND_TCP` on ABI v4+ when `JVM_EFFECT_NET_BIND_LISTEN` is denied/dropped) are placed in `handled_access_*`. Leaving `READ_FILE` and `READ_DIR` unhandled avoids duplicating JVM classpath read rules. Masks are capped to the live Landlock ABI (`v1` base, `v2` `REFER`, `v3` `TRUNCATE`, `v4` `NET_BIND_TCP`, `v5` `IOCTL_DEV`, `v8` `TSYNC`), regular files and character devices (such as `/dev/null`) receive file-only access bits, and unresolvable pipe stdio symlinks (`/dev/stdin`, `/dev/stdout`, `/dev/stderr`) are skipped. Scoped enclaves that deny `JVM_EFFECT_FS_WRITE_MUTATE` while permitting `JVM_EFFECT_FS_READ` also stack a thread-local W0 read-only Landlock ruleset strictly before Seccomp on the ephemeral worker thread (ADR-001).
- **Bootstrap Bytecode-Rewritten Native Library Load Guard**: During `SbobPremain` / `SbobAgent.premain`, the agent JAR is appended to the bootstrap classloader before installing the one-shot `NativeLibraryLoadGuard` singleton from `sbob-jvm-profile.json`. `NativeLibraryCallSiteRewriter` (`java.lang.classfile.ClassFile`, using `ClassHierarchyResolver.ofResourceParsing` to prevent re-entrant classloading) interposes `NativeLibraryLoadGuard.guardPath` / `guardLibraryName` directly before `System.load*`, `Runtime.load*`, and `SymbolLookup.libraryLookup*` call sites in allowed launched, app-loader, and hidden classes while keeping the direct caller frame for JDK `@CallerSensitive` attribution. Verified path loads and verified `java.library.path` entries are copied once per digest into a private `0700`/`0500` staging directory (`lib-<sha256>/<basename>`, with `lib-<sha256>.so` fallback) to prevent TOCTOU swaps between digest check and `dlopen(3)` (rewritten `System.loadLibrary` / `Runtime.loadLibrary` sites branch to `System.load` / `Runtime.load` when a staged absolute path is returned), unshadowed `$JAVA_HOME/lib` resolution proceeds by bare library name, and `SbobKernelLockdown.engageStageK1` calls `NativeLibraryLoadGuard.markSteadyState()` immediately before `installProcessSeccomp` (after phase-0 pre-initialization and `/proc/self/fdinfo` checks).

### 4.4 Reference v1.5.4 Sealed Artifacts (SBoB v0.4.0 Conformant)

*(Assuming `containerJarPath.set("/app/app.jar")`, `--packaging-layout fat-jar`, and `--assert-vendor`. Digests and `sizeBytes` below are illustrative cross-linked placeholders; conformance tests regenerate real digests.)*

#### `META-INF/sbob/sbob.base.yaml`

```yaml
apiVersion: profiles.sbob/v1beta1
kind: RuntimeProfile
subject: container
metadata:
  name: order-service
  labels:
    sbob/subject-type: container
    sbob/fragment-class: base
  annotations:
    sbob/managed-by: User
    sbob/spec-version: "0.4.0"
    sbob/status: completed
    sbob/completion: partial
    sbob.mazewall.dev/provenance: static-aot-rta
    sbob.mazewall.dev/waiver-count: "0"
    sbob.mazewall.dev/canonical-jar-sha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
    sbob.mazewall.dev/jvm-profile-sha256: "5e8f1a3c9d0b246813579bdf02468ace13579bdf02468ace13579bdf02468ace"
spec:
  architectures: [amd64]
  capabilities: []
  execs:
    - path: /*/bin/java
      args: [⋯⋯, "-jar", "/app/app.jar", ⋯⋯]
  endpoints:
    - endpoint: ":0/api/v1/orders/⋯"
      methods: [GET, POST]
      direction: inbound
  subtract:
    capabilities:
      - CAP_SYS_ADMIN
      - CAP_SYS_PTRACE
      - CAP_BPF
      - CAP_SYS_MODULE
      - CAP_NET_ADMIN
      - CAP_NET_RAW
    execs:
      - {path: "/*/sh"}
      - {path: "/*/sh", args: [⋯⋯]}
      - {path: "/*/bash"}
      - {path: "/*/bash", args: [⋯⋯]}
      - {path: "/*/dash"}
      - {path: "/*/dash", args: [⋯⋯]}
      - {path: "/*/curl"}
      - {path: "/*/curl", args: [⋯⋯]}
      - {path: "/*/wget"}
      - {path: "/*/wget", args: [⋯⋯]}
      - {path: "/*/javac"}
      - {path: "/*/javac", args: [⋯⋯]}
      - {path: "/*/jshell"}
      - {path: "/*/jshell", args: [⋯⋯]}
      - {path: "/*/jcmd"}
      - {path: "/*/jcmd", args: [⋯⋯]}
      - {path: "/*/jattach"}
      - {path: "/*/jattach", args: [⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "/tmp/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "/var/tmp/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "/dev/shm/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "-javaagent:/tmp/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "-javaagent:/dev/shm/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "-agentpath:/tmp/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "-agentpath:/dev/shm/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "@/tmp/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "@/dev/shm/⋯⋯", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "--source", ⋯⋯]}
      - {path: /*/bin/java, args: [⋯⋯, "-Dspring.aot.enabled=false", ⋯⋯]}
    opens:
      - {path: /etc/shadow, flags: [O_RDONLY, O_WRONLY, O_RDWR]}
      - {path: /etc/gshadow, flags: [O_RDONLY, O_WRONLY, O_RDWR]}
      - {path: /proc/kcore, flags: [O_RDONLY, O_WRONLY, O_RDWR]}
      - {path: /var/run/docker.sock, flags: [O_RDONLY, O_WRONLY, O_RDWR]}
      - {path: /app/*, flags: [O_WRONLY, O_RDWR, O_CREAT, O_TRUNC]}
      - {path: /workspace/*, flags: [O_WRONLY, O_RDWR, O_CREAT, O_TRUNC]}
      - {path: /usr/*, flags: [O_WRONLY, O_RDWR, O_CREAT, O_TRUNC]}
      - {path: /lib/*, flags: [O_WRONLY, O_RDWR, O_CREAT, O_TRUNC]}
      - {path: /etc/*, flags: [O_WRONLY, O_RDWR, O_CREAT, O_TRUNC]}
    syscalls:
      - ptrace
      - bpf
      - kexec_load
      - kexec_file_load
      - init_module
      - finit_module
      - delete_module
      - mount
      - umount2
      - pivot_root
      - chroot
      - acct
      - swapon
      - swapoff
      - userfaultfd
      - perf_event_open
      - io_uring_setup
      - io_uring_enter
      - io_uring_register
```

#### `META-INF/sbob/sbob-jvm.yaml`

```yaml
schemaVersion: "1.7.0"
runtimeKind: "HOTSPOT_AOT"
subject:
  jarName: "order-service-1.4.0.jar"
  containerJarPath: "/app/app.jar"
  unsealedArchiveSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  canonicalContentSha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
  entryClass: "com/acme/orders/OrderApplication"
  frameworkMetadata:
    framework: "spring-boot-aot"
    frameworkVersion: "4.2.0"
    aotInitializer: "com/acme/orders/OrderApplication__ApplicationContextInitializer"
  analysisJdk:
    version: "25.0.5"
    os: "linux"
    arch: "amd64"

runtimeInvariants:
  requiredRuntimeProperties:
    spring.aot.enabled: "true"
  runtimePropertiesResourcePaths: ["BOOT-INF/classes/spring.properties", "spring.properties"]
  forbidJvmAotAndAppCdsCache: true
  allowedPackagingLayouts: ["FAT_JAR"]
  requireReadOnlyAppRootMount: true
  landlockTsyncPolicy: "REQUIRE_TSYNC_FOR_PATH_SCOPED_K1"
  requirePerfDataDisabled: true
  profilePolicy: "CONFIG_ONLY"
  compiledActiveProfiles: []
  forbidExternalLoaderPath: true
  forbidFileLoggingOverride: true

classUniverse:
  loaderDigestPath: "META-INF/sbob/sbob-loader.sha256"
  loaderDigestSha256: "1f3e5d7c9b0a2468ace02468ace13579bdf13579bdf02468ace9876543210fed"
  allowlistPath: "META-INF/sbob/sbob-classes.allow"
  allowlistSha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
  proxyAllowlistPath: "META-INF/sbob/sbob-proxies.allow"
  proxyAllowlistSha256: "7c4a8d09ca3762af61e59520943dc26494f8941b58eb958c0e777d6b5e2f9103"
  phase0PreInitClasses:
    - "io/netty/channel/epoll/Epoll"
  hiddenClassLambdaHosts:
    - "com/acme/orders/service/PricingService"
  allowedJdkHiddenClassCallers:
    - "java/lang/invoke/InnerClassLambdaMetafactory"
    - "java/lang/invoke/InvokerBytecodeGenerator"
    - "java/lang/invoke/BoundMethodHandle$Factory"
    - "java/lang/invoke/MethodHandleImpl$BindCaller"
    - "java/lang/invoke/MethodHandleProxies"
    - "java/lang/invoke/StringConcatFactory"
    - "java/lang/invoke/SwitchBootstraps"
    - "jdk/internal/reflect/MethodHandleAccessorFactory"

jdkModules:
  appJdkModules: ["java.base", "java.logging", "java.sql", "jdk.unsupported"]
  jlinkModules: ["java.base", "java.instrument", "java.logging", "java.management", "java.sql", "jdk.crypto.ec", "jdk.management", "jdk.unsupported"]

nativeLibraries:
  startupScratchUnpack: true
  bundledLoadAllowed:
    - entryPath: "META-INF/native/libnetty_transport_native_epoll_x86_64.so"
      sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
      jniSummaryCatalogId: "io.netty:netty-transport-native-epoll:4.2"

processEffects:
  required:
    - JVM_EFFECT_NET_BIND_LISTEN
    - JVM_EFFECT_NET_ACCEPT
    - JVM_EFFECT_NET_CONNECT_TCP
    - JVM_EFFECT_NET_DATAGRAM
    - JVM_EFFECT_FS_READ
    - JVM_EFFECT_FS_WRITE_MUTATE
    - JVM_EFFECT_NATIVE_LIB_LOAD
  absentAndDenied:
    - JVM_EFFECT_PROCESS_EXEC
    - JVM_EFFECT_NET_UNIX_SOCKET
    - JVM_EFFECT_FFI_DOWNCALL
    - JVM_EFFECT_JVM_ATTACH_JMX
    - JVM_EFFECT_IO_URING
  steadyStatePostStartupDrop:
    - JVM_EFFECT_NET_BIND_LISTEN
    - JVM_EFFECT_FS_WRITE_MUTATE
    - JVM_EFFECT_NATIVE_LIB_LOAD

scopedEntrypoints:
  - id: "com/acme/orders/ai/MarkdownSanitizer#clean(Ljava/lang/String;)Ljava/lang/String;"
    triggerType: "SPRING_AI_TOOL"
    executionModel: "DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS"
    handlerEffects: []
    envelopeEffects: []
    deniedEffects:
      - JVM_EFFECT_PROCESS_EXEC
      - JVM_EFFECT_NET_BIND_LISTEN
      - JVM_EFFECT_NET_ACCEPT
      - JVM_EFFECT_NET_CONNECT_TCP
      - JVM_EFFECT_NET_DATAGRAM
      - JVM_EFFECT_NET_UNIX_SOCKET
      - JVM_EFFECT_FS_READ
      - JVM_EFFECT_FS_WRITE_MUTATE
      - JVM_EFFECT_NATIVE_LIB_LOAD
      - JVM_EFFECT_FFI_DOWNCALL
      - JVM_EFFECT_JVM_ATTACH_JMX
      - JVM_EFFECT_IO_URING

audit:
  appliedWaivers: []
  boundedLibraryEscapes: []
```

#### `META-INF/sbob/sbob-seal.yaml`

```yaml
schemaVersion: "1.5.4"
sbobSpecVersion: "0.4.0"
subject:
  jarName: "order-service-1.4.0.jar"
  canonicalContentSha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
artifacts:
  - path: "META-INF/sbob/sbob.base.yaml"
    role: "sbob-runtime-profile-base"
    sizeBytes: 2450
    sha256: "9b1d4c8e7a2f03516c8d9e4f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
  - path: "META-INF/sbob/sbob-jvm.yaml"
    role: "sbob-jvm-companion"
    sizeBytes: 3012
    sha256: "5e8f1a3c9d0b246813579bdf02468ace13579bdf02468ace13579bdf02468ace"
  - path: "META-INF/sbob/sbob-classes.allow"
    role: "jvm-class-allowlist"
    sizeBytes: 386952
    sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
  - path: "META-INF/sbob/sbob-proxies.allow"
    role: "jvm-proxy-allowlist"
    sizeBytes: 164
    sha256: "7c4a8d09ca3762af61e59520943dc26494f8941b58eb958c0e777d6b5e2f9103"
  - path: "META-INF/sbob/sbob-loader.sha256"
    role: "spring-boot-loader-digests"
    sizeBytes: 4120
    sha256: "1f3e5d7c9b0a2468ace02468ace13579bdf13579bdf02468ace9876543210fed"
```

---

## 5. Module Layout, Quick-Start & Mandatory Acceptance Suite

### 5.1 Gradle Module Layout (Kotlin `2.4.21` / Gradle `9.9.4` / JDK `25`)

* `:sbob:annotations` (`dev.mazewall:sbob-annotations`) — Zero-dependency `CLASS`-retention Java annotations (`@SbobReflectiveCaller`, `@SbobScope`) with compiled `module-info.java` (`dev.mazewall.sbob.annotations`).
* `:sbob:schema` (`dev.mazewall:schema`) — Kotlin data models (`schemaVersion: "1.7.0"`, universal `Subject.{entryClass, frameworkMetadata}`, `RuntimeInvariants.{requiredRuntimeProperties, runtimePropertiesResourcePaths, forbidExternalLoaderPath, forbidFileLoggingOverride, minClassfileMajor, maxClassfileMajor, requiresPreviewFeatures, requiresNativeAccess, forbidImplicitJvmEnvOptions}`, `EnvironmentContract`, `PackagingLayout.CLASSPATH_DIR`, `SbobLibraryManifest`, `TriggerType.AI_TOOL`), deterministic SBoB `0.4.0` YAML/JSON codecs (`snakeyaml-engine 3.2`), `Sha256` (`^[0-9a-f]{64}$`), `SbobPatternRenderer` (Appendix A), `RuntimeProfileDocument`, `SbobJvmProfile`, `SbobSealManifest`, optional Chapter 5 `SbobBundleManifest`, `SbobWaivers`, `JvmEffect` (`12`), `ExitCode` (`10`–`25`, including `ERR_MISSING_ENTRYPOINT_CONTRACT` and `ERR_UNSUPPORTED_FRAMEWORK_CONTRACT`), Go `sbob-go` conformance harness, and compiled `module-info.java` (`dev.mazewall.sbob.schema`).
* `:sbob:core` (`dev.mazewall:sbob-core`) — Framework-agnostic offline 5-stage static engine (`ClasspathUniverse` with `FatJarUniverse` [plain, shaded, Multi-Release, and nested-launcher JARs] + `ExplodedAotUniverse` [Path A & `CLASSPATH_DIR`], `SbobFrameworkAdapter` SPI + `FrameworkAdapterRegistry` via `ServiceLoader`, `UniversalEntrypointExtractor`, `EnvAndRuntimeContractScanner`, `SbobIoSurface`, `LibrarySbobGenerator`, `ClasspathDirSealer`, `ObserveReportIngestor`, `CallGraphView`, `ContractValidator`, `JdkRuntimeIndex`, `ReachabilityMetadataParser`, `ClassStructureTypeExtractor`, `LoggingConfigAnalyzer` [`logback.xml` / `log4j2.xml`], `RtaCallGraphEngine`, `UnsoundnessGuard`, `SinkCatalog`, `JniLibraryCatalog`, `CapabilityProjector`, `JarSealer`, `NativeBinarySealer`, `SealVerifier` with `archiveRuntimeProperties`) with compiled `module-info.java` (`dev.mazewall.sbob.core`, declaring `uses dev.mazewall.sbob.core.SbobFrameworkAdapter;`).
* `:sbob:graalvm-feature` (`dev.mazewall:sbob-graalvm-feature`) — GraalVM Path B `Feature.afterAnalysis` (`SbobNativeImageFeature`, `SvmCFunctionSinkCatalog`, `MazewallForeignAccessFeature`, `RtaVsPointsToBenchmark`) — see [proposal-sbob-graalvm-native.md](proposal-sbob-graalvm-native.md).
* `:sbob:runtime` (`dev.mazewall:sbob-runtime`) — Runtime lockdown coordinator (`SbobPolicyCompiler`, `SbobKernelLockdown`, `ArchiveLayoutDetector` [`FAT_JAR`, `EXTRACTED_LAUNCHER`, single/multi-entry/wildcard `CLASSPATH_DIR` with `ST_RDONLY` enforcement], `BytecodeGuardEngine` [evaluates `APP_CLASSLOADER` directly against `allowedClasses` / `allowedProxyTuples` when `loaderClassDigests` is empty, or enforces recorded loader SHA-256 digests when nested], `NativeLibraryLoadGuard`, `JvmRuntimeFlagValidator` [universal `requiredRuntimeProperties` + `forbidImplicitJvmEnvOptions`], `SbobEnclaveRunner`, `ContainedThreadEnclaveExecutor`, `DryRunEnclaveExecutor`) with compiled `module-info.java` (`dev.mazewall.sbob.runtime`).
* `:sbob:agent` (`dev.mazewall:sbob-agent`) — HotSpot `-javaagent` bootstrap, ASM `ClassFile` guard, and `System.load` call-site rewriter (`SbobPremain`, `SbobAgent` passing `envVars` at Stage K0, `SbobClassFileTransformer`) plus live kernel `:sbob:agent:kernelCheck` (`SbobLiveKernelEnforcementIntegrationTest`), with compiled `module-info.java` (`dev.mazewall.sbob.agent`).
* `:sbob:spring-boot` (`dev.mazewall:sbob-spring-boot`) — `ServiceLoader`-registered `SpringBootAotFrameworkAdapter` (+ `SpringLoggingConfigAnalyzer` for `logback-spring.xml`, `log4j2-spring.xml`, and multi-document `application*.{properties,yml,yaml}`), Spring Boot 4 Stage K1 ratchet (`SbobStageK1AutoConfiguration`, `SbobAgentApplicationContextInitializer` via `META-INF/spring.factories` for AOT apps processed without `-javaagent`, `SbobStageK1RatchetListener` on `ApplicationReadyEvent` at `Ordered.HIGHEST_PRECEDENCE`, `SbobEnclaveDispatcher`, `SbobNativeBootstrap.engageFromSelfExecutable` / `SbobNativeApplicationContextInitializer`) plus live real Spring Boot 4.2 AOT + Tomcat + HikariCP + `org.xerial:sqlite-jdbc` `:sbob:spring-boot:integrationTest` (`SbobRealSpringBootJdbcIntegrationTest`).
* `:sbob:adapters` (`dev.mazewall:sbob-adapters`) — Thin `ServiceLoader`-registered build-time metadata adapters shipping `QuarkusFastJarFrameworkAdapter` (Gizmo/Arc `io.quarkus.runner.*`, `*_Bean`, `*_ClientProxy`) and `MicronautAotFrameworkAdapter` (`META-INF/micronaut/` and `META-INF/services/` bean definition & introspection descriptors), with zero custom annotation edge-case parsing.
* `:sbob:cli` (`dev.mazewall:sbob-cli`) — Standalone universal CLI (`generate`, `explain`, `reconcile`, `seal-jar`, `seal-classpath-dir`, `seal-native`, `generate-library`, `seal-library`, `attach-signature`, `verify-digest`, `benchmark-graalvm`, `print-jlink`) supporting `--entry-class` (with `--start-class` alias), `--classpath-dir`, `--observe-report`, `--baseline`, `--fail-on-escalation`, `--embed-framework-properties`, and repeatable `--adapter-jar <jar>`.
* `:sbob:gradle-plugin` (`dev.mazewall:sbob-gradle-plugin`) — Gradle plugin `dev.mazewall.sbob` wiring `java` `jar` by default (overridden by `bootJar` when `org.springframework.boot` is applied), exposing `entryClass`, `embedFrameworkProperties`, `observeReports`, `classpathDir`, `libraryModule`, `libraryVersion`, `libraryBaselineFile`, `failOnLibraryEscalation`, and `adapterClasspath` (backed by `sbobAdapter` configuration + lazy `runtimeClasspath` discovery of `META-INF/services/dev.mazewall.sbob.core.SbobFrameworkAdapter`), into `generateSbob`, `explainSbob`, `sinkSitesSbob`, `reconcileSbob`, `sealSbob`, `sealClasspathDirSbob`, `generateLibrarySbob`, `sealLibrarySbob`, `sealNativeSbob`, `generateGraalvmSbob`, and `printJlinkCommand`.

### 5.2 Mandatory Definition-of-Done Acceptance Fixtures (`1`–`12`)

1. **`fixture-sbob-v040-go-conformance`:** Validates emitted `sbob.base.yaml` documents (`FAT_JAR` pinned & fallback, `EXTRACTED_LAUNCHER`, `NATIVE_BINARY`) through pinned `github.com/k8sstormcenter/sbob-go/profile.Validate` (`Empty` `Extra` maps) and `sbob-go/match.{PathRegexp,ArgvRegexp,CompareExecArgs,Allowed}`.
2. **`fixture-contract-and-bytecode-versions`:** Non-AOT Fat JAR (`Exit Code 12`), `PropertiesLauncher` (`17`), outer signed JAR (`16`), Java 17 (`61`) in `BOOT-INF/classes/` (`20`), Java 8 (`52`) in `BOOT-INF/lib/` and Spring AOT CGLIB proxies (pass), archive-only `spring.properties` isolation across `processAot` & `test`, and `ExplodedAotUniverse` Path A parity.
3. **`fixture-aot-cache-and-layouts`:** `-XX:AOTCache` / `-XX:AOTMode=create` / `-XX:SharedArchiveFile` (`22`) vs. `-XX:AOTMode=off` (pass), archive-sealed `spring.aot.enabled=true` without CLI flag vs. `false` (`12`), `EXTRACTED_LAUNCHER` `ST_RDONLY` match (`21` on writable mount), thin extract / multi-CP rejection (`23`).
4. **`fixture-dead-gadget-and-reproducibility`:** Dead gadget/helper pruned from `C_AOT`, `JVM_EFFECT_PROCESS_EXEC` in `absentAndDenied`, byte-identical digests across calendar dates when `appliedWaivers` is empty.
5. **`fixture-two-stage-kernel-lock-and-real-spring-jdbc`:** Two-stage Stage K0 (`-javaagent` Landlock + Seccomp) + Stage K1 `ApplicationReadyEvent` (`Ordered.HIGHEST_PRECEDENCE`) ratchet verified both synthetically and end-to-end against a real Spring Boot 4.2 AOT + Tomcat + HikariCP + `sqlite-jdbc` Fat JAR (`:sbob:spring-boot:kernelCheck`, covering JDBC queries, enclave isolation, `/probe/exec`, and `/probe/poison`).
6. **`fixture-reflection-escape-vs-bound`:** Unannotated variable `Class.forName` (`14` + BFS witness), `@SbobReflectiveCaller` + metadata (pass), expired waiver (`19`).
7. **`fixture-unmodeled-jni-rejected`:** Unmodeled `ACC_NATIVE` fails (`15`), waived `JNI_NATIVE_SUMMARY` passes.
8. **`fixture-steady-state-drop-verified`:** Netty Epoll retains `NET_ACCEPT`, drops `NET_BIND_LISTEN` + `NATIVE_LIB_LOAD` + `/tmp` `FS_WRITE_MUTATE`, records `io/netty/channel/epoll/Epoll` in `phase0PreInitClasses`.
9. **`fixture-scoped-ai-tool`:** Service combining JDBC (`NET_CONNECT_TCP`) and an in-memory Spring AI `@Tool` denies all 12 effects on the tool while retaining process-wide `NET_CONNECT_TCP`.
10. **`fixture-sbob-tamper-rejected`:** `sbob-proxies.allow` mutation, `sbob-loader.sha256` mutation, extra entry under `META-INF/sbob/`, symlink in `EXTRACTED_LAUNCHER`, duplicate ZIP Central Directory entry all fail with `Exit Code 21`.
11. **`fixture-io-uring-zgc-and-jvm-file-flags`:** *(a)* default `io_uring` + socket-domain denial (`ENOSYS` / `EAFNOSUPPORT`); *(b)* Netty 4.2 `IoUringIoHandler` confinement (`IORING_REGISTER_RESTRICTIONS` + `fd == -1` block + `SqThread:` `Exit Code 24`); *(c)* Generational ZGC `-XX:+UseZGC` compatibility; *(d)* `Exit Code 25` runtime flag & `HotSpotDiagnosticMXBean` cross-check.
12. **`fixture-graalvm-path-a-vs-path-b`:** Builds a real minimal Spring Boot 4.2 AOT native binary via GraalVM `25.6.5.1` (`SbobNativeImageFeature` + `MazewallForeignAccessFeature`), asserts `Effects(Path B) ⊆ Effects(Path A)`, verifies FFM `RuntimeForeignAccess` downcalls, and verifies `W^X` `mmap(PROT_EXEC)` denial under `RuntimeProfile.NATIVE_IMAGE`.

### 5.3 Wave 5–8 Operational Decisions & Deferred Items

* **Operator guide & offline packaged consumer:** Published [sbob-spring-boot.md](../guides/sbob-spring-boot.md) and added `tests/consumers/sbob-plugin` executed via `:sbob:gradle-plugin:functionalTest` against locally published `:sbob:*` Maven artifacts.
* **`W2` path-scoped Stage K1 kernel floor:** Locked to **Linux 7.0+ (Landlock ABI v8+ `LANDLOCK_RESTRICT_SELF_TSYNC`)** under default `REQUIRE_TSYNC_FOR_PATH_SCOPED_K1`. `ALLOW_SECCOMP_FALLBACK_PRE_V8` is intentionally excluded from CLI and Gradle plugin defaults and reserved for test fixtures on pre-7.0 hosts.
* **Explicit enclave dispatch:** `@SbobScope` stays `@Retention(RetentionPolicy.CLASS)` build-time metadata only; runtime confinement uses explicit `SbobEnclaveDispatcher.execute(id, ...)` / `SbobEnclaveRunner.execute(id, ...)` rather than Spring AOP auto-interception.
* **Offline reachability metadata mirrors (`--metadata-repo` / `sbob.metadataRepos`):** Implemented across `:sbob:core`, `:sbob:cli`, and `:sbob:gradle-plugin`, supporting GraalVM catalog mirrors (`metadata/index.json` / unpacked `index.json` with `pom.properties` primary matching and corroborated Gradle-built JAR fallback matching) and flat overlay directories, failing closed (`Exit Code 10`) on symlink escapes or invalid JSON.
* **Coordinate-matched library capability summaries (Wave 7, [ADR-007](../decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md)):** Replaced Wave 6 reactive/WebFlux Pass B heuristics with explicit `LibraryCapabilityPolicy` (`sbob-library-capabilities.yaml`, `--library-capabilities` / `--no-builtin-library-summaries`, `sbob.libraryCapabilities { allow(...); allowStartupOnly(...); disable(...) }`), built-in `library-capability-catalog.json`, offline repo `capability-summary.json` resolution, strict per-JAR provenance matching (primary-JAR Maven coord disambiguation against shaded `pom.properties`), and `audit.appliedLibrarySummaries` reporting while preserving full Pass A bytecode closure, app callback soundness, and explicit waiver effects.
* **Explainability & staging observe mode (Wave 8):** Added `SbobGenerator.explain`, `sbob explain` (`--format text|json`, `--output`, `--max-witnesses`), and cacheable Gradle `explainSbob` reporting per-effect startup/steady-state witness chains and unsummarized JAR suggestions; added strictly opt-in, non-enforcing `-javaagent` staging `kernelMode=observe` (`SbobObservationRecorder`, `observeReport=<file>`) logging deduplicated missing classes, proxies, hidden-class violations, and denied native libs with `suggestedReachabilityMetadata` without weakening `ENFORCE` or `DRY_RUN`.
* **Publishing:** All `:sbob:*` modules (including the standalone `dev.mazewall:sbob-agent:<version>:agent` classifier bundle and `dev.mazewall.sbob` plugin marker) are wired into GitHub Packages / Preview publishing and verified by `tests/consumers/preview`.
* **Spring stack fixtures:** `SbobRealSpringBootJdbcIntegrationTest` covers Jackson 3 JSON DTO records (`POST`/`GET /api/items`), `application/problem+json` `ProblemDetail`, and `EXTRACTED_LAUNCHER` (`jarmode=tools extract --launcher` + fail-closed `Exit Code 21` on writable mounts). `SbobRealSpringBootSecurityIntegrationTest`, `SbobRealSpringBootWebFluxIntegrationTest`, and `SbobRealSpringBootJpaIntegrationTest` add live confined coverage for Spring Security 7.2 (`@EnableMethodSecurity` + `@PreAuthorize`), Spring WebFlux + Reactor Netty 4.2 (Epoll native transport, no Tomcat, `PROCESS_EXEC` denied at ceiling with live `EXEC_BLOCKED`, steady-state `NET_BIND_LISTEN` and `NATIVE_LIB_LOAD` drops via Netty capability summaries), and Spring Data JPA + Hibernate ORM 7.4 + H2 (closed-world `NoOpBytecodeProvider` + offline metadata catalog for Hibernate persisters).
* **Deferred items:** Automated runtime syscall-set narrowing inside the static capability ceiling, cryptographic Sigstore certificate-chain/signature verification for `META-INF/sbob/sbob-seal.yaml.sigstore.json`, and live Linux 7.0+ verification of per-task `io_uring` `IORING_REGISTER_RESTRICTIONS` remain deferred.

### 5.4 Multi-Format Runtime Trace Ingestion & `--container` Selection

`SinkSiteReconciler` (`:sbob:core`) classifies and parses four runtime trace formats through a closed `RuntimeTraceFormat` enum, failing closed (`ExitCode.ERR_INVALID_CONFIGURATION`) on blank, malformed, empty-array, or unrecognized schemas:

1. **`PROFILE_DOCUMENT_V1`** — `:profiler` `ProfileDocument` v1 JSON (`behavior.stackProfile[]`).
2. **`JVM_ENRICHER_OBSERVATIONS`** — `mw-jvm-enricher` `DeltaDocument` (`containers[].observations[]`) or single-shot (`observations[]`).
3. **`KUBESCAPE_MERGED_ENRICHMENT`** — `mw-kubescape-merge` `EnrichmentDocument` (`workloads[].matched_observations[].observation` and `workloads[].unmatched_observations[]`).
4. **`IG_STACK_EVENTS`** — `mw-ig-enricher` NDJSON (`schema: "mw-ig-event.v1"`) and standard Inspektor Gadget `ig -o json` arrays or NDJSON (`k8s.containerName` / `runtime.containerName`, `fname`/`filename`/`fpath`, `flags`/`flagsRaw`, and `ustack` filtering native `lib+0x...` / non-Java frames).

Multi-container/multi-workload payloads require `--container <name>` (via `SinkSiteReconciler.reconcileTraceJson(manifest, json, containerName)`, CLI `sbob reconcile --container <name>`, or Gradle `reconcileSbob.containerName`) and fail closed when multiple distinct containers exist without a selector or when zero entries match the requested selector. `KubescapeEnrichmentDocumentParser` prefers exact `identity.container_name` matches before falling back to `partition_key`, `container_id`, or `pod_uid`.

### 5.5 Advisory Static Resilience Inventory (`ResilienceInventory` & `SbobResilienceAdapter`)

`SbobGenerator.resilienceInventory(universe, options, existingManifest)` (and CLI `sbob resilience-inventory --target <jar|dir> [--format json|text] [--output <file>]`) emits an advisory-only `ResilienceInventory` (`schemaVersion = 1`) that enforces `policyEligibility == false` in its constructor and JSON decoder. It is never consumed by `RuntimeProfileProjector`, `CapabilityProjector`, `AdmissionDraftSynthesizer`, `JarSealer`, or `ClasspathDirSealer`.

* **Fused Pass A scanner (`ResilienceBytecodeScanner`):** Hooked directly into `RtaPassRunner.analyzeMethod` (`!steadyStateNativeOnly`) without retaining a duplicate `Map<String, ClassModel>`. Detects declarative transactions (`@Transactional` from Spring, Jakarta, Javax, and Micronaut, including 1-level meta-annotations and superclass/interface declarations), programmatic transactions (`TransactionOperations`/`TransactionTemplate`, `TransactionalOperator`, JDBC `Connection.setAutoCommit(false)` preceded by `iconst_0`, R2DBC `Connection.beginTransaction`, JPA `EntityTransaction.begin`), `aload_0` self-invocation proxy bypasses (excluding `invokespecial`), private/final and non-public transaction bypasses, concurrency sites (`Thread`, virtual/platform builders, `Executors`, pool constructors, `CompletableFuture.*Async`, `@Async`, `@Scheduled`), and intra-procedural `CloseHygieneHint` for `APPLICATION` callers.
* **Propagation & tiering (`ResilienceInventoryBuilder`):** Uses a single `O(V + E)` reverse 5-bit mask worklist (`EXTERNAL_NETWORK_IN_TX`, `DISK_IO_IN_TX`, `NESTED_REQUIRES_NEW_IN_TX`, `ASYNC_DISPATCH_IN_TX`, `READ_ONLY_WITH_WRITE_SINK`), keeps `APPLICATION` and `LIBRARY_BOUNDARY` entries in primary lists, and rolls `LIBRARY_INTERNAL` sites into `libraryInternalCountsByJar`.
* **Optional SPI (`SbobResilienceAdapter`):** Loaded via `ServiceLoader`; `:sbob:adapters` registers `SpringAotResilienceAdapter` to filter Spring AOT synthetic glue, include `@Transactional` and stereotype beans, and exclude `@Configuration` classes unless method-annotated with `@Transactional`.

### 5.6 Offline Resilience Coverage Reconciler (`ResilienceCoverageReconciler` & `ResilienceCoverageReport`)

`ResilienceCoverageReconciler.reconcile(inventory, eventFiles)` (and CLI `sbob resilience-coverage --inventory <json> [--events <jsonl>]... [--format json|markdown] [--output <file>]`) reconciles a static `ResilienceInventory` against one or more `kernelhound-resilience-events-{pid}.jsonl` files into a strictly advisory `ResilienceCoverageReport` (`schemaVersion = 1`, `policyEligibility == false` enforced in `init` and strict JSON decoding).

* **Strict event parsing (`ResilienceEventLogParser`):** Parses the 6-record JSONL protocol (`scope_open`, `scope_close`, `observation`, `fault_delivered`, `violation`, `session_end`) using `kotlinx-serialization-json`; rejects missing/unreadable files, malformed lines, `schemaVersion != 1`, `policyEligibility == true`, and unknown event types with `ExitCode.ERR_INVALID_INPUT` (`10`).
* **Shared frame matching (`FrameMatchingSupport`):** Extracts `isJdkFrame`, `frameKey`, `fullFrameSignature`, `methodKey`, and `normalizeClass` from `SinkSiteReconciler` so both reconcilers share identical `bci = -1` and 5-state witness attribution semantics (`SCOPED_WITNESS`, `SHARED_ASYNC_WITNESS`, `UNATTRIBUTED_AMBIENT`, `JDK_IMPLICIT_PLUMBING`, `OUT_OF_MODEL_ESCAPE`).
* **Domain precedence & fail-closed reporting:**
  * Empty `eventFiles` marks all domains `UNRECORDED` (never clean).
  * **Resources:** `LEAK_DETECTED > INCOMPLETE_OVERFLOW > LEAK_CHECKED_CLEAN > EXERCISED_UNCHECKED > UNEXERCISED` (plus `AMBIGUOUS_SITE` when `bci = -1` matches multiple sibling sites), tracking `observedFaultErrnos` and `cleanOnHappyPathOnly`.
  * **Transactions:** `FAULT_INJECTED_VIOLATION > HAPPY_PATH_VIOLATION > FAULT_INJECTED_CLEAN` (requires root frame on dynamic stack, confirmed fault delivery, zero violations in `scopeId`, and non-truncated log) `> SLICE_SINK_FAULTED_ONLY > EXERCISED_HAPPY_PATH_ONLY > UNEXERCISED > UNRECORDED`.
  * **Concurrency & threads:** `ConcurrencySite` stays `STATIC_ONLY` or `UNEXERCISED`; suite-level `ThreadLeakSummary` reports `platformThreadCheck` and `nativeThreadCheck` (`LEAK_DETECTED | INCOMPLETE_OVERFLOW | CHECKED_CLEAN | UNCHECKED | UNRECORDED`).
  * Emits deterministic `ResilienceRecommendation` entries sorted by `(priorityRank ASC, domain ASC, siteId ASC)` and deterministic JSON/Markdown outputs.
