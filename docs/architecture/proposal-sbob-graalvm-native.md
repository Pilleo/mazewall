---
status: proposal
owner_packages: ["io.mazewall.sbob.core", "io.mazewall.sbob.graalvm", "io.mazewall.sbob.runtime", "io.mazewall.sbob.spring", "io.mazewall.platform"]
last_verified: 2026-12-21
---

# GraalVM Native Image SBoB Architecture (Path A & Path B)

* **Document ID:** `docs/architecture/proposal-sbob-graalvm-native.md`
* **Companion Spec:** [proposal-sbob-static-generator.md](proposal-sbob-static-generator.md) (v1.5.4 baseline)
* **Qualified Toolchain Reference:** GraalVM Community `25.6.5.1+2.1` (`native-image 25.0.5.1`, JDK 25 FFM enabled by default, `Linux x86_64`)

## 1. Strategic Foundation

`org.graalvm.buildtools.native` feeds off the **exact same `processAot` output** (`*__ApplicationContextInitializer`, `*__BeanDefinitions`, `*__Autowiring`, and unified `reachability-metadata.json`) that `:sbob:core` already analyzes for HotSpot AOT Fat JARs.

Crucially, projecting program behavior at the **JDK semantic boundary (`JVM_EFFECT_*`)** rather than disassembling compiled ELF machine code bypasses the primary failure modes of binary-level syscall extractors (`sysfilter` / `Egalito`) on GraalVM binaries: `:sbob:core` and `:sbob:graalvm-feature` never have to reconstruct non-standard SubstrateVM stack frames or untangle `glibc`'s internal indirect function-pointer tables just to determine whether a workload spawns subprocesses or mutates files.

---

## 2. Two Complementary Integration Paths

Because `:sbob:schema`, `SinkCatalog`, `AotBeanGraphExtractor`, `LoggingConfigAnalyzer`, and the dual-YAML contract are runtime-agnostic, `:sbob:core` supports GraalVM Native Image Spring Boot apps through **both** integration points:

### Path A — Pre-Native AOT Classpath Mode (Minimal Delta, Fast CI Feedback)

`:sbob:core` executes immediately after `processAot` / `compileAotJava`, **before** `nativeCompile` launches. Developers receive complete SBoB `0.4.0` emission and fail-closed escape checks (`Exit Codes 10–20`) in seconds instead of waiting minutes and multi-gigabyte RAM spikes for `native-image` linking.

- **Packaging difference:** Rather than reading a repackaged `BOOT-INF/` Fat JAR, `nativeCompile` consumes **exploded `main` + `aot` class/resource directories plus `runtimeClasspath` JARs**.
- **Design solution:** Stage 1 (`ClasspathUniverse`) provides `ExplodedAotUniverse` alongside `FatJarUniverse`, enforcing identical split classfile-version gates (`BOOT-INF`/exploded app classes `[65, 69]`, dependency JARs `<= 69`), Multi-Release overlays, AOT initializer validation, and `reachability-metadata.json` parsing.

### Path B — Hosted `Feature.afterAnalysis` Points-To Precision Oracle

Implemented in `:sbob:graalvm-feature` (`SbobNativeImageFeature`), a hosted `org.graalvm.nativeimage.hosted.Feature` hooks `afterAnalysis(AfterAnalysisAccess)` once SubstrateVM finishes context-sensitive points-to analysis and framework `Feature` hooks:

- Reads `com.oracle.svm.hosted.FeatureImpl$AfterAnalysisAccessImpl.getUniverse()` (`AnalysisUniverse`, requiring `-J--add-exports=org.graalvm.nativeimage.builder/com.oracle.svm.hosted=ALL-UNNAMED` and `-J--add-exports=jdk.internal.vm.ci/jdk.vm.ci.meta=ALL-UNNAMED` on `native-image` for hosted SPI access and `ResolvedSignature` JVMCI type erasure).
- Extracts object-class types (`AnalysisType.isReachable()` / `isInstantiated()`, filtering primitives and arrays), invoked methods (`AnalysisMethod.isImplementationInvoked()` / `isReachable()`), and outgoing call edges via `AnalysisMethod.getInvokes()` / `InvokeInfo.getAllCallees()` (GraalVM 25 points-to leaves `PointsToAnalysisMethod.implementationInvokedBy` null by default unless `startTrackInvocations()` is active, so `AnalysisMethod.getCallers()` throws `NullPointerException`), adapting them directly to `:sbob:core`'s shared **`CallGraphView`** interface (`PointsToGraphSnapshot`) instead of running Stage 3's RTA worklist.
- `GraalBytecodeSinkLookup` + `GraalNativeCatalog` maintain Path A parity for all 6 built-in JNI models (`epoll`, `io_uring`, `unix-common`, `quic`, `macos` DNS, Tomcat APR), the `CleanerJava24Linker$Holder#<clinit>()V` built-in FFI exemption, jump-target-aware `RandomAccessFile` / `FileChannel` mode checks, JDK supertype sink resolution, and `InvokeDynamicInstruction` / `ConstantInstruction` (`DirectMethodHandleDesc`) sink scanning.
- Waiver dates fail closed inside both `fromUniverseData` and `generateResult`, `sbob-jvm.yaml` records only actually-applied waivers (with `coveredMethods` for wildcards), `phase0PreInitClasses` includes `NetUtil` and matched JNI waiver pre-init classes, and `SbobNativeImageFeature.afterAnalysis` fails closed with `ERR_INVALID_CONFIGURATION` when `sbob.graalvm.outputDir` is set without `sbob.graalvm.classesDirs` or a SubstrateVM `AfterAnalysisAccessImpl`.
- Feeds `PointsToGraphSnapshot` directly into Stage 4 (`UnsoundnessGuard`) and Stage 5 (`CapabilityProjector` + `RuntimeProfileProjector`).
- **Empirical Precision Benchmark (`RtaVsPointsToBenchmark` / Fixture 12):** Running Path B against Path A in CI continuously measures RTA over-approximation and enforces the soundness invariant `Effects(Path B) <= Effects(Path A)`.
- **Live GraalVM 25 Integration Test (`LiveGraalVmNativeImageTest` / `:sbob:graalvm-feature:liveGraalvmTest`):** Tagged `@Tag("live-graalvm")` and excluded from default `test`/`check` (CI runners without GraalVM 25 run `GraalVm25LiveDistributionAuditTest` / Path B unit tests cleanly); when run against GraalVM 25, compiles an exploded AOT fixture app through live `native-image` with `MazewallForeignAccessFeature,SbobNativeImageFeature`, seals the resulting ELF64 executable with `NativeBinarySealer`, verifies & executes the sealed binary, and rejects a 1-byte `.text` tamper with `ERR_SBOB_INTEGRITY_VERIFICATION_FAILED`.

---

## 3. Layer Comparison Matrix (HotSpot v1.5.4 vs. GraalVM Native Image)

| Layer | HotSpot AOT Fat JAR (`v1.5.4`) | GraalVM Native Image Adaptation |
| --- | --- | --- |
| **Static Analysis Core & Schema** | `sbob.base.yaml` (v0.4.0) + `sbob-jvm.yaml`, `JVM_EFFECT_*`, Pass A / Pass B split, `ScopedEntrypoints` local RTA, `LoggingConfigAnalyzer`. | **Reused intact** (`sbob-jvm.yaml` sets `runtimeKind: GRAALVM_NATIVE`, omits HotSpot-only classloader/agent fields). |
| **In-Process Bytecode Guard** | `-javaagent` `ClassFileTransformer`, `POISON_CLASS`, `sbob-classes.allow`, `sbob-proxies.allow`, `sbob-loader.sha256`, hidden-class checks, Leyden/AppCDS guards. | **Dropped.** SubstrateVM compiles a closed world with no runtime bytecode classloader; proxies and lambdas emit as fixed native code at build time. |
| **Executable Memory (`W^X`)** | `mmap` / `mprotect(PROT_EXEC)` stays open in Seccomp for HotSpot's C1/C2 JIT code cache (`RuntimeProfile.HOTSPOT_JIT`). | **Locked down:** Unless Truffle guest-language JITs are embedded, Stage K0/K1 Seccomp denies `mmap` and `mprotect` requesting `PROT_EXEC` via `RuntimeProfile.NATIVE_IMAGE`, blocking runtime shellcode staging in memory. |
| **Container `spec.execs`** | Allows `/*/bin/java` with `⋯⋯` flag wildcards + broad `spec.subtract.execs` rules for `/tmp`, `-cp`, `-javaagent`, `@argfile`. | **Much tighter:** Single compiled binary path (e.g., `/app/order-service`) in a distroless/chiseled image with no `java` launcher or classpath flags. |
| **Stage K0 & K1 Kernel Hooks** | Stage K0 in `-javaagent` `premain`; Stage K1 on root `ApplicationReadyEvent` (`Ordered.HIGHEST_PRECEDENCE`). | **Stage K0 moves** to an early binary startup hook (`VMRuntime` / `main()` / `SpringApplicationRunListener.starting()` calling shared `SbobKernelLockdown`); **Stage K1** reuses the exact same `SbobStageK1RatchetListener`. |
| **Artifact Sealing & Integrity** | `META-INF/sbob/*` inside Fat JAR + `canonicalContentSha256` over non-SBoB ZIP entries (`FAT_JAR` / `EXTRACTED_LAUNCHER`). | Embed `META-INF/sbob/*` as read-only binary resources or a `.note.sbob` ELF section (`objcopy --add-section`), hashing ELF load segments / GNU Build ID. |

---

## 4. Four Concrete Engineering Deltas

All four integration seams are built directly into Mazewall's module architecture so HotSpot work never requires later refactoring:

### 4.1 Abstract `ClasspathUniverse` + SubstrateVM `@CFunction` Sinks (Path B)

- Stage 1 depends exclusively on `ClasspathUniverse` (`FatJarUniverse` vs. `ExplodedAotUniverse`).
- Under **Path A**, bytecode analysis against `jrt:/` uses `:sbob:core`'s existing OpenJDK 25 `SinkCatalog` unchanged because GraalVM's POSIX substitutions sit below `Files.*`, `Net.*`, and `ProcessBuilder`.
- Under **Path B** (`Feature.afterAnalysis`), SubstrateVM has already replaced `java.base` native methods (`ProcessImpl`, `UnixNativeDispatcher`) with `@TargetClass` / `@Substitute` methods calling `com.oracle.svm.core.posix.headers.*` `@CFunction` leaves. `:sbob:graalvm-feature` pairs `OpenJDK SinkCatalog` with **`SvmCFunctionSinkCatalog`**, mapping verified GraalVM `25.6.5.1` POSIX headers (`Unistd`, `Fcntl`, `Dlfcn`, `Dirent`, `Mman`, `linux.LinuxStat`, `PosixNativeLibrarySupport`, `PosixProcessPropertiesSupport`, `PosixPerfMemoryProvider`) cleanly onto the 12 `JVM_EFFECT_*` domains (and failing closed with `Exit Code 15` on unmodeled native leaves).

### 4.2 Decouple Stage K0 Out of `premain` (`SbobKernelLockdown` & Self-Verifying Native Bootstrap)

Native executables ignore `-javaagent`. Stage K0 kernel enforcement (`ADR-001` order: platform-thread check → Landlock → `PR_SET_NO_NEW_PRIVS` → `landlock_restrict_self` → [optional `io_uring_register(-1)`] → Stage K0 `seccomp(TSYNC)`) lives inside `:sbob:runtime`'s shared **`SbobKernelLockdown`** with zero `java.lang.instrument` coupling:
- **HotSpot AOT:** Invoked from `:sbob:agent` `SbobAgent.premain(...)` with `RuntimeProfile.HOTSPOT_JIT`.
- **GraalVM Native Image:** Invoked from a `main()` / startup hook via **`SbobNativeBootstrap.engageFromSelfExecutable(...)`** (verifying `/proc/self/exe` `.note.sbob` or symlink-resolved `<realPath>.sbob-seal` sidecar via `SealVerifier.loadVerifiedNativeBinary` before engaging Stage K0) or registered directly via **`SbobNativeApplicationContextInitializer`** (`ApplicationContextInitializer`) with `RuntimeProfile.NATIVE_IMAGE` (enabling `W^X` `PROT_EXEC` denial).

### 4.3 Pre-Register Mazewall's JDK FFM Downcalls for Native Image

GraalVM 25 supports JDK FFM on Linux `x86_64` and `aarch64` (enabled by default), though it cannot dynamically synthesize ABI downcall stubs at runtime. `:platform` centralizes all `FunctionDescriptor` + `Linker.Option.captureCallState("errno")` descriptors in `PlatformDowncallCatalog`, and `:sbob:graalvm-feature` ships **`MazewallForeignAccessFeature`** (`Feature.duringSetup`):
- Calls `RuntimeForeignAccess.registerForDowncall(descriptor, options...)` for every `:platform` downcall (`seccomp`, `prctl`, `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, `statfs`, `io_uring_register`, `socket*`, `openat*`, etc.).
- Emits corresponding declarative `"foreign"` `reachability-metadata.json` and requires `--enable-native-access=io.mazewall.platform` (or `ALL-UNNAMED`) at image build time.

### 4.4 Account for SubstrateVM Monitoring & GC in Write Profiles

SubstrateVM has no `/tmp/hsperfdata_*` shared-memory file by default, and its default SerialGC uses anonymous `mmap` without `memfd_create`. However, if an image is built with `--enable-monitoring=jfr,heapdump`, the compiled native executable accepts `-XX:+FlightRecorder`, `-XX:StartFlightRecording`, and `-XX:+HeapDumpOnOutOfMemoryError` flags that write files from SubstrateVM's runtime layer. Therefore `SbobKernelLockdown`'s runtime file-writer flag check (`Exit Code 25`, `RuntimeMXBean#getInputArguments()`) executes on native startup arguments identically to HotSpot under Write Profiles W0 and W1.

### 4.5 Native Binary Sealing & Verification (`NativeBinarySealer`, `SealVerifier`)

After `nativeCompile` links an ELF64 executable, `NativeBinarySealer` rebinds the pre-native SBoB bundle (`sbob.base.yaml`, `sbob-jvm.yaml`, `sbob-classes.allow`, `sbob-proxies.allow`, empty `sbob-loader.sha256`, and `sbob-seal.yaml`, requiring `runtimeKind: GRAALVM_NATIVE` and `PackagingLayout.NATIVE_BINARY`) to the ELF64 binary's invariant `SBOB-ELF64-V1` SHA-256 (`canonicalContentSha256`):

- **Invariant Digest (`Elf64Support`):** Computes SHA-256 over the 64-byte ELF header (with section-table metadata `[40, 48)` `e_shoff` and `[60, 64)` `e_shnum`/`e_shstrndx` zeroed), the program header table, and every `PT_LOAD`, `PT_DYNAMIC`, and `PT_INTERP` segment (masking any overlap with those section-table header bytes). Because `objcopy --add-section .note.sbob=... --set-section-flags .note.sbob=readonly,noload` appends a non-ALLOC section outside `PT_LOAD` and updates only section-table metadata and `.shstrtab`, `canonicalBinarySha256` is identical before sealing, after embedding `.note.sbob`, and across re-sealing—while any 1-byte mutation in `.text` or another loaded segment breaks verification (`Exit Code 21`).
- **Dual Delivery Modes:**
  1. **Embedded ELF Section (`EMBEDDED_ELF_SECTION`, default):** Packages the 6 `META-INF/sbob/` artifacts into a deterministic ZIP stored inside `.note.sbob` via `objcopy` (fails cleanly with `Exit Code 10` suggesting `--detached-seal` when `objcopy` is unavailable). `Elf64Support` rejects `SHF_ALLOC`, `SHT_NOBITS`, duplicate `.note.sbob` sections, or segments overlapping `PT_LOAD`.
  2. **Detached Sidecar (`DETACHED_SIDECAR`):** Writes the identical deterministic ZIP to `<binary>.sbob-seal` (or an explicit `--detached-seal <file>`).
- **Fail-Closed Verification (`SealVerifier.verifyNativeBinary`):** Resolves `/proc/self/exe`-style symlinks on `binaryPath` when locating default `<realPath>.sbob-seal` sidecars while still rejecting symlinked sidecars themselves, enforces ZIP Central-Directory vs. Local-File-Header consistency and closed `META-INF/sbob/` membership, and verifies all five digest links plus the ELF64 `SBOB-ELF64-V1` digest. Exposed via CLI (`sbob seal-native`, `sbob verify-digest --native-binary`), Gradle (`sealNativeSbob`), and Spring Boot (`SbobNativeBootstrap.engageFromSelfExecutable`).
