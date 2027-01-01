---
status: proposal
owner_packages: ["dev.mazewall.sbob.core", "dev.mazewall.sbob.cli", "dev.mazewall.sbob.gradle"]
last_verified: 2027-01-01
---

# SBoB Offline Dependency & Container Image X-Ray (`sbob xray`) — Design Specification

* **Document ID:** `docs/architecture/proposal-sbob-dependency-xray.md`
* **Status:** Approved
* **Related Specs & ADRs:** [proposal-sbob-static-generator.md](proposal-sbob-static-generator.md), [proposal-sbob-scope-suitability.md](proposal-sbob-scope-suitability.md), [security-model.md](security-model.md)
* **Touched Modules:** `:sbob:core`, `:sbob:cli`, `:sbob:gradle-plugin`

---

## 1. Intent & Why

MazeWall's Linux runtime confinement (`:enforcer`, `:portals`, `:sbob:agent`) has steep day-1 adoption requirements (Linux `x86_64`, JDK 25 runtime, cluster `Localhost` seccomp, and AOT/closed-world app contracts). To make MazeWall immediately playable, promotable, and useful to everyday Java teams (Maven, Gradle, Bazel, classic non-AOT Spring Boot, Tomcat WARs, third-party vendor images like Keycloak/Kafka/Jenkins), we need a zero-friction, 100% offline **Dependency & Container Image X-Ray (`sbob xray`)**.

Pointing `sbob xray` at any ready Docker/OCI container image, unpacked rootfs, fat JAR, library/plugin JAR, or directory of JARs produces a shareable **"Capability Nutrition Label"** (`text`, `markdown`, `json`, or a self-contained offline interactive `html` card) that:
1. Reveals what every bundled JVM artifact can actually do at the OS boundary (`PROCESS_EXEC`, `NET_*`, `FS_WRITE`, native `.so`/JNI/FFM, env/secret reads, `<clinit>` auto-run sinks, Gradle plugin / annotation processor / `-javaagent` hooks, and container `ENTRYPOINT`/`-javaagent`/`USER` posture).
2. Is **vocally transparent** about every case where static bytecode analysis **cannot** guarantee complete results and why — directly showing where static visibility ends and where MazeWall runtime confinement takes over.
3. Builds the exact reusable scanning core (`DependencyXrayScanner`, `OciImageReader`, `PosixTarReader`, `XrayReport`) that a future Capability Lockfile & CI PR-diff tool can layer directly on top of with zero throwaway work.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Universal offline inputs (zero new runtime dependencies):**
   - `--image <path>`: Docker archive (`docker save` / `podman save` `.tar` or `.tar.gz`), OCI Image Layout tarball (`.tar` / `.tar.gz`), or OCI Image Layout directory (`oci-layout` + `index.json` + `blobs/sha256/*`).
   - `--rootfs-dir <dir>`: Unpacked container root filesystem directory.
   - `--jar <path>`: Single library/plugin/agent JAR, WAR, or fat JAR (automatically decomposes nested `BOOT-INF/lib/*.jar`, `WEB-INF/lib/*.jar`, and `lib/*.jar` as individual artifacts alongside outer app classes when present).
   - `--dir <dir>`: Recursively discovers `*.jar`, `*.war`, and (when present outside JARs) loose `*.class` trees.
2. **Raw uncapped bytecode analysis (zero cache infra):**
   - Opens `JdkRuntimeIndex` once per invocation and reuses it across all discovered artifacts.
   - Runs raw uncapped bytecode analysis per artifact: passes `ResolvedLibrarySummaries.EMPTY` (never applies `library-capability-catalog.json` or embedded `sbob-library.yaml`, which could mask malicious minor bumps) and sets `disableBuiltinSuppressions = true` on `RtaPassContext` (bypassing `BytecodeLookupHelpers.isIsolatedTcbOrBuildTool`, `JniLibraryCatalog.findBuiltinFfi`, and `JniLibraryCatalog.findBuiltinForClass` / `resolveForNativeMethod` so every reported `JvmEffect` has a real bytecode witness and malicious dependencies cannot spoof MazeWall/Netty/Tomcat package names).
   - Handles Java 1.1–25 bytecode (major versions `45..69`), including Multi-Release JAR overlays (`META-INF/versions/<v>/`).
   - Streams container layers and materializes only JVM files (`*.jar`, `*.war`, non-JRE loose `*.class`) into a scoped temp directory deleted in `finally`, keeping heap usage small even on large multi-hundred-MB images.
3. **High-signal Java supply-chain & image posture findings:**
   - Artifact roles: `LIBRARY`, `APP_ARCHIVE`, `JVM_AGENT`, `ANNOTATION_PROCESSOR`, `GRADLE_PLUGIN`, `MAVEN_PLUGIN`, `SERVICE_PROVIDER`.
   - Witness-backed deterministic risk flags: `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `ENV_AND_EXEC_PAIR`, `BUILD_OR_AGENT_OS_HOOK`, `NATIVE_OR_FFI_CODE`, `DYNAMIC_CLASS_DEFINE`.
   - Lightweight **high-impact cross-JAR direct references**: identifies which other scanned artifacts holding high-impact OS/env/native capabilities (excluding benign `FS_READ`-only libraries like `slf4j-api`/`kotlin-stdlib`) each artifact directly references in bytecode.
   - Container `config.json` inspection (`ENTRYPOINT`, `CMD`, `USER`, `ENV` variable *names* only, redacted JVM flags from `JAVA_TOOL_OPTIONS`/`JAVA_OPTS`/`JDK_JAVA_OPTIONS`/`_JAVA_OPTIONS`/`CATALINA_OPTS`).
4. **Vocal, fail-closed Guarantee & Completeness Contract:**
   - Every output leads with an unmissable **`WHAT THIS X-RAY CANNOT GUARANTEE`** banner and `XrayCompleteness` (`COMPLETE_WITH_STATIC_LIMITATIONS` or `PARTIAL_UNVERIFIED`).
   - Strictly surfaces reflection blind spots (including `Method.invoke`, `Constructor.newInstance`, and constant-string `Class.forName` targeting JDK or external classes), native code opacity, dynamic env reads, non-JVM container files, ZIP hygiene fallbacks, and cross-JAR boundaries.
   - Fails closed on unsupported `zstd` / unreadable OCI layers or staging budget overflow (`ERR_UNSUPPORTED_PACKAGING_LAYOUT`, never bypassed by `--allow-partial`) and on `PARTIAL_UNVERIFIED` corrupt/encrypted/oversized JARs or unparseable classfiles (`ERR_SBOB_INTEGRITY_VERIFICATION_FAILED` unless `--allow-partial` is passed; always renders the diagnostic report first).
5. **Playable & shareable outputs (`text`, `markdown`, `json`, `html`):**
   - `text`: Crisp terminal Nutrition Label.
   - `markdown`: Copy-pasteable report for GitHub issues, PRs, READMEs, and blog posts.
   - `json`: Deterministic machine-readable payload for scripting and future lockfile/diff layers.
   - `html`: Self-contained zero-CDN offline single-file interactive X-Ray Card (classpath template `sbob/core/src/main/resources/dev/mazewall/sbob/core/xray-report.html` embedding safely escaped JSON + strict CSP + `document.createElement`/`textContent`-only DOM rendering, zero `innerHTML`, filterable by risk flag, OS effect, guarantee gap, role, and text search, with expandable `Class#method -> Sink` witnesses).

### Non-Goals
- No lockfile YAML format, baseline diffing, or Renovate escalation gates in v1 (subsequently layered via `sbob xray-diff` / `xrayDiffSbob`; see [proposal-sbob-xray-diff.md](proposal-sbob-xray-diff.md)).
- No `:sbob:schema` changes (`SbobJvmProfile.SCHEMA_VERSION` stays `"1.7.0"`).
- No persistent disk cache, remote cache, or daemon.
- No online Maven Central / Docker registry fetching (`--maven` / `--docker-pull`); strictly 100% offline.
- No third-party `zstd` or `commons-compress` dependency (pure `java.base` tar + `GZIPInputStream`).
- No framework-specific annotation parsing inside `:sbob:core`.

### Anti-Goals
- **Never** display "safe", "clean", or hide static blind spots when reflection, native code, dynamic env lookups, cross-JAR boundaries, or non-JVM image files exist.
- **Never** silently drop an unreadable OCI layer, corrupt/encrypted JAR, unsupported classfile version, or broken JVM symlink.
- **Never** leak container `ENV` secret values or `-Dkey=value` values into terminal, Markdown, JSON, or HTML outputs.
- **Never** introduce DOM XSS in `--format html` when scanning adversarial JARs with `<script>` or HTML metacharacters in class names, paths, coordinates, or container `ENTRYPOINT` strings.

---

## 3. Constraints

- **Zero new dependencies:** `:sbob:core`, `:sbob:cli`, and `:sbob:gradle-plugin` stay strictly on JDK 25 `java.base`, existing `snakeyaml-engine`, and `kotlinx-serialization-json`.
- **Module & ABI discipline (*engineering call*):** `:sbob:schema` is untouched (`SbobJvmProfile.SCHEMA_VERSION` stays `"1.7.0"`). Public X-Ray data models and `DependencyXrayScanner` live in `dev.mazewall.sbob.core` (additive `sbob/core/api/core.api` updates with binary-compatible secondary constructors); `:sbob:gradle-plugin` exposes additive `XraySpec`, `XraySbobTask`, `XrayDiffSbobTask`, and `SbobExtension.xray` in `sbob/gradle-plugin/api/gradle-plugin.api`.
- **Zero reflection & deterministic output:** Uses `java.lang.classfile` and manual/kotlinx JSON serialization; all artifact lists, effects, witnesses, and guarantee gaps are canonically sorted across runs and OSes.
- **Security & PITest hygiene:** Archive/image readers (`PosixTarReader`, `OciImageReader`) enforce strict size/entry/path-traversal bounds and are added to `:sbob:core`'s PITest mutation targets alongside `ZipHygieneScanner`.

---

## 4. Approaches Considered

1. **Approach 1 (Rejected in favor of 2): Pure Offline CLI `sbob xray` (`text | markdown | json` only).**
   - Same core scanning engine in `:sbob:core` + `:sbob:cli`, without `--format html`.
   - *Trade-off:* Slightly smaller diff, but lacks a visually playable, filterable, screenshot-ready artifact for demonstrating and promoting MazeWall.
2. **Approach 2 (Selected): Approach 1 + Self-Contained Static HTML X-Ray Card (`--format html`).**
   - Adds a ~25-line Kotlin renderer around a single classpath template (`xray-report.html`) that embeds the already-serialized deterministic JSON payload safely and renders interactive filters/witness chains using pure `textContent` DOM nodes.
   - *Trade-off:* Minimal extra code (~25 lines Kotlin + one static HTML template, zero dependencies, zero server), dramatically higher playability and shareability while keeping `:sbob:schema` completely untouched (and adding opt-in `:sbob:gradle-plugin` tasks in §5.6).
3. **Approach 3 (Rejected): Approach 1 + Online Maven/Docker Fetcher.**
   - Shells out to `docker`/`skopeo` or fetches Maven Central over HTTP.
   - *Trade-off:* Violates SBoB's 100%-offline / zero-network-trust architecture and pulls in auth/TLS/proxy/binary-dependency complexity.

---

## 5. Detailed Design

### 5.1 Public Data Model (`:sbob:core`, `dev.mazewall.sbob.core.DependencyXrayModels.kt`)

- **`XrayOutputFormat`:** `TEXT`, `MARKDOWN`, `JSON`, `HTML`
- **`XrayCompleteness`:** `COMPLETE_WITH_STATIC_LIMITATIONS`, `PARTIAL_UNVERIFIED`
- **`XrayArtifactRole`:** `LIBRARY`, `APP_ARCHIVE`, `JVM_AGENT`, `ANNOTATION_PROCESSOR`, `GRADLE_PLUGIN`, `MAVEN_PLUGIN`, `SERVICE_PROVIDER`
- **`XrayRiskFlag`:**
  - `CLINIT_OS_SINK`: `<clinit>` static initializer reaches any high-impact OS effect (`PROCESS_EXEC`, `NET_CONNECT_TCP`, `NET_BIND_LISTEN`, `NET_ACCEPT`, `NET_DATAGRAM`, `NET_UNIX_SOCKET`, `FS_WRITE_MUTATE`, `NATIVE_LIB_LOAD`, `FFI_DOWNCALL`, `IO_URING`).
  - `ENV_AND_NET_EXFIL_PAIR`: Same artifact reads env vars (literal, dynamic, or full map) AND reaches `NET_CONNECT_TCP`, `NET_DATAGRAM`, or `NET_UNIX_SOCKET`.
  - `ENV_AND_EXEC_PAIR`: Same artifact reads env vars (literal, dynamic, or full map) AND reaches `PROCESS_EXEC` (emitted independently of `ENV_AND_NET_EXFIL_PAIR` so local process execution is never mislabeled as network exfiltration).
  - `BUILD_OR_AGENT_OS_HOOK` (*engineering call: artifact-wide*): Artifact declares role `ANNOTATION_PROCESSOR`, `GRADLE_PLUGIN`, `MAVEN_PLUGIN`, or `JVM_AGENT` AND anywhere in its analyzed bytecode reaches `PROCESS_EXEC`, `NET_*`, `NATIVE_LIB_LOAD`, `FFI_DOWNCALL`, `IO_URING`, or `readsFullEnv`.
  - `NATIVE_OR_FFI_CODE`: Artifact bundles native shared binaries (detected via `NativeLibraryClassifier`: `.so`/`.so.<ver>`/platform-suffixed `.so_<os>_<arch>`, `.dll`, `.dylib`, `.jnilib`, or ELF `ET_DYN` / PE `IMAGE_FILE_DLL` / Mach-O `MH_DYLIB`/`MH_BUNDLE` / Fat Mach-O 32/64 headers, excluding `.dSYM` bundles and guarded against Java `.class` magic collisions) or reaches non-JDK `ACC_NATIVE` methods or FFM `Linker.downcallHandle`.
  - `DYNAMIC_CLASS_DEFINE`: Artifact reaches `ClassLoader.defineClass`, `MethodHandles.Lookup.defineClass`, or `URLClassLoader` constructor / `newInstance`.
- **`XrayGuaranteeGapSeverity`:** `LIMITATION`, `WARNING`, `INCOMPLETE`
- **`XrayGuaranteeGapCode`:**
  - `ISOLATED_PER_JAR_ANALYSIS` (`LIMITATION`): Emitted whenever `artifacts.size >= 2`; states how many artifacts directly reference other high-impact I/O artifacts and explains that reflective or interface-only cross-JAR calls cannot be guaranteed statically.
  - `REFLECTION_OR_DYNAMIC_DISPATCH` (`LIMITATION`): Emitted per artifact reaching any of: `rtaOutcome.escapeFindings` (`DYNAMIC_CLASS_FOR_NAME`, `DYNAMIC_METHOD_HANDLE_LOOKUP`, `DYNAMIC_DEFINE_CLASS`, `UNSAFE_JACKSON_TYPING`), constant-string `Class.forName` / `MethodHandles.Lookup.findClass` targeting a JDK or external-JAR class (*engineering call: closes `Class.forName("java.lang.Runtime")` blind spot*), `java/lang/reflect/Method#invoke`, `java/lang/reflect/Constructor#newInstance`, `sun/misc/Unsafe` / `jdk/internal/misc/Unsafe`, `javax/script/ScriptEngine#eval`, `java/net/URLClassLoader`, or `java/util/ServiceLoader#load`.
  - `NATIVE_CODE_OPAQUE` (`LIMITATION`): Artifact bundles native shared binaries, non-JDK `ACC_NATIVE` methods, or FFM downcalls.
  - `UNRESOLVED_ENV_OR_SYSPROP` (`LIMITATION`): Artifact calls `System.getenv()` full dump, `System.getProperties()`, or non-literal env/sysprop keys.
  - `NON_JVM_IMAGE_CONTENT_UNSCANNED` (`LIMITATION`): Always emitted for `--image` and `--rootfs-dir`; reports count of non-JVM regular files and highlights shell-wrapped `ENTRYPOINT`/`CMD`.
  - `UNRESOLVED_IMAGE_JVM_PATH` (`WARNING`): Container `ENTRYPOINT`/`CMD` or JVM options env var references a `-javaagent`, `-agentlib`, or `-Xbootclasspath` path that did not resolve to a scanned JVM artifact inside the image.
  - `ZIP_HYGIENE_FALLBACK` (`WARNING`): Artifact failed strict `ZipHygieneScanner` contiguous/duplicate-entry checks (common in signed third-party JARs) and fell back to bounded `ZipFile` reading; parser-differential hidden entries cannot be ruled out.
  - `SHADED_OR_UNIDENTIFIED_ARTIFACT` (`WARNING`): JAR contains >1 distinct `META-INF/maven/*/*/pom.properties` (shaded uber-JAR, listing embedded coordinates), a single embedded `pom.properties`/`pom.xml` coordinate that disagrees with archive packages/identity (relocated shaded tree such as `*/shaded/*`, or a mismatched JAR stem paired with either a conflicting JPMS/manifest module name — stem-gated so legitimate libraries whose Maven `groupId` diverges from their JPMS module name, like `junixsocket-common`, avoid false gaps — or >=2 classes whose package roots are non-abbreviated and unrelated), or lacks Maven/JPMS coordinate metadata (fell back to path-based ID).
  - `DUPLICATE_COORDINATE_IN_SCAN` (`WARNING`): Multiple distinct JARs in the scan resolved to the same `group:artifact` coordinate (disambiguated by location; classpath shadowing risk).
  - `DUPLICATE_CLASS_BYTECODE_DIVERGENCE` (`WARNING`): Cross-artifact duplicate classes with divergent bytecode SHA-256 digests ("Maven-Hijack" / shadowing risk), evaluated by `XrayDuplicateClassChecker` per effective Java feature target (`pinnedTarget` when pinned, `{8} ∪ allMrVersions` when hybrid Multi-Release; `module-info.class` excluded) using a name-only candidate pre-filter so bytecode is loaded only for class names appearing in `>= 2` slices. Flags only when `distinctSha256.size > 1` (identical copies do not trigger), attaches the gap code to colliding units, emits a `<scan>` warning with up to 5 sample witnesses (`internalName: idA(sha8) != idB(sha8)`) plus an unrelocated-shading note when `embeddedCoordinates.size > 1`, and maps to Rank 1 `CANDIDATE_WITH_STATIC_CAVEATS` in `EnforcementReadinessAnalyzer`.
  - `UNANALYZED_ARTIFACT` (`INCOMPLETE`): Corrupt, encrypted, truncated, oversized JAR/WAR, or broken/escaping symlink targeting a JVM artifact (`*.jar`, `*.war`, `*.class`, or `-javaagent`/`-Xbootclasspath` target). Recorded **only** in `XrayReport.guaranteeGaps` (never as a fake empty stub in `XrayReport.artifacts`, keeping `artifacts` strictly to parsed artifacts with valid digests — *engineering call*).
  - `UNANALYZED_CLASSFILE` (`INCOMPLETE`): One or more `.class` files failed bytecode parsing (corrupt bytecode, or classfile major > host JDK supported version on an active/applicable class or Multi-Release overlay that could execute on the target JVM).
  - `APP_REACHABILITY_APPROXIMATE` (`LIMITATION`): Emitted on `<scan>` when app-reachable mode (`--entry-class` / `--app-package`) is active; states that static RTA reachability is approximate (reflective dispatch, DI proxies, and native callbacks may still invoke `PRESENT_IN_JAR_ONLY` paths) and never degrades `EnforcementReadinessAnalyzer` tiers or escalates diffs.
- **`XrayGuaranteeGap`:** `code`, `severity`, `subject`, `why`, `whatCannotBeGuaranteed`, `sampleWitnesses: List<String> = emptyList()`.
- **`XrayImageContext` (nullable, present for `--image` / `--rootfs-dir`):**
  - `imageFormat`: `"docker-archive" | "oci-layout" | "rootfs-dir"`
  - `platform: String?`, `imageDigest: String?`, `detectedJdkFeature: Int?`
  - `user: String?`, `runsAsRoot: Boolean`
  - `entrypoint: List<String>`, `cmd: List<String>` (with `-Dkey=value` redacted to `-Dkey=<redacted>`)
  - `shellWrappedEntrypoint: Boolean`
  - `envVarNames: List<String>` (names ONLY; values never stored)
  - `detectedJvmFlags: List<String>` (sanitized `-javaagent:<path>`, `-agentlib:<name>`, `-Xbootclasspath*:<path>`, `--enable-native-access=...`, `-XX:+EnableDynamicAgentLoading`)
  - `skippedJdkRoots: List<String>`
  - `nonJvmFileCount: Int`
- **`XrayReachability`:** `APP_REACHABLE`, `PRESENT_IN_JAR_ONLY`.
- **`XrayWitness`:** `category: String` (effect name or risk flag name), `caller: String`, `detail: String`, `callChain: List<String>` (bare `MethodSignature` strings; tail-capped to 32 frames on upgraded app-reachable chains), optional `sourceFile: String? = null`, `lineNumber: Int? = null`, `reachability: XrayReachability? = null`, `callChainLocations: List<String?> = emptyList()` (aligned 1:1 with `callChain`; non-leaf hops emit `"SourceFile:line"` / `"SourceFile"` / `null`; preserves 4-arg and 6-arg binary-compat secondary constructors). `sourceFile` comes from cached `HierarchyIndex.sourceFileOf(internalName)` (reading `Attributes.sourceFile()` via `java.lang.classfile` and rejecting blank, `.`, `/`, `\`, `..`, control, or BiDi characters; also delegated by `ScopeAppIndex.sourceFileOf` and propagated onto `EffectWitness` and `SinkSite`).
- **`XrayArtifactReport`:**
  - `id: String` (stable identity: `group:artifact`, `module:<name>`, `jar:<stem>`, or `app:<path>`; disambiguated with `@<normalized-location>` only on collision)
  - `version: String?` (authoritative Maven `pom.properties`/`pom.xml` version when unshaded; otherwise, when `module:<name>` is resolved — including shaded JARs with a module name — falls back in order to the first normalized `module-info.class` version checking eligible MR overlays descending then root `module-info.class`, normalized `Implementation-Version`, then normalized `Bundle-Version`, rejecting blanks, ISO control chars incl. DEL/C1, uninterpolated `${...}`/`@...` templates, strings >128 chars, and placeholders such as `unspecified`/`unknown`/`none`/`n/a`/`null`; stays `null` without authoritative metadata), `sha256: String`, `location: String`
  - `embeddedCoordinates: List<String>` (non-empty when shaded JAR contains >1 `pom.properties` or a single embedded coordinate disagreeing with archive packages/identity)
  - `roles: List<XrayArtifactRole>`
  - `effects: List<JvmEffect>`, `clinitEffects: List<JvmEffect>`, `appReachableEffects: Set<JvmEffect> = emptySet()`
  - `envVars: List<String>`, `readsFullEnv: Boolean`, `hasDynamicEnv: Boolean`
  - `systemProperties: List<String>`, `readsFullSysProps: Boolean`, `hasDynamicSysProp: Boolean`
  - `requiresNativeAccess: Boolean`, `bundledNativeLibraries: List<String>`
  - `riskFlags: List<XrayRiskFlag>`
  - `referencedHighImpactArtifacts: List<String>` (sorted IDs of other scanned artifacts holding high-impact capabilities directly referenced in bytecode)
  - `guaranteeGapCodes: List<XrayGuaranteeGapCode>`
  - `witnesses: List<XrayWitness>` (bounded to `maxWitnessesPerCategory`, default `3`; preserves 20-arg binary-compat constructor)
- **`XrayReport`:**
  - `subjectName: String`, `completeness: XrayCompleteness`, `imageContext: XrayImageContext?`
  - `artifacts: List<XrayArtifactReport>` (parsed artifacts only, sorted by `id`)
  - `unanalyzedArtifactCount: Int` (derived count of `UNANALYZED_ARTIFACT` gaps for header summaries)
  - `guaranteeGaps: List<XrayGuaranteeGap>` (sorted by severity descending: `INCOMPLETE` -> `WARNING` -> `LIMITATION`, then `code`, `subject`)
  - `analyzerVersion: String? = null`, `catalogSha256: String? = null`, `appPackagePrefixes: List<String> = emptyList()` (with 6-arg and 8-arg binary-compat secondary constructors; `analyzerVersion` sourced from build-time `dev/mazewall/sbob/core/sbob-core-version.properties` via `SbobAnalyzerVersion`, fallback `implementationVersion` -> `"unknown"`; `catalogSha256` from `SinkCatalogTable.catalogSha256` over raw `jdk-sink-catalog.tsv` bytes or the composite digest when `--extra-sinks` is provided)
  - `render(format: XrayOutputFormat): String` (`toText()`, `toMarkdown()`, `toJson()`, `toHtml()`)
  - `enforcementReadiness(): XrayEnforcementReadiness` (pure derived, zero cached mutable state)
- **`DependencyXrayOptions`:** Adds trailing `entryClass: String? = null`, `appPackagePrefixes: List<String> = emptyList()`, `extraSinksPaths: List<Path> = emptyList()`, and `parallelism: Int = DEFAULT_PARALLELISM` (`0` = auto-bounded `min(4, availableProcessors)`, negative rejected with `ERR_INVALID_CONFIGURATION`; preserves 4-arg and 7-arg binary-compat constructors). `XrayArtifactAnalyzer.analyzeUnits` executes pure per-unit analysis inline for `< 4` units or `workers == 1`, otherwise across a bounded daemon fixed thread pool scheduling heaviest units first (LPT by class count × MR slice factor) and collecting `Future` results in original input index order for byte-identical deterministic output.
- **Multi-path scanning (`DependencyXrayScanner.scanFiles` / `XrayArtifactLoader.loadFromPaths`):** Accepts an explicit `Collection<Path>` of JAR/WAR files and loose class directories (e.g., Gradle classpaths) in deterministic sorted order with canonical deduplication and symlink/ZIP hygiene checks, without temp-dir copying.
- **Sanitization hardening (`MarkdownSanitizer`):** Strips ANSI OSC/CSI/ESC sequences *before* `sanitizeInlineText` / `sanitizeMd` / `mdCode` / `sanitizeTerminal` and removes Unicode BiDi controls (`U+061C`, `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`) while mapping C0/DEL/C1 to `' '`. Applied across X-Ray text/Markdown, `SbobExplanation.toText()`, `SbobIoSurface.appendText()`, and SARIF messages.
- **Per-Process Enforcement Readiness (`dev.mazewall.sbob.core.EnforcementReadinessModels.kt`, `internal object EnforcementReadinessAnalyzer`):**
  - Closed `EnforcementControl`: `NO_EXEC`, `NO_NETWORK` (all 5 `JVM_EFFECT_NET_*` effects), `READ_ONLY_FS` (`JVM_EFFECT_FS_WRITE_MUTATE`), and `NO_NATIVE_FFI` (`FFI_DOWNCALL`, `NATIVE_LIB_LOAD`, `NATIVE_OR_FFI_CODE`, `requiresNativeAccess`, `bundledNativeLibraries`).
  - Ordered 7-tier fail-closed `ControlReadinessTier(rank)`: `STATICALLY_CLEAN (0)`, `CANDIDATE_WITH_STATIC_CAVEATS (1)`, `OPAQUE_NATIVE_UNVERIFIED (2)`, `LIBRARY_ONLY_BLOCKED (3)`, `SHADED_OR_UNATTRIBUTED_BLOCKED (4)`, `APP_OR_POSTURE_BLOCKED (5)`, `INCOMPLETE_SCAN (6)`.
  - `SHADED_OR_UNIDENTIFIED_ARTIFACT` escalates to Rank 4 only when the artifact actually blocks the control; non-blocking unidentified JARs record a Rank 1 caveat. `shellWrappedEntrypoint` blocks `NO_EXEC` at Rank 5; `-agentlib:` / `-agentpath:` `UNRESOLVED_IMAGE_JVM_PATH` routes to Rank 5 on `NO_NATIVE_FFI` and Rank 2 on the other controls, while unresolved `-javaagent:` / `-Xbootclasspath:` JAR gaps route to Rank 6. `runsAsRootAdvisory` is surfaced separately from static blockers.
  - X-Ray-only `XrayUrlSinkClassifier` suppresses `JVM_EFFECT_NET_CONNECT_TCP` on ambiguous `java.net.URL` read calls lacking concrete network URL evidence (without weakening `SbobGenerator` or `jdk-sink-catalog.tsv`).

### 5.2 Pure-JDK OCI / Docker Image & Rootfs Reader (`:sbob:core:internal`)

1. **`PosixTarReader` (*engineering call*):**
   - Pure Kotlin tar reader supporting POSIX ustar, GNU long-name (`L`) / long-link (`K`), and PAX extended headers (`x`/`g` for `path`, `linkpath`, `size`).
   - Validates 512-byte header checksum (unsigned and legacy signed), rejects NUL bytes and `..` traversal escaping virtual root, enforces bounded entry count (`MAX_LAYER_ENTRIES = 200_000`), and accepts a caller-supplied `maxEntryBytes` cap:
     - **Outer container archive (`docker save` / OCI `.tar` or `.tar.gz`):** `maxEntryBytes = 4 GiB`, streaming small metadata JSON entries (`oci-layout`, `index.json`, `manifest.json`, config blobs <= 16 MiB) into memory while streaming layer blobs directly to scoped temp files in one single pass (works cleanly even on `.tar.gz` archives where `manifest.json`/`index.json` appears after blobs), bounded by an aggregate layer-staging budget (`MAX_IMAGE_STAGING_BYTES = 2 GiB`). Each staged layer temp file is deleted immediately after being applied.
     - **Inner layer file entries:** `maxEntryBytes = 512 MiB` (matching `ZipHygieneScanner.MAX_UNCOMPRESSED_ENTRY_BYTES`), materializing only `*.jar`, `*.war`, `*.class`, and JDK `release` files into the scoped temp dir up to an aggregate materialized JVM artifact budget (`MAX_STAGED_JVM_BYTES = 1 GiB`) while counting non-JVM regular files without buffering them.
     - Exceeding `maxEntryBytes`, `MAX_LAYER_ENTRIES`, `MAX_IMAGE_STAGING_BYTES`, or `MAX_STAGED_JVM_BYTES` fails closed immediately with `ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT` (never bypassed by `--allow-partial`).
   - Magic-byte compression detection:
     - `0x1F 0x8B` -> `GZIPInputStream`.
     - `0x28 0xB5 0x2F 0xFD` (zstd) -> **always fail closed** with `ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT` and actionable hint (*"convert with `skopeo copy ... --dest-compress-format gzip` or `docker save` uncompressed"*). Never bypassed by `--allow-partial`.
     - Valid tar header -> stream uncompressed.
     - Unknown compression/format -> fail closed (`ERR_UNSUPPORTED_PACKAGING_LAYOUT`).
2. **`OciImageReader`:**
   - Auto-detects `--image <path>`:
     - Directory with `oci-layout` + `index.json` -> OCI Image Layout dir.
     - File (`.tar` / `.tar.gz`): prefers `oci-layout` + `index.json` (handles OCI layout tars and Docker 25+ dual-format `docker save` tars) and falls back to classic Docker `manifest.json`.
     - Multi-manifest selection: `--image-tag` matches `org.opencontainers.image.ref.name` or Docker `RepoTags`; multi-platform OCI index defaults to `linux/amd64` (or matches `--platform <os/arch>`), failing closed with the sorted list of available platforms/tags if ambiguous or missing.
   - Applies layers `0..N-1` into a virtual filesystem table backed by a scoped temp dir (`Files.createTempDirectory("sbob-xray-")`, always cleaned up in `finally`), honoring `.wh..wh..opq` (opaque directory wipe) and `.wh.<name>` (single entry/subtree wipe).
   - **JDK/JRE root detection & exclusion (*engineering call*):**
     - Detects JDK 9–25 roots (`<dir>/release` + (`<dir>/lib/modules` or `<dir>/jmods/`)) and JDK 8 roots (`<dir>/release` + (`<dir>/jre/lib/rt.jar` or `<dir>/lib/rt.jar`)); parses `JAVA_VERSION` from `release` into `detectedJdkFeature` when present.
     - Excludes only standard JDK runtime archives inside detected roots (`jmods/**`, `lib/modules`, `lib/jrt-fs.jar`, `lib/tools.jar`, `jre/lib/rt.jar`, `jre/lib/resources.jar`, `jre/lib/jsse.jar`, `jre/lib/jce.jar`, `jre/lib/charsets.jar`, `jre/lib/jfr.jar`). **Never** excludes `jre/lib/ext/*.jar`.
     - Always resolves explicit `-javaagent:<path>`, `-Xbootclasspath(/a|/p):<path>`, and `-jar <path>` entries from `config.json` (following virtual symlinks chroot-relative to image root) and includes them in the scan; emits `UNRESOLVED_IMAGE_JVM_PATH` if `-javaagent`/`-agentlib`/`-Xbootclasspath` does not resolve.
   - **Symlink handling (*engineering call*):**
     - Resolves leading-`/` symlink targets chroot-relative to image/rootfs root (handling `/app/current.jar -> /opt/app/service.jar` cleanly) with cycle limit (16 hops).
     - Ignores broken non-JVM OS symlinks (`/etc/mtab -> /proc/mounts`, `/dev/stdin`). Emits `UNANALYZED_ARTIFACT` (`INCOMPLETE`) only when a broken or rootfs-escaping symlink matches a JVM artifact path (`*.jar`, `*.war`, `*.class`) or is referenced by `-javaagent` / `-Xbootclasspath`.
   - **Secret-safe `config.json` parsing:**
     - `Env`: records variable *names* only (before `=`). Parses JVM flag env vars (`JAVA_TOOL_OPTIONS`, `JAVA_OPTS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `CATALINA_OPTS`) extracting only `-javaagent`, `-agentlib`, `-Xbootclasspath*`, `--enable-native-access`, and `-XX:+EnableDynamicAgentLoading` (redacting any `-Dkey=value` values).
     - `Entrypoint` / `Cmd`: redacts `-Dkey=value` -> `-Dkey=<redacted>`, detects shell wrappers (`/bin/sh`, `/bin/bash`, `sh`, `bash` with `-c`).
     - `User`: marks `runsAsRoot = true` when null/blank, `"0"`, `"root"`, or starting with `"0:"` / `"root:"`.

### 5.3 Raw Uncapped Per-JAR Analyzer & Cross-JAR Reference Index (`:sbob:core`)

1. **Artifact Unit Decomposition & Role Classification (*engineering call*):**
   - `--jar` (or any `*.jar`/`*.war` discovered in `--dir` / `--image` / `--rootfs-dir`): if it contains nested `BOOT-INF/lib/*.jar`, `WEB-INF/lib/*.jar`, or `lib/*.jar`, decompose into one `ArtifactUnit` per nested JAR PLUS one `APP_ARCHIVE` unit for outer non-loader classes (`BOOT-INF/classes/`, `WEB-INF/classes/`, custom `Spring-Boot-Classes`, or top-level non-loader classes) when non-empty (or when outer entries include Multi-Release classes or native libraries).
   - Native library detection in `XrayStreamingPartition` (`ingestNonClassStream` / `ingestNonClassBytes`) uses `NativeLibraryClassifier.isXrayNativeLibraryHeader(entryPath, headerBytes, totalSize)` (with `isXrayNativeLibraryEntry` delegating to it): rejecting empty paths, trailing `/`, and `.dSYM` bundle segments, then matching cross-platform names (`.so`/`.so.<ver>`/platform-suffixed `.so_<os>_<arch>`, `.dll`, `.dylib`, `.jnilib`) **or** strict binary headers (ELF32/64 LE+BE `ET_DYN`, PE `IMAGE_FILE_DLL` with full `e_lfanew` bounds, Mach-O 32/64 LE+BE `MH_DYLIB`/`MH_BUNDLE`, and Fat Mach-O 32/64 with `.class` exclusion and `nfat_arch in 1..20`). SBoB sealing (`UniverseScanner.isLinuxSharedLibrary`) and syscall reconciliation (`SyscallEffectMapper.isSharedObjectPath`) delegate to `NativeLibraryClassifier.isLinuxSharedLibraryName` (filename-only, Linux-qualified).
   - Loose `*.class` files outside JARs (e.g., Buildpack `/workspace/BOOT-INF/classes` in an image or `--dir`) are grouped by root directory (deriving the root by stripping the classfile's own internal package segments) into `APP_ARCHIVE` units.
   - Assign `APP_ARCHIVE` to: decomposed outer classes, loose `*.class` trees, any JAR explicitly targeted by container `config.json` `-jar <path>`, or any shaded uber-JAR containing >1 distinct `pom.properties` alongside a `Main-Class` attribute. Otherwise classify as `LIBRARY` (plus any detected `JVM_AGENT` / `ANNOTATION_PROCESSOR` / `GRADLE_PLUGIN` / `MAVEN_PLUGIN` / `SERVICE_PROVIDER` roles), so Maven Central libraries shipping utility `Main-Class` entries (`h2`, `antlr`, `snakeyaml`, `junit`) remain `LIBRARY`.
2. **ZIP Resilience, Streaming Large-JAR Handling & Multi-Release Overlays (*engineering call*):**
   - Top-level disk archives stream directly through `DiskZipHygieneStreamer` (`FileChannel` EOCD tail read, Central Directory scan with `Long` cursor arithmetic, `META-INF/MANIFEST.MF` pre-read bounded by `min(maxEntryBytes, maxTotalUncompressedBytes, 4 MiB)`, sorted-offset `[0..cdOffset)` contiguity, LFH/extra-field matching incl. Ant/Tomcat 16-byte ZIP64 LFH blocks, signature/raw data descriptor checks, typed `ArchiveBudgetExceededException` budget errors, streaming `CRC-32` in `64 KiB` chunks, and single-open full-archive `SHA-256` over the same `FileChannel`) — zero full-archive `Files.readAllBytes`.
   - On non-budget hygiene failure (signed JAR, duplicate dir entry, trailing bytes), retry via streaming `XrayZipFallbackReader.streamBoundedZipFallback` (enforcing per-entry, aggregate, duplicate non-dir, and entry-count budgets, single-open `DigestInputStream` `SHA-256` including trailing bytes, fail-closed `META-INF/MANIFEST.MF > 4 MiB` rejection, and manifest-guided second pass for custom `Spring-Boot-Lib`/`Spring-Boot-Classes`, `<custom>/module-info.class`, and pre-validation Spring Boot loader skipping) and attach `ZIP_HYGIENE_FALLBACK`.
   - Native shared libraries are classified by `NativeLibraryClassifier.isXrayNativeLibraryHeader` over a `64 KiB` header probe (passing `totalSize = null` only for unknown-length sequential fallback streams that did not hit EOF inside the probe so Fat Mach-O slices extending past `64 KiB` remain detectable while strict mode stays strictly bounded to `uncompressedSize`) and hashed with streaming `SHA-256` without buffering full `.so`/`.dylib`/`.dll` payloads. Non-class, non-native, non-nested-JAR entries are retained in `resources` only for X-Ray metadata paths (`META-INF/**`, `logback*`, `log4j2*`, `logging.properties`, `*.properties`, `*.xml`, `*.yaml`, `*.yml`, `*.json`) with uncompressed size `<= 4 MiB` (this filter is scoped to Dependency X-Ray and is not used by `QuarkusFastJarFrameworkAdapter` or `LibrarySbobGenerator`). Oversized metadata entries (`> 4 MiB`) emit an explicit `INCOMPLETE` `UNANALYZED_ARTIFACT` guarantee gap rather than being silently dropped; oversized `META-INF/MANIFEST.MF` fails closed on the archive.
   - Root `.class` entries stay inline up to `DiskBackedClassByteMap.INLINE_CLASS_BYTES_THRESHOLD` (`32 MiB`) per unit and `DiskBackedClassByteMap.AGGREGATE_INLINE_CLASS_BYTES_THRESHOLD` (`32 MiB`) across top-level disk-backed archives in a scan (`LoaderBudgets.maxAggregateInlineClassBytes`; nested/loose in-memory entries remain bounded by `maxTotalUnpackedBytes` / `maxLooseClassBytes`); crossing either limit clears inline byte arrays and backs `UniverseIndex.classBytesByName` with stateless `DiskBackedClassByteMap` (opening `FileChannel` per miss and re-verifying exact length, DEFLATE trailer, and `CRC-32`, failing closed with `ERR_SBOB_INTEGRITY_VERIFICATION_FAILED` on disk TOCTOU mutation), paired with a lazy `OverlayClassByteMap` (caching merged `keys`) for Multi-Release target resolution.
   - `HierarchyIndex` retains compact `IndexedClassHeader` metadata (supertypes, class flags, validated `SourceFile`, method flags, field keys) for O(1) header-only queries (`hasClass`, `superNameOf`, `classFlagsOf`, `methodFlagsOf`), a bounded `512`-entry LRU `ClassModel` cache, and a bounded `16_384`-entry LRU method-resolution cache instead of pinning every `ClassModel`/`MethodModel` or permanent `MethodSignature` set in heap. Single-class disk-backed reads use an `8 KiB` inflate chunk buffer.
   - Corrupt, encrypted, truncated, or oversized archive -> emit `UNANALYZED_ARTIFACT` (`INCOMPLETE`, marks scan `PARTIAL_UNVERIFIED`) in `guaranteeGaps` and continue scanning remaining artifacts.
   - **Hybrid Multi-Release JAR strategy (`Multi-Release: true` in `MANIFEST.MF`):**
     - **Pinned target JDK** (`detectedJdkFeature != null` from container image `<jdkRoot>/release`, or explicit `--target-jdk-home`): run a single pass with `SnapshotUniverse.withMultiReleaseTarget(min(targetFeature, hostJdkFeature))` — matching exact runtime `JarFile` resolution and avoiding dead Java 8 fallback noise on JDK 25 images.
     - **Unpinned standalone scan** (`--jar` / `--dir` without `--target-jdk-home`): if `Multi-Release: true` and `META-INF/versions/<v>/` overlays exist, run `withMultiReleaseTarget(v)` across base (`8`) plus each distinct overlay version `v <= hostJdkFeature` present in that JAR and union effects/env/risks/witnesses (tagging overlay-only witnesses with `[MR v<N>]`), preventing version-targeted payloads from hiding behind a higher benign overlay.
     - **Future-JDK overlays (`v > hostJdkFeature`):** If pinned `detectedJdkFeature != null && v > detectedJdkFeature` (overlay cannot load in that image's JRE), skip cleanly; otherwise emit `UNANALYZED_CLASSFILE` (`INCOMPLETE`) noting that the future-JDK overlay could not be parsed on this host JDK.
   - Any `.class` entry throwing on `ClassFile.of().parse(bytes)` -> record `UNANALYZED_CLASSFILE` (`INCOMPLETE`) and continue.
3. **Raw Uncapped RTA (`RtaCallGraphEngine.analyzeSinglePassRaw`):**
   - Open `JdkRuntimeIndex.open(options.targetJdkHome)` **once** per `DependencyXrayScanner` call and resolve `SinkCatalog.withExtraSinks(options.extraSinksPaths)` once per analysis.
   - **`SinkCatalogTable` & union-only `--extra-sinks` (`dev.mazewall.sbob.core.internal.SinkCatalog`):** `SinkCatalogTable` exposes `catalogSha256`, `allEntries`, `configurableChannelSinks`, `configurableRandomAccessFileSinks`, `exactLookup`, and `knownSinkOwners`, threaded through `HierarchyIndex`, `RtaPassContext`, `RtaInvocationDispatcher`, `BytecodeLookupHelpers`, `UnsoundnessGuard`, and `XrayBytecodeSweeper`. Extra sink files enforce `NOFOLLOW_LINKS`, bounded 4 MiB + 1 read, strict UTF-8 (`CodingErrorAction.REPORT`), and `EXACT`-only 3-column TSV; overriding built-in JDK signatures is forbidden (`ERR_INVALID_CONFIGURATION`). Effects union across files and produce a composite `catalogSha256` (`Sha256.hexUtf8("base=${DEFAULT.catalogSha256}\n" + sorted entries)`), triggering non-escalating `provenanceDiff` in `xray-diff`.
   - Add `val disableBuiltinSuppressions: Boolean = false` to `RtaPassContext`; when `true`:
     - `RtaPassRunner.analyzeMethod` does NOT skip `BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(...)`.
     - `RtaPassRunner.checkSinkAndEscapes` does NOT suppress `JniLibraryCatalog.findBuiltinFfi(...)`.
     - `RtaPassRunner.initializeClass` and `handleNativeMethod` do NOT apply `JniLibraryCatalog.findBuiltinForClass(...)` or `resolveForNativeMethod(...)` (*engineering call: keeps every reported `JvmEffect` backed by a real bytecode witness, prevents package-prefix spoofing under `org/apache/tomcat/jni/` or `io/netty/channel/*`, while native libraries still truthfully report `NATIVE_LIB_LOAD`, `NATIVE_OR_FFI_CODE`, and `NATIVE_CODE_OPAQUE`*).
   - **Per-hop witness provenance (`witnessParentLines`):** `RtaPassRunner` tracks `currentMethod` around `analyzeMethod` (`try/finally`) so caller line numbers are only recorded when `caller == currentMethod` (preventing misattribution on deferred `virtualWaitlist` dispatches). Exposed via `RtaPassOutput.witnessParentLines`, `RtaCallGraphView.witnessParentLines`, and `RtaCallGraphView.witnessHopLocations(targetMethod, hierarchy)` aligned 1:1 with `callChain`.
   - **Uniform all-methods seeding (*engineering call*):** Run **one** `RtaPassRunner` pass per version slice with `ResolvedLibrarySummaries.EMPTY` and `disableBuiltinSuppressions = true`, seeding **all declared methods of all classes in the artifact** class-by-class (`runClasses`, avoiding upfront root `TreeSet` materialization; public, protected, package-private, private, `<clinit>()V`, `<init>`). Because each method body is analyzed at most once in RTA (`O(instructions)`), seeding all methods adds negligible cost while guaranteeing package-private Spring `@Bean`/`@PostConstruct` methods and private reflectively-invoked payloads are never silently skipped.
   - **Single-pass `XrayUrlSinkClassifier` slice context:** `XrayArtifactAnalyzer.analyzeSlice` constructs `HierarchyIndex` and `createUrlPropagationEdgeFilter` once, recording URL-propagation-filtered `callEdges` (URL/URI param, URL/URI return, or container/`Object` return) directly during the single RTA and `<clinit>` pass with `sortVisitedMethods = false` (avoiding a duplicate pass). `XrayUrlSinkClassifier.SliceUrlContext` is still built lazily only when an ambiguous `java.net.URL` read sink with `JVM_EFFECT_NET_CONNECT_TCP` is encountered; it consumes `RtaPassRunner` maps zero-copy, groups method summarization by class, short-circuits if no method has direct network evidence, and builds `reverseCallEdges` only for edges that can propagate backward.
   - **Sound `<clinit>` effect traversal (*engineering call*):** Runs a `<clinit>()V`-only raw pass with zero pre-instantiated types; because `clinitOutput.callEdges` only carries URL-propagation edges, `collectClinitEffects` always uses the spanning-tree `witnessParents` map for non-root `<clinit>` chains so every reached `<clinit>` effect and chain is preserved. Non-empty high-impact `clinitEffects` triggers `CLINIT_OS_SINK`.
   - **Strict reflection & dynamic-dispatch sweep:** In one lightweight bytecode sweep over `passOutput.visitedMethods` (simultaneously collecting external class references), record:
     - `java/lang/reflect/Method#invoke`, `java/lang/reflect/Constructor#newInstance`,
     - Constant-string `Class.forName` / `MethodHandles.Lookup.findClass` whose target class is NOT in the current artifact (`!hierarchy.hasClass(target)`, covering JDK classes like `java/lang/Runtime` and external-JAR classes),
     - `sun/misc/Unsafe` / `jdk/internal/misc/Unsafe`, `javax/script/ScriptEngine#eval`, `java/util/ServiceLoader#load`, and `java/net/URLClassLoader` (`<init>` / `newInstance`),
     - Union with `passOutput.escapeFindings` -> drives `REFLECTION_OR_DYNAMIC_DISPATCH` and `DYNAMIC_CLASS_DEFINE`.
   - Run `EnvAndRuntimeContractScanner.scan(universe, singlePassOutcome)` for env vars, system properties, and `--enable-native-access` (using `ClassFile.LineNumbersOption.DROP_LINE_NUMBERS` + `DebugElementsOption.DROP_DEBUG`, constant-pool `MethodRefEntry`/`InterfaceMethodRefEntry` pre-filtering after recording classfile versions, and lazy `jumpTargets` computation).
4. **High-Impact Cross-JAR Reference Pass (`O(classes + refs)`):**
   - Build `classToArtifactIds: Map<String, Set<String>>` across all parsed artifacts.
   - Define **high-impact capability artifacts** as those having any of: `PROCESS_EXEC`, `NET_CONNECT_TCP`, `NET_BIND_LISTEN`, `NET_ACCEPT`, `NET_DATAGRAM`, `NET_UNIX_SOCKET`, `FS_WRITE_MUTATE`, `NATIVE_LIB_LOAD`, `FFI_DOWNCALL`, `IO_URING`, `JVM_ATTACH_JMX`, `readsFullEnv`, `hasDynamicEnv`, or non-empty `bundledNativeLibraries` (excluding plain `FS_READ`-only utility/logging libraries such as `slf4j-api` or `kotlin-stdlib`).
   - For each artifact `A`, resolve `referencedHighImpactArtifacts(A)` = sorted artifact IDs `B != A` whose classes `A` directly references via `InvokeInstruction` / `FieldInstruction` / `NewObjectInstruction` / `TypeCheckInstruction` where `B` is high-impact.
   - Always emit `ISOLATED_PER_JAR_ANALYSIS` when `artifacts.size >= 2`.
5. **App-Reachable X-Ray Pass (`internal/XrayAppReachabilityPass.kt`):**
   - Triggered when `entryClass != null || appPackagePrefixes.isNotEmpty()`. Normalizes prefixes (`.` -> `/`, trailing `/`; rejects blank, control/BiDi, whitespace, `.`, `..`, or forbidden chars with `ERR_INVALID_CONFIGURATION`), merges classpath units (honoring `pinnedTarget` or max applicable MR version, first-wins semantics), seeds `main([Ljava/lang/String;)V` or all non-abstract declared methods (`ERR_INVALID_INPUT` if `entryClass` is missing), and initializes `initialInstantiated` strictly from non-abstract owners of non-static roots so dormant library subtypes stay `PRESENT_IN_JAR_ONLY`.
   - Upgrades reached witnesses with `XrayReachability.APP_REACHABLE`, multi-hop `callChain` (tail-capped to 32 frames), and aligned `callChainLocations`, populates `XrayArtifactReport.appReachableEffects`, tags unreached witnesses `PRESENT_IN_JAR_ONLY` without ever dropping dormant findings, sets normalized `XrayReport.appPackagePrefixes`, and emits `<scan>` `APP_REACHABILITY_APPROXIMATE` (`LIMITATION`).

### 5.4 Self-Contained Interactive HTML X-Ray Card (`--format html`)

- Template stored at `sbob/core/src/main/resources/dev/mazewall/sbob/core/xray-report.html`.
- Kotlin renderer (`XrayHtmlRenderer.render(report: XrayReport)`) serializes `report.toJson()`, escapes `<`, `>`, `&`, `\u2028`, `\u2029` to `\uXXXX` sequences, and substitutes a single placeholder inside `<script id="sbob-xray-data" type="application/json">`.
- Template includes strict `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">`, zero external links/fonts/CDNs, and renders all dynamic strings exclusively via `document.createElement` + `textContent` (never `innerHTML`).
- UI layout (top to bottom):
  1. **Header & Completeness Badge** (`COMPLETE_WITH_STATIC_LIMITATIONS` amber badge or `PARTIAL_UNVERIFIED` red badge + optional `analyzerVersion` / 12-char `catalogSha256` provenance + analyzed/unanalyzed counts + container posture pills like `USER root`, `Shell ENTRYPOINT`, `-javaagent`).
  2. **Prominent "What This X-Ray Cannot Guarantee" Banner** (expanded by default, grouped by `INCOMPLETE` -> `WARNING` -> `LIMITATION`, always visible even when `artifacts` is empty, with MazeWall runtime confinement callout).
  3. **Risk Highlights Strip** (6 clickable filter cards for `CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `ENV_AND_EXEC_PAIR`, `BUILD_OR_AGENT_OS_HOOK`, `NATIVE_OR_FFI_CODE`, `DYNAMIC_CLASS_DEFINE`).
  4. **Interactive Artifact Explorer** (search box + filter chips for Risk Flag / OS Effect / Role / Guarantee Gap + expandable per-artifact cards displaying effects, `<clinit>` effects, `App-reachable effects` when active, env vars, native libs, cross-JAR high-impact refs, and `Class#method -> Sink` witness call chains with `[app-reachable]` / `[jar-only]` badges and optional `SourceFile:line` provenance via XSS-safe `textContent`).
- Text and Markdown renderers (`XrayReportRenderer`) likewise display optional `analyzerVersion` / 12-char `catalogSha256` header metadata, per-artifact `App-reachable effects`, `[app-reachable]` / `[jar-only]` witness badges, optional witness `SourceFile:line` (or `SourceFile`-only / `:line`-only), and `mdCode`-sanitized `callChain` hops in Markdown.

### 5.5 CLI Integration (`:sbob:cli`)

Add subcommand `xray` to `SbobCli` / `CliCommandExecutor` / `CliArgsParser`:
```text
sbob xray (--image <tar|tar.gz|oci-dir> | --rootfs-dir <dir> | --jar <path> | --dir <dir>)
          [--platform <os/arch>] [--image-tag <repo:tag>]
          [--format text|markdown|json|html] [--output <file>]
          [--json-out <file>] [--markdown-out <file>] [--html-out <file>] [--text-out <file>]
          [--entry-class <fqcn>] [--app-package <prefix>]... [--extra-sinks <tsv>]...
          [--max-witnesses <n>] [--allow-partial] [--target-jdk-home <dir>]
```
- **Multi-output flags:** `--json-out`, `--markdown-out`, `--html-out`, `--text-out`, and `--output` are validated up front (rejecting duplicate normalized paths, symlinks, directories, or parent-symlink traversal with exit `18`), rendered at most once per format, and written atomically via `CliFileIoSupport.writeTextAtomicallyNoSymlink` before enforcing the partial-scan exit gate (`21`). All `--extra-sinks` files are validated with `CliFileIoSupport.validateReadableNoSymlink` before scanning.
- Exit codes:
  - `0`: Scan completed with `COMPLETE_WITH_STATIC_LIMITATIONS` (or `PARTIAL_UNVERIFIED` when `--allow-partial` is passed).
  - `ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT (23)`: Invalid/ambiguous image layout, unsupported layer compression (`zstd`), or staging/tar budget overflow — never bypassed by `--allow-partial`.
  - `ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED (21)`: `PARTIAL_UNVERIFIED` without `--allow-partial` (always writes all requested outputs and prints report/summary to stdout first so the operator sees every failure reason).
  - `ExitCode.ERR_INVALID_CONFIGURATION (18)`: Missing/conflicting input flags (incl. repeated `--jar` on single-JAR commands), duplicate/unsafe output targets, invalid `--extra-sinks` / `--app-package`, or invalid `--format` / `--max-witnesses`.
- When `--format html` is paired with `--output <file>` or `--html-out <file>`, print a sanitized brief summary line (including `Completeness`, analyzed/unanalyzed counts, guarantee-gap count, and written path) to stdout instead of dumping raw HTML into the terminal; if neither is set, write HTML to stdout so piping works cleanly.

### 5.6 Gradle Plugin Integration (`:sbob:gradle-plugin`)

`dev.mazewall.sbob` exposes `sbob.xray { ... }` (`XraySpec` on `SbobExtension`) and registers `@CacheableTask` `xraySbob` (`XraySbobTask`, group `verification`) alongside `xrayDiffSbob` ([proposal-sbob-xray-diff.md](proposal-sbob-xray-diff.md#41-gradle-task-contract-sbobgradle-plugin)):
- **Classpath & explicit inputs:** Under `plugins.withId("java")`, conditionally and lazily wires `runtimeClasspath` to `xraySbob.classpath` / `xrayDiffSbob.classpath` (`@Classpath`, sorted deterministically inside `@TaskAction`) plus Configuration-Cache-safe boolean toggles `includeAnnotationProcessors` and `includeCompileClasspath` (default `false`; optional configurations are bound outside `flatMap`) **only when no explicit input property** (`inputJar`, `scanDir`, `rootfsDir`, `imageArchive`, `ociLayoutDir`, or `candidateFile` on `xrayDiffSbob`) is set. `targetJdkHome` is `@Internal` and fingerprinted via its `release` file SHA-256 and runtime layout markers (`lib/modules`, `jmods`, `jre/lib/rt.jar`) rather than snapshotting the entire JDK tree. Note: Gradle's `@InputDirectory` snapshotting on `rootfsDir` can fail on broken OS symlinks (e.g., `/etc/mtab -> /proc/mounts`) that the scanner itself intentionally ignores (§5.2).
- **Phase 2 `sbob.xray` properties:** `entryClass: Property<String>`, `appPackages: ListProperty<String>`, `extraSinksFiles: ConfigurableFileCollection` (wired to both `xraySbob` and `xrayDiffSbob`, sorted deterministically inside `@TaskAction`), and `policyFile: RegularFileProperty` (wired to `xrayDiffSbob`). Task annotations (`@Input`, `@InputFile`, `@InputFiles` with `PathSensitivity.RELATIVE`) live strictly on the task classes rather than `XraySpec`, keeping both tasks Configuration-Cache-safe.
- **Multi-format outputs:** `jsonReportFile` and `markdownReportFile` default under `build/reports/sbob/xray/`; `htmlReportFile` and `textReportFile` are optional. Call `clearDefaultReports()` to emit only explicitly configured files. All configured output targets are validated up front (distinctness, symlinks, directories, symlinked parents, and `..` traversal) before scanning or writing any file, then written atomically (`writeTextAtomicallyNoSymlink`) before throwing `SbobFailureException` on `PARTIAL_UNVERIFIED` (unless `allowPartial = true`).
- **Configuration Cache compatibility:** Input/output annotations live strictly on task classes (`XraySbobTask` / `XrayDiffSbobTask`), not on `XraySpec`, keeping both tasks Configuration-Cache-safe (`XrayConfigurationCacheFunctionalTest`).

### 5.7 Library Comparison (`sbob xray-compare`)

Compares two or more candidate JARs or saved X-Ray JSON reports side by side (`XrayLibraryComparator.compare(reports: List<XrayReport>): XrayComparisonReport` in `:sbob:core`, rendered via `internal/XrayComparisonRenderer.kt` with `MarkdownSanitizer` + `kotlinx.serialization.json`):
```text
sbob xray-compare (--jar <path> | --report <json>)... (at least 2 total inputs)
                  [--format text|markdown|md|json] [--output <file>]
                  [--json-out <file>] [--markdown-out <file>] [--text-out <file>]
                  [--extra-sinks <tsv>]... [--target-jdk-home <dir>]
                  [--max-witnesses <n>] [--allow-partial]
```
- **Matrix model:** `XrayComparisonCandidate` summarizes each candidate's `subjectName`, `completeness`, worst-case `readinessTier`/`readinessRank` (from `report.enforcementReadiness()`), effects, `<clinit>` effects, risk flags, native libraries, env vars, `readsFullEnv`, system properties, and `guaranteeGapCount`. `XrayCapabilityMatrixRow` tabulates each `EFFECT` or `RISK_FLAG` row with per-candidate status `CLINIT` / `YES` / `NO` and `uniqueToCandidateIndex` highlighting capabilities unique to a single candidate.
- **Validation & exit codes:** Requires at least 2 total inputs across repeatable `--jar` and `--report` (else exit `18`). Validates every `--report` with `readXrayJsonNoSymlink` (strict UTF-8, `NOFOLLOW_LINKS`, 32 MiB bound) and every `--extra-sinks` with `validateReadableNoSymlink`. Writes validated multi-outputs atomically before checking `PARTIAL_UNVERIFIED` (exit `21` unless `--allow-partial`) on scanned `--jar` inputs (pre-loaded `--report` JSON snapshots are not gated).

---

## 6. Left to the Builder

- Exact internal file splitting in `sbob/core/src/main/kotlin/dev/mazewall/sbob/core/internal/` to stay under Detekt `MaxFileLength`, `TooManyFunctions`, and `LongMethod` limits.
- Visual CSS styling palette and responsive card layout details inside `xray-report.html`.
- Synthetic OCI/Docker image `.tar` / `.tar.gz` test fixture builder helpers (pure JVM, zero Docker daemon required).
- Exact PITest target class additions in `sbob/core/build.gradle.kts` (`PosixTarReader*`, `OciImageReader*`).

---

## 7. Verification Plan

- **`:sbob:core` unit & PITest suite:**
  - `PosixTarReader` & `OciImageReader`: Docker `save` `.tar`, OCI layout `.tar.gz` (including `manifest.json`/`index.json` trailing after blobs), OCI layout dir, unpacked rootfs dir, `.wh.*` & `.wh..wh..opq` whiteouts, JDK 8 & JDK 9–25 root skipping (keeping `jre/lib/ext/*.jar` and `-javaagent`/`-Xbootclasspath`/`-jar` targets), Buildpack loose `BOOT-INF/classes`, chroot-relative symlinks + ignoring non-JVM broken symlinks + flagging broken JVM symlinks, `config.json` secret redaction (`ENV` values + `-D` values), `zstd` fail-closed rejection (even with `--allow-partial`), outer/inner tar size & staging budget enforcement, path-traversal rejection, multi-platform selection.
  - `DependencyXrayScanner`: raw uncapped bytecode (proving `dev.mazewall.platform.*` spoof, Netty FFI signature, `org/apache/tomcat/jni/` builtin JNI model, and `library-capability-catalog.json` do NOT suppress or fabricate effects), uniform all-methods seeding (catching private/package-private methods), hybrid Multi-Release JAR handling (pinned image single-pass vs unpinned standalone multi-overlay union + future-JDK overlay handling), all 6 risk flags (`CLINIT_OS_SINK`, `ENV_AND_NET_EXFIL_PAIR`, `ENV_AND_EXEC_PAIR`, `BUILD_OR_AGENT_OS_HOOK` across processor/Gradle plugin/agent, `NATIVE_OR_FFI_CODE`, `DYNAMIC_CLASS_DEFINE`), strict reflection gap (`Class.forName("java.lang.Runtime").getMethod("exec", ...).invoke(...)`), high-impact cross-JAR reference detection (excluding `FS_READ`-only libs), ZIP hygiene fallback on signed/repacked JARs, `UNANALYZED_ARTIFACT` recorded only in `guaranteeGaps`, `PARTIAL_UNVERIFIED` fail-closed vs `--allow-partial`.
  - `XrayHtmlRenderer`: verifies CSP header, zero `innerHTML` usage, safe escaping of adversarial `</script><img src=x onerror=alert(1)>` strings in JAR paths/coordinates/entrypoints, and deterministic output across `text`, `markdown`, `json`, `html`.
  - PITest green on `:sbob:core:pitest` with `PosixTarReader*` and `OciImageReader*` added.
- **`:sbob:cli`:** End-to-end `SbobCli.execute` tests covering `--image`, `--rootfs-dir`, `--jar`, `--dir`, all 4 formats, stdout summary behavior for `--format html --output`, `zstd` rejection, and `PARTIAL_UNVERIFIED` fail-closed vs `--allow-partial`.
- **Repo gates:** `updateKotlinAbi`, `:sbob:core:check`, `:sbob:cli:check`, `:verifyArchitectureAtlas`, `:verifySupportedApiSurface`, `:verifyTestReflectionRatchet`, `:verifyPackageTopology`, `:verifyJpmsModules`, `:validateDocRefs`.
