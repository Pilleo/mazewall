package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.ClasspathCoordinateIndex
import dev.mazewall.sbob.core.internal.EnvAndRuntimeContractScanner
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.JniLibraryCatalog
import dev.mazewall.sbob.core.internal.LibraryCapabilityResolver
import dev.mazewall.sbob.core.internal.LoggingConfigAnalyzer
import dev.mazewall.sbob.core.internal.ReachabilityMetadataParser
import dev.mazewall.sbob.core.internal.RtaCallGraphEngine
import dev.mazewall.sbob.core.internal.UniversalEntrypointExtractor
import dev.mazewall.sbob.core.internal.UniverseScanner
import dev.mazewall.sbob.core.internal.ZipHygieneScanner
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LibraryEntrypointEffects
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobLibraryManifest
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.util.TreeMap
import java.util.TreeSet
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Options controlling library-level SBoB generation and sealing. */
public data class LibraryGeneratorOptions(
    public val module: String? = null,
    public val version: String? = null,
    public val targetJdkHome: Path? = null,
    public val waivers: SbobWaivers = SbobWaivers(),
    public val metadataRepos: List<Path> = emptyList(),
)

/** Capability escalation diff comparing a baseline and candidate [SbobLibraryManifest]. */
public data class LibraryCapabilityDiff(
    public val baselineModule: String,
    public val candidateModule: String,
    public val addedEffects: List<JvmEffect>,
    public val addedEnvVars: List<String>,
    public val addedNativeLibraries: List<String>,
    public val addedReflectiveEscapes: List<String>,
) {
    /** True when the candidate introduces any effect, env var, native library, or reflective escape absent from the baseline. */
    public val hasEscalation: Boolean
        get() =
            addedEffects.isNotEmpty() ||
                addedEnvVars.isNotEmpty() ||
                addedNativeLibraries.isNotEmpty() ||
                addedReflectiveEscapes.isNotEmpty()
}

/**
 * Generates, seals, and diffs standalone library-level SBoB manifests (`META-INF/sbob/sbob-library.yaml`)
 * by seeding exported public/protected API methods (respecting JPMS `module-info.class` exports and `provides`).
 */
public object LibrarySbobGenerator {
    private const val FIXED_ZIP_YEAR = 2020
    private const val MIN_JPMS_FEATURE = 9
    private const val MANIFEST_PATH = "META-INF/MANIFEST.MF"
    private const val VERSIONS_PREFIX = "META-INF/versions/"
    private val fixedLocalTime: LocalDateTime = LocalDateTime.of(FIXED_ZIP_YEAR, 1, 1, 0, 0, 0)
    private val trailingVersionRegex = Regex("-[0-9].*$")

    private data class JpmsInfo(
        val moduleName: String?,
        val exportedPackages: Set<String>,
        val providedClasses: Set<String>,
        val isOpenModule: Boolean = false,
    )

    private data class LibraryAnalysisBundle(
        val manifest: SbobLibraryManifest,
        val rawEntries: Map<String, ByteArray>,
    )

    /** Analyzes a standalone library JAR without requiring `Main-Class`. */
    public fun analyzeLibraryJar(
        jarPath: Path,
        options: LibraryGeneratorOptions = LibraryGeneratorOptions(),
    ): SbobLibraryManifest {
        validateWaiverExpirations(options.waivers)
        val jarBytes = Files.readAllBytes(jarPath)
        val (scan, rawEntries) = ZipHygieneScanner.readVerifiedEntries(jarBytes, jarPath.toString())
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Input library JAR contains outer signatures and cannot be SBoB-sealed",
            )
        }
        return analyzeFromBytes(jarPath, jarBytes, scan, rawEntries, options).manifest
    }

    /** Embeds a deterministic `META-INF/sbob/sbob-library.yaml` inside [outputJar] atomically. */
    public fun sealLibraryJar(
        inputJar: Path,
        outputJar: Path,
        options: LibraryGeneratorOptions = LibraryGeneratorOptions(),
    ): SbobLibraryManifest {
        validateWaiverExpirations(options.waivers)
        val jarBytes = Files.readAllBytes(inputJar)
        val (scan, rawEntries) = ZipHygieneScanner.readVerifiedEntries(jarBytes, inputJar.toString())
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Input library JAR contains outer signatures and cannot be SBoB-sealed",
            )
        }
        val bundle = analyzeFromBytes(inputJar, jarBytes, scan, rawEntries, options)
        val entries = TreeMap<String, ByteArray>()
        for ((name, bytes) in bundle.rawEntries) {
            if (!name.startsWith(SbobSealManifest.SBOB_PREFIX)) {
                entries[name] = bytes
            }
        }
        entries[SbobSealManifest.PATH_LIBRARY_YAML] = bundle.manifest.toYaml().toByteArray(StandardCharsets.UTF_8)
        writeSealedJarAtomically(outputJar, entries)
        return bundle.manifest
    }

    /**
     * Computes newly introduced ceiling/steady-state effects, env/sysprop/wildcard accesses,
     * native-access or native-library hash regressions, reflective escapes, and entrypoint escalations.
     */
    public fun diff(
        baseline: SbobLibraryManifest,
        candidate: SbobLibraryManifest,
    ): LibraryCapabilityDiff {
        val addedCeiling = candidate.ceilingEffects.filter { it !in baseline.ceilingEffects }
        val addedSteady = candidate.steadyStateEffects.filter { it !in baseline.steadyStateEffects }
        val addedEffects = (addedCeiling + addedSteady).distinct().sortedBy { it.ordinal }
        val addedEnvVars = diffEnvironment(baseline.environmentContract, candidate.environmentContract)
        val addedNativeLibs = diffNativeLibraries(baseline, candidate)
        val addedEscapes = diffEscapesAndEntrypoints(baseline, candidate)
        return LibraryCapabilityDiff(
            baselineModule = baseline.module,
            candidateModule = candidate.module,
            addedEffects = addedEffects,
            addedEnvVars = addedEnvVars,
            addedNativeLibraries = addedNativeLibs,
            addedReflectiveEscapes = addedEscapes,
        )
    }

    private fun analyzeFromBytes(
        jarPath: Path,
        jarBytes: ByteArray,
        scan: ZipHygieneScanner.CentralDirectoryScan,
        rawEntries: Map<String, ByteArray>,
        options: LibraryGeneratorOptions,
    ): LibraryAnalysisBundle {
        val baseUniverse = UniverseScanner.loadFatJarBytes(jarPath.fileName.toString(), jarBytes, PackagingLayout.FAT_JAR, scan)
        baseUniverse.validateHygiene()
        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
            val universe =
                (baseUniverse as? SnapshotUniverse)
                    ?.withMultiReleaseTarget(jdkIndex.featureVersion)
                    ?: baseUniverse
            val moduleInfoBytes = resolveModuleInfoBytes(rawEntries, jdkIndex.featureVersion)
            val jpms = inspectModuleInfo(moduleInfoBytes)
            val (moduleCoord, inferredVersion) = resolveModuleIdentity(jarPath, universe, rawEntries, jpms.moduleName, options)
            val exportedPackages = resolveExportedPackages(universe, jpms)
            val apiMethods = collectExportedApiMethods(universe, exportedPackages)
            val manifestExportedPackages =
                (
                    exportedPackages
                        ?: universe.appClassNames
                            .mapNotNull { internal -> internal.substringBeforeLast('/', "").takeIf(String::isNotEmpty) }
                            .toSortedSet()
                ).sorted()
            val serviceClasses = (collectServiceProviders(universe) + jpms.providedClasses).toSortedSet()
            val reachability = ReachabilityMetadataParser.parse(universe, options.metadataRepos)
            val logging = LoggingConfigAnalyzer.analyze(universe)
            val appGraph = buildLibraryAppGraph(apiMethods, serviceClasses)
            val rtaOutcome =
                RtaCallGraphEngine.analyze(
                    universe = universe,
                    jdkIndex = jdkIndex,
                    appGraph = appGraph,
                    reachability = reachability,
                    logging = logging,
                    waivers = options.waivers,
                    librarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
                )
            val envAndRuntime = EnvAndRuntimeContractScanner.scan(universe, rtaOutcome)
            val lifecycleRoots = collectLifecycleRoots(universe, serviceClasses)
            val entrypointEffects =
                computePerEntrypointEffects(apiMethods + lifecycleRoots, rtaOutcome, jdkIndex, reachability, options.waivers)
            val escapes =
                rtaOutcome.escapeFindings
                    .map { finding -> "${finding.type.name}:${finding.caller}" }
                    .distinct()
                    .sorted()
            val bundledLibs =
                universe.nativeLibraryEntries.map { entry ->
                    SbobJvmProfile.BundledLibrary(
                        entryPath = entry.entryPath,
                        sha256 = entry.sha256,
                        jniSummaryCatalogId = JniLibraryCatalog.findMatchingCatalogId(entry.entryPath),
                    )
                }
            val manifest =
                SbobLibraryManifest(
                    module = moduleCoord,
                    version = inferredVersion,
                    jarName = universe.jarName,
                    canonicalContentSha256 = universe.canonicalContentSha256,
                    exportedPackages = manifestExportedPackages,
                    ceilingEffects = rtaOutcome.phaseAEffects.sortedBy { it.ordinal },
                    steadyStateEffects = rtaOutcome.phaseBEffects.sortedBy { it.ordinal },
                    environmentContract = envAndRuntime.environmentContract,
                    requiresNativeAccess = envAndRuntime.requiresNativeAccess,
                    bundledNativeLibraries = bundledLibs,
                    reflectiveEscapes = escapes,
                    entrypointEffects = entrypointEffects,
                )
            LibraryAnalysisBundle(manifest, rawEntries)
        }
    }

    private fun validateWaiverExpirations(waivers: SbobWaivers) {
        val today = LocalDate.now(ZoneOffset.UTC)
        for (entry in waivers.waivers) {
            if (entry.isExpiredOn(today)) {
                throw SbobFailureException(
                    ExitCode.ERR_EXPIRED_WAIVER,
                    "Waiver '${entry.id}' for '${entry.caller}' expired on ${entry.expiresOnUtc.orEmpty()} (ref date: $today)",
                )
            }
        }
    }

    private fun writeSealedJarAtomically(
        outputJar: Path,
        entries: Map<String, ByteArray>,
    ) {
        val parent = outputJar.toAbsolutePath().parent
        if (parent != null) Files.createDirectories(parent)
        val tempJar = Files.createTempFile(parent, "sbob-lib-", ".jar.tmp")
        var moved = false
        try {
            ZipOutputStream(Files.newOutputStream(tempJar)).use { zos ->
                // Place META-INF/MANIFEST.MF first so JarInputStream.getManifest() finds it reliably.
                entries[MANIFEST_PATH]?.let { writeZipEntry(zos, MANIFEST_PATH, it) }
                for ((name, bytes) in entries) {
                    if (name == MANIFEST_PATH) continue
                    writeZipEntry(zos, name, bytes)
                }
            }
            try {
                Files.move(tempJar, outputJar, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tempJar, outputJar, StandardCopyOption.REPLACE_EXISTING)
            }
            moved = true
        } finally {
            if (!moved) {
                Files.deleteIfExists(tempJar)
            }
        }
    }

    private fun writeZipEntry(
        zos: ZipOutputStream,
        name: String,
        bytes: ByteArray,
    ) {
        val ze = ZipEntry(name).apply { timeLocal = fixedLocalTime }
        zos.putNextEntry(ze)
        if (!name.endsWith("/")) {
            zos.write(bytes)
        }
        zos.closeEntry()
    }

    private fun diffEnvironment(
        base: SbobJvmProfile.EnvironmentContract,
        cand: SbobJvmProfile.EnvironmentContract,
    ): List<String> {
        val baseEnv = (base.appEnvVars + base.libraryEnvVars).toSet()
        val candEnv = (cand.appEnvVars + cand.libraryEnvVars).toSet()
        val baseProps = (base.appSystemProperties + base.librarySystemProperties).toSet()
        val candProps = (cand.appSystemProperties + cand.librarySystemProperties).toSet()
        return buildList {
            addAll((candEnv - baseEnv).sorted())
            addAll((candProps - baseProps).sorted().map { "sysprop:$it" })
            if (cand.hasUnresolvedEnvLookup && !base.hasUnresolvedEnvLookup) add("<wildcard:env>")
            if (cand.readsFullEnvironmentMap && !base.readsFullEnvironmentMap) add("<wildcard:full-env-map>")
            if (cand.hasUnresolvedSystemPropertyLookup && !base.hasUnresolvedSystemPropertyLookup) add("<wildcard:sysprop>")
            if (cand.readsFullSystemProperties && !base.readsFullSystemProperties) add("<wildcard:full-sysprop-map>")
        }
    }

    private fun diffNativeLibraries(
        baseline: SbobLibraryManifest,
        candidate: SbobLibraryManifest,
    ): List<String> {
        val baseByPath = baseline.bundledNativeLibraries.associate { it.entryPath to it.sha256 }
        return buildList {
            for (lib in candidate.bundledNativeLibraries.sortedBy { it.entryPath }) {
                val prevSha = baseByPath[lib.entryPath]
                if (prevSha == null) {
                    add(lib.entryPath)
                } else if (prevSha != lib.sha256) {
                    add("${lib.entryPath}@sha256:${lib.sha256}")
                }
            }
            if (candidate.requiresNativeAccess && !baseline.requiresNativeAccess) {
                add("<requires-native-access>")
            }
        }
    }

    private fun diffEscapesAndEntrypoints(
        baseline: SbobLibraryManifest,
        candidate: SbobLibraryManifest,
    ): List<String> {
        val out = (candidate.reflectiveEscapes - baseline.reflectiveEscapes.toSet()).toMutableSet()
        val baseByMethod = baseline.entrypointEffects.associate { it.method to it.effects.toSet() }
        for (entry in candidate.entrypointEffects) {
            val prevFx = baseByMethod[entry.method].orEmpty()
            val addedFx = entry.effects.filter { it !in prevFx }
            for (fx in addedFx) {
                out.add("ENTRYPOINT_EFFECT_ADDED:${entry.method}:${fx.name}")
            }
        }
        return out.sorted()
    }

    private fun resolveModuleInfoBytes(
        rawEntries: Map<String, ByteArray>,
        targetFeature: Int,
    ): ByteArray? {
        val base = rawEntries["module-info.class"]
        if (!isMultiReleaseJar(rawEntries[MANIFEST_PATH])) return base
        return rawEntries.entries
            .mapNotNull { (name, bytes) -> parseVersionedModuleInfoVersion(name, targetFeature)?.let { it to bytes } }
            .maxByOrNull { it.first }
            ?.second
            ?: base
    }

    private fun parseVersionedModuleInfoVersion(
        name: String,
        targetFeature: Int,
    ): Int? {
        if (!name.startsWith(VERSIONS_PREFIX)) return null
        val verStr = name.removePrefix(VERSIONS_PREFIX).substringBefore('/')
        if (name != "$VERSIONS_PREFIX$verStr/module-info.class") return null
        return verStr.toIntOrNull()?.takeIf { it in MIN_JPMS_FEATURE..targetFeature }
    }

    private fun isMultiReleaseJar(manifestBytes: ByteArray?): Boolean =
        manifestBytes?.let { bytes ->
            try {
                java.io
                    .ByteArrayInputStream(bytes)
                    .use { java.util.jar.Manifest(it) }
                    .mainAttributes
                    .getValue("Multi-Release")
                    .equals("true", ignoreCase = true)
            } catch (_: java.io.IOException) {
                false
            } catch (_: IllegalArgumentException) {
                false
            }
        } == true

    private fun inspectModuleInfo(bytes: ByteArray?): JpmsInfo {
        if (bytes == null) return JpmsInfo(null, emptySet(), emptySet())
        val model = ClassFile.of().parse(bytes)
        val modAttr = model.findAttribute(Attributes.module()).orElse(null) ?: return JpmsInfo(null, emptySet(), emptySet())
        val moduleName = modAttr.moduleName().name().stringValue()
        val isOpen = (modAttr.moduleFlagsMask() and ClassFile.ACC_OPEN) != 0
        // Include unqualified/qualified exports and opens so reflective consumer API surfaces are analyzed.
        val exports =
            (
                modAttr.exports().map { it.exportedPackage().name().stringValue() } +
                    modAttr.opens().map { it.openedPackage().name().stringValue() }
            ).toSortedSet()
        val provides =
            modAttr
                .provides()
                .flatMap { prov -> prov.providesWith().map { it.asInternalName() } }
                .toSortedSet()
        return JpmsInfo(moduleName, exports, provides, isOpenModule = isOpen)
    }

    private fun resolveModuleIdentity(
        jarPath: Path,
        universe: ClasspathUniverse,
        rawEntries: Map<String, ByteArray>,
        jpmsName: String?,
        options: LibraryGeneratorOptions,
    ): Pair<String, String?> {
        val pomEntry =
            rawEntries.entries
                .firstOrNull { (k, _) -> k.startsWith("META-INF/maven/") && k.endsWith("/pom.properties") }
                ?.let { (_, v) -> ClasspathCoordinateIndex.parsePomProperties(v) }
        val manifestNames = sortedSetOf<String>()
        rawEntries[MANIFEST_PATH]?.let { ClasspathCoordinateIndex.extractManifestModuleNames(it, manifestNames) }
        val moduleCoord =
            options.module?.takeIf(String::isNotBlank)
                ?: pomEntry?.first
                ?: manifestNames.firstOrNull()?.let { "$it:library" }
                ?: jpmsName?.let { "$it:library" }
                ?: "local:${jarPath.fileName.toString().removeSuffix(".jar").replace(trailingVersionRegex, "")}"
        val version = options.version?.takeIf(String::isNotBlank) ?: pomEntry?.second ?: universe.mainAttributes["Implementation-Version"]
        return moduleCoord to version
    }

    private fun resolveExportedPackages(
        universe: ClasspathUniverse,
        jpms: JpmsInfo,
    ): Set<String>? {
        if (jpms.moduleName == null || jpms.isOpenModule) {
            return null
        }
        if (jpms.exportedPackages.isNotEmpty()) {
            return jpms.exportedPackages
        }
        return universe.appClassNames
            .mapNotNull { internal -> internal.substringBeforeLast('/', "").takeIf(String::isNotEmpty) }
            .toSortedSet()
    }

    private fun collectExportedApiMethods(
        universe: ClasspathUniverse,
        exportedPackages: Set<String>?,
    ): Set<MethodSignature> {
        val cf = ClassFile.of()
        val methods = sortedSetOf<MethodSignature>()
        val candidates =
            universe.appClassNames
                .sorted()
                .filter { internal ->
                    val pkg = internal.substringBeforeLast('/', "")
                    exportedPackages == null || pkg in exportedPackages
                }
        for (internal in candidates) {
            val bytes = universe.findClassBytes(internal) ?: continue
            val model = cf.parse(bytes)
            if (model.flags().flagsMask() and ClassFile.ACC_PUBLIC == 0) continue
            collectPublicAndInheritedMethods(universe, cf, internal, model, methods)
        }
        return methods
    }

    private fun collectPublicAndInheritedMethods(
        universe: ClasspathUniverse,
        cf: ClassFile,
        rootInternal: String,
        rootModel: java.lang.classfile.ClassModel,
        out: MutableSet<MethodSignature>,
    ) {
        val queue = ArrayDeque<Pair<String, java.lang.classfile.ClassModel>>()
        val visited = HashSet<String>()
        visited.add(rootInternal)
        queue.add(rootInternal to rootModel)
        while (queue.isNotEmpty()) {
            val (owner, model) = queue.removeFirst()
            collectExposedMethodsFromModel(rootInternal, owner, model, out)
            model.superclass().ifPresent { superRef ->
                enqueueSupertype(superRef.asInternalName(), universe, cf, visited, queue)
            }
            for (ifaceRef in model.interfaces()) {
                enqueueSupertype(ifaceRef.asInternalName(), universe, cf, visited, queue)
            }
        }
    }

    private fun collectExposedMethodsFromModel(
        rootInternal: String,
        owner: String,
        model: java.lang.classfile.ClassModel,
        out: MutableSet<MethodSignature>,
    ) {
        val isSuperInterface = owner != rootInternal && (model.flags().flagsMask() and ClassFile.ACC_INTERFACE) != 0
        for (method in model.methods()) {
            val flags = method.flags().flagsMask()
            val name = method.methodName().stringValue()
            val skipCtor = owner != rootInternal && (name == "<init>" || name == "<clinit>")
            val skipIfaceStatic = isSuperInterface && (flags and ClassFile.ACC_STATIC) != 0
            val isExposed = (flags and (ClassFile.ACC_PUBLIC or ClassFile.ACC_PROTECTED)) != 0
            if (!skipCtor && !skipIfaceStatic && isExposed) {
                out.add(MethodSignature(owner, name, method.methodTypeSymbol().descriptorString()))
            }
        }
    }

    private fun enqueueSupertype(
        internalName: String,
        universe: ClasspathUniverse,
        cf: ClassFile,
        visited: MutableSet<String>,
        queue: ArrayDeque<Pair<String, java.lang.classfile.ClassModel>>,
    ) {
        if (visited.add(internalName)) {
            universe.findClassBytes(internalName)?.let { superBytes ->
                queue.add(internalName to cf.parse(superBytes))
            }
        }
    }

    private fun collectServiceProviders(universe: ClasspathUniverse): Set<String> {
        val providers = TreeSet<String>()
        for (path in universe.listResources("META-INF/services/")) {
            for (raw in universe.readAllResources(path)) {
                String(raw, StandardCharsets.UTF_8)
                    .lineSequence()
                    .map { it.substringBefore('#').trim() }
                    .filter { it.isNotEmpty() }
                    .forEach { providers.add(it.replace('.', '/')) }
            }
        }
        return providers
    }

    private fun buildLibraryAppGraph(
        apiMethods: Set<MethodSignature>,
        serviceClasses: Set<String>,
    ): UniversalEntrypointExtractor.ExtractedApplicationGraph {
        val owners = (apiMethods.map { it.owner } + serviceClasses).toSortedSet()
        return UniversalEntrypointExtractor.ExtractedApplicationGraph(
            entryClassInternal = owners.firstOrNull() ?: "module-info",
            launcherMainClass = null,
            phaseARootClasses = serviceClasses,
            phaseAInstantiatedClasses = owners,
            explicitSteadyStateRootMethods = apiMethods,
            universalScopedMethods = emptySet(),
            reflectiveCallerBindings = emptyMap(),
            scopedCandidates = emptyList(),
            httpEndpoints = emptyList(),
            serviceProviderClasses = serviceClasses,
            scheduledMethods = emptySet(),
            additionalEffects = emptySet(),
            synthesizedAnnotationInterfaces = emptySet(),
            isolatedBuildToolClassPrefixes = emptySet(),
            exemptReflectiveBootstrapOwners = emptySet(),
            reflectiveLookupWrappers = emptyList(),
            syntheticGlueClasses = emptySet(),
        )
    }

    private fun collectLifecycleRoots(
        universe: ClasspathUniverse,
        serviceClasses: Set<String>,
    ): Set<MethodSignature> {
        val cf = ClassFile.of()
        val roots = sortedSetOf<MethodSignature>()
        for (internal in universe.appClassNames.sorted()) {
            val bytes = universe.findClassBytes(internal) ?: continue
            val model = cf.parse(bytes)
            for (method in model.methods()) {
                val name = method.methodName().stringValue()
                val desc = method.methodTypeSymbol().descriptorString()
                if (name == "<clinit>" && desc == "()V") {
                    roots.add(MethodSignature(internal, name, desc))
                } else if (internal in serviceClasses && name == "<init>" && desc == "()V") {
                    roots.add(MethodSignature(internal, name, desc))
                }
            }
        }
        return roots
    }

    private fun computePerEntrypointEffects(
        apiMethods: Set<MethodSignature>,
        rtaOutcome: RtaCallGraphEngine.AnalysisOutcome,
        jdkIndex: JdkRuntimeIndex,
        reachability: ReachabilityMetadataParser.ParsedMetadata,
        waivers: SbobWaivers,
    ): List<LibraryEntrypointEffects> =
        apiMethods
            .sorted()
            .map { method ->
                val fx =
                    RtaCallGraphEngine
                        .sliceLocalSubgraphDetailed(
                            entrypoint = method,
                            hierarchy = rtaOutcome.classHierarchy,
                            jdkIndex = jdkIndex,
                            reachability = reachability,
                            processInstantiated = rtaOutcome.callGraph.instantiatedTypes,
                            waivers = waivers,
                            options = RtaCallGraphEngine.SliceOptions(dispatchRootVirtually = true),
                        ).effects
                        .sortedBy { it.ordinal }
                // Emit zero-effect entries as well so LibraryCapabilityResolver has a complete inventory.
                LibraryEntrypointEffects(method.toString(), fx)
            }
}
