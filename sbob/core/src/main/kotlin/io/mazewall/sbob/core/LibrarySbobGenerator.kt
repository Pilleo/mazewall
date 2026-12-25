package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.ClasspathCoordinateIndex
import io.mazewall.sbob.core.internal.EnvAndRuntimeContractScanner
import io.mazewall.sbob.core.internal.JdkRuntimeIndex
import io.mazewall.sbob.core.internal.JniLibraryCatalog
import io.mazewall.sbob.core.internal.LibraryCapabilityResolver
import io.mazewall.sbob.core.internal.LoggingConfigAnalyzer
import io.mazewall.sbob.core.internal.ReachabilityMetadataParser
import io.mazewall.sbob.core.internal.RtaCallGraphEngine
import io.mazewall.sbob.core.internal.UniversalEntrypointExtractor
import io.mazewall.sbob.core.internal.ZipHygieneScanner
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.LibraryEntrypointEffects
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobLibraryManifest
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDateTime
import java.util.TreeMap
import java.util.TreeSet
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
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
 * by seeding exported public/protected API methods (respecting JPMS `module-info.class` exports when present).
 */
public object LibrarySbobGenerator {
    private const val FIXED_ZIP_YEAR = 2020
    private val fixedLocalTime: LocalDateTime = LocalDateTime.of(FIXED_ZIP_YEAR, 1, 1, 0, 0, 0)
    private val trailingVersionRegex = Regex("-[0-9].*$")

    /** Analyzes a standalone library JAR without requiring `Main-Class`. */
    public fun analyzeLibraryJar(
        jarPath: Path,
        options: LibraryGeneratorOptions = LibraryGeneratorOptions(),
    ): SbobLibraryManifest {
        val universe = FatJarUniverse.open(jarPath)
        universe.validateHygiene()
        val rawEntries = ZipHygieneScanner.readVerifiedEntries(Files.readAllBytes(jarPath), jarPath.toString()).second
        val jpms = inspectModuleInfo(rawEntries["module-info.class"])
        val (moduleCoord, inferredVersion) = resolveModuleIdentity(jarPath, universe, rawEntries, jpms.first, options)
        val exportedPackages = resolveExportedPackages(universe, jpms.second)
        val apiMethods = collectExportedApiMethods(universe, exportedPackages)
        val serviceClasses = collectServiceProviders(universe)

        return JdkRuntimeIndex.open(options.targetJdkHome).use { jdkIndex ->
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
            SbobLibraryManifest(
                module = moduleCoord,
                version = inferredVersion,
                jarName = universe.jarName,
                canonicalContentSha256 = universe.canonicalContentSha256,
                exportedPackages = exportedPackages.sorted(),
                ceilingEffects = rtaOutcome.phaseAEffects.sortedBy { it.ordinal },
                steadyStateEffects = rtaOutcome.phaseBEffects.sortedBy { it.ordinal },
                environmentContract = envAndRuntime.environmentContract,
                requiresNativeAccess = envAndRuntime.requiresNativeAccess,
                bundledNativeLibraries = bundledLibs,
                reflectiveEscapes = escapes,
                entrypointEffects = entrypointEffects,
            )
        }
    }

    /** Embeds a deterministic `META-INF/sbob/sbob-library.yaml` inside [outputJar]. */
    public fun sealLibraryJar(
        inputJar: Path,
        outputJar: Path,
        options: LibraryGeneratorOptions = LibraryGeneratorOptions(),
    ): SbobLibraryManifest {
        val scan = ZipHygieneScanner.scanJar(inputJar)
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Input library JAR contains outer signatures and cannot be SBoB-sealed",
            )
        }
        val manifest = analyzeLibraryJar(inputJar, options)
        val entries = TreeMap<String, ByteArray>()
        ZipFile(inputJar.toFile()).use { zip ->
            val en = zip.entries()
            while (en.hasMoreElements()) {
                val entry = en.nextElement()
                if (!entry.isDirectory && !entry.name.startsWith(SbobSealManifest.SBOB_PREFIX)) {
                    entries[entry.name] = zip.getInputStream(entry).use { it.readAllBytes() }
                }
            }
        }
        entries[SbobSealManifest.PATH_LIBRARY_YAML] = manifest.toYaml().toByteArray(StandardCharsets.UTF_8)
        outputJar.parent?.let { Files.createDirectories(it) }
        ZipOutputStream(Files.newOutputStream(outputJar)).use { zos ->
            for ((name, bytes) in entries) {
                val ze = ZipEntry(name).apply { timeLocal = fixedLocalTime }
                zos.putNextEntry(ze)
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return manifest
    }

    /** Computes newly introduced effects, env vars, native libraries, and reflective escapes between versions. */
    public fun diff(
        baseline: SbobLibraryManifest,
        candidate: SbobLibraryManifest,
    ): LibraryCapabilityDiff {
        val baseEnv = (baseline.environmentContract.appEnvVars + baseline.environmentContract.libraryEnvVars).toSet()
        val candEnv = (candidate.environmentContract.appEnvVars + candidate.environmentContract.libraryEnvVars).toSet()
        val baseNative = baseline.bundledNativeLibraries.map { it.entryPath }.toSet()
        val candNative = candidate.bundledNativeLibraries.map { it.entryPath }.toSet()
        return LibraryCapabilityDiff(
            baselineModule = baseline.module,
            candidateModule = candidate.module,
            addedEffects = candidate.ceilingEffects.filter { it !in baseline.ceilingEffects }.sortedBy { it.ordinal },
            addedEnvVars = (candEnv - baseEnv).sorted(),
            addedNativeLibraries = (candNative - baseNative).sorted(),
            addedReflectiveEscapes = (candidate.reflectiveEscapes - baseline.reflectiveEscapes.toSet()).sorted(),
        )
    }

    private fun inspectModuleInfo(bytes: ByteArray?): Pair<String?, Set<String>> {
        if (bytes == null) return null to emptySet()
        val model = ClassFile.of().parse(bytes)
        val modAttr = model.findAttribute(Attributes.module()).orElse(null) ?: return null to emptySet()
        val moduleName = modAttr.moduleName().name().stringValue()
        val exports =
            modAttr
                .exports()
                .filter { it.exportsTo().isEmpty() }
                .map { it.exportedPackage().name().stringValue() }
                .toSortedSet()
        return moduleName to exports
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
        rawEntries["META-INF/MANIFEST.MF"]?.let { ClasspathCoordinateIndex.extractManifestModuleNames(it, manifestNames) }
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
        jpmsExports: Set<String>,
    ): Set<String> {
        if (jpmsExports.isNotEmpty()) {
            return jpmsExports
        }
        return universe.appClassNames
            .mapNotNull { internal -> internal.substringBeforeLast('/', "").takeIf(String::isNotEmpty) }
            .toSortedSet()
    }

    private fun collectExportedApiMethods(
        universe: ClasspathUniverse,
        exportedPackages: Set<String>,
    ): Set<MethodSignature> {
        val cf = ClassFile.of()
        val methods = sortedSetOf<MethodSignature>()
        val candidates =
            universe.appClassNames
                .sorted()
                .filter { internal ->
                    val pkg = internal.substringBeforeLast('/', "")
                    exportedPackages.isEmpty() || pkg in exportedPackages
                }
        for (internal in candidates) {
            val bytes = universe.findClassBytes(internal) ?: continue
            val model = cf.parse(bytes)
            if (model.flags().flagsMask() and ClassFile.ACC_PUBLIC != 0) {
                for (method in model.methods()) {
                    val flags = method.flags().flagsMask()
                    if ((flags and (ClassFile.ACC_PUBLIC or ClassFile.ACC_PROTECTED)) != 0) {
                        methods.add(MethodSignature(internal, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString()))
                    }
                }
            }
        }
        return methods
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
            .mapNotNull { method ->
                val fx =
                    RtaCallGraphEngine
                        .sliceLocalSubgraph(
                            entrypoint = method,
                            hierarchy = rtaOutcome.classHierarchy,
                            jdkIndex = jdkIndex,
                            reachability = reachability,
                            processInstantiated = rtaOutcome.callGraph.instantiatedTypes,
                            waivers = waivers,
                        ).sortedBy { it.ordinal }
                if (fx.isEmpty()) null else LibraryEntrypointEffects(method.toString(), fx)
            }
}
