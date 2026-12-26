package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.ExplodedAotUniverse
import io.mazewall.sbob.core.FatJarUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.NativeBinarySealer
import io.mazewall.sbob.core.NativeSealMode
import io.mazewall.sbob.core.SbobDiffFormat
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.core.SbobProfileDiffer
import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.core.SinkSiteManifest
import io.mazewall.sbob.core.SinkSiteReconciler
import io.mazewall.sbob.graalvm.PointsToMethodNode
import io.mazewall.sbob.graalvm.PointsToUniverseData
import io.mazewall.sbob.graalvm.PointsToUniverseExtractor
import io.mazewall.sbob.graalvm.RtaVsPointsToBenchmark
import io.mazewall.sbob.graalvm.SbobArtifactWriter
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.LibraryCapabilityPolicy
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.SbobWaivers
import java.io.PrintWriter
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.util.Locale
import java.util.zip.ZipFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object CliCommandExecutor {
    private val subcommandHandlers: Map<String, (ParsedCliArgs, PrintWriter) -> Unit> =
        mapOf(
            "generate" to ::executeGenerate,
            "explain" to ::executeExplain,
            "diff" to ::executeDiff,
            "reconcile" to ::executeReconcile,
            "xray" to CliXrayCommand::execute,
            "xray-diff" to CliXrayDiffCommand::execute,
            "seal-jar" to ::executeSealJar,
            "seal-classpath-dir" to { parsed, out ->
                CliLibraryCommands.executeSealClasspathDir(
                    parsed = parsed,
                    out = out,
                    options = parseGeneratorOptions(parsed, PackagingLayout.CLASSPATH_DIR),
                )
            },
            "seal-native" to ::executeSealNative,
            "generate-library" to CliLibraryCommands::executeGenerateLibrary,
            "seal-library" to CliLibraryCommands::executeSealLibrary,
            "attach-signature" to ::executeAttachSignature,
            "verify-digest" to ::executeVerifyDigest,
            "benchmark-graalvm" to ::executeBenchmarkGraalvm,
            "print-jlink" to ::executePrintJlink,
        )

    fun run(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ): Int {
        val handler =
            subcommandHandlers[parsed.subcommand]
                ?: throw IllegalArgumentException("Unknown subcommand '${parsed.subcommand}'")
        handler(parsed, out)
        return 0
    }

    private fun executeGenerate(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val outputDir = Path.of(parsed.requiredSingle("output-dir"))
        val (universe, defaultLayout) = resolveUniverse(parsed)
        val options = parseGeneratorOptions(parsed, defaultLayout)
        val result = SbobGenerator.analyze(universe, options)
        val written = SbobArtifactWriter.emitArtifacts(result, outputDir)
        out.println("Generated ${written.size} SBoB artifacts in $outputDir (canonical=${result.canonicalContentSha256})")
    }

    private fun executeExplain(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val format = (parsed.optionalSingle("format") ?: "text").lowercase(Locale.ROOT)
        val maxWitnessesRaw = parsed.optionalSingle("max-witnesses")
        val maxWitnesses =
            if (maxWitnessesRaw == null) {
                SbobGenerator.DEFAULT_MAX_WITNESSES_PER_EFFECT
            } else {
                maxWitnessesRaw.toIntOrNull()?.takeIf { it >= 1 }
                    ?: throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "Invalid --max-witnesses '$maxWitnessesRaw'; expected positive integer",
                    )
            }
        val (universe, defaultLayout) = resolveUniverse(parsed)
        val options = parseGeneratorOptions(parsed, defaultLayout)
        val targets = parsed.multi("target")
        val sinkSitesOutRaw = parsed.optionalSingle("sink-sites-out")
        val report =
            if (sinkSitesOutRaw != null) {
                val (explainReport, manifest) =
                    SbobGenerator.explainWithSinkSites(universe, options, maxWitnessesPerEffect = maxWitnesses, targets = targets)
                val dest = Path.of(sinkSitesOutRaw)
                dest.parent?.let { Files.createDirectories(it) }
                Files.writeString(dest, manifest.toJson(), StandardCharsets.UTF_8)
                explainReport
            } else {
                SbobGenerator.explain(universe, options, maxWitnessesPerEffect = maxWitnesses, targets = targets)
            }
        val rendered =
            when (format) {
                "text" -> report.toText()
                "json" -> report.toJson()
                else ->
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "Unsupported --format '$format'; expected text | json",
                    )
            }
        parsed.optionalSingle("output")?.let { outputRaw ->
            val dest = Path.of(outputRaw)
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, rendered, StandardCharsets.UTF_8)
        }
        out.print(rendered)
        if (!rendered.endsWith("\n")) {
            out.println()
        }
    }

    private fun executeDiff(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val baselinePath = Path.of(parsed.requiredSingle("baseline"))
        val candidatePath = Path.of(parsed.requiredSingle("candidate"))
        val formatRaw = (parsed.optionalSingle("format") ?: "text").lowercase(Locale.ROOT)
        val format =
            when (formatRaw) {
                "text" -> SbobDiffFormat.TEXT
                "json" -> SbobDiffFormat.JSON
                "markdown", "md" -> SbobDiffFormat.MARKDOWN
                "sarif" -> SbobDiffFormat.SARIF
                else ->
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "Unsupported --format '$formatRaw'; expected text | json | markdown | sarif",
                    )
            }
        val diff = SbobProfileDiffer.diffPaths(baselinePath, candidatePath)
        val rendered = diff.render(format)
        parsed.optionalSingle("output")?.let { outputRaw ->
            val dest = Path.of(outputRaw)
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, rendered, StandardCharsets.UTF_8)
        }
        out.print(rendered)
        if (!rendered.endsWith("\n")) {
            out.println()
        }
        if (parsed.hasFlag("fail-on-escalation") && diff.hasEscalation) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "SBoB capability escalation detected between '${diff.baselineProfileName}' and '${diff.candidateProfileName}'",
            )
        }
    }

    private fun executeReconcile(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val format = (parsed.optionalSingle("format") ?: "text").lowercase(Locale.ROOT)
        val traceRaw =
            parsed.optionalSingle("trace")
                ?: parsed.requiredSingle("profile-doc")
        val profilePath = Path.of(traceRaw)
        if (!Files.isRegularFile(profilePath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing runtime trace file: $profilePath")
        }
        val minCoverage = parseMinCoverage(parsed.optionalSingle("min-coverage"), "min-coverage")
        val minSteadyStateCoverage = parseMinCoverage(parsed.optionalSingle("min-steady-state-coverage"), "min-steady-state-coverage")
        val manifest = resolveManifestForReconcile(parsed)
        parsed.optionalSingle("sink-sites-out")?.let { sinkSitesOutRaw ->
            val dest = Path.of(sinkSitesOutRaw)
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, manifest.toJson(), StandardCharsets.UTF_8)
        }
        val report =
            SinkSiteReconciler.reconcileTraceJson(
                manifest = manifest,
                traceJson = Files.readString(profilePath, StandardCharsets.UTF_8),
                containerName = parsed.optionalSingle("container"),
            )
        parsed.optionalSingle("admission-draft-out")?.let { draftOutRaw ->
            val dest = Path.of(draftOutRaw)
            dest.parent?.let { Files.createDirectories(it) }
            val draftName = parsed.optionalSingle("profile-name") ?: sanitizeDraftProfileName(manifest.jarName)
            Files.writeString(dest, SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, draftName), StandardCharsets.UTF_8)
        }
        val rendered = renderReconcileReport(format, report)
        parsed.optionalSingle("output")?.let { outputRaw ->
            val dest = Path.of(outputRaw)
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, rendered, StandardCharsets.UTF_8)
        }
        out.print(rendered)
        if (!rendered.endsWith("\n")) {
            out.println()
        }
        enforceReconcileGates(parsed, minCoverage, minSteadyStateCoverage, report)
    }

    private fun resolveManifestForReconcile(parsed: ParsedCliArgs): SinkSiteManifest {
        val sinkSitesPathRaw = parsed.optionalSingle("sink-sites") ?: return run {
            val (universe, defaultLayout) = resolveUniverse(parsed)
            val options = parseGeneratorOptions(parsed, defaultLayout)
            SbobGenerator.sinkSites(universe, options)
        }
        val path = Path.of(sinkSitesPathRaw)
        if (!Files.isRegularFile(path)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing sink-sites manifest: $path")
        }
        return SinkSiteManifest.fromJson(Files.readString(path, StandardCharsets.UTF_8))
    }

    private fun renderReconcileReport(
        format: String,
        report: io.mazewall.sbob.core.SinkSiteReconciliationReport,
    ): String =
        when (format) {
            "text" -> report.toText()
            "json" -> report.toJson()
            else ->
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unsupported --format '$format'; expected text | json",
                )
        }

    private fun enforceReconcileGates(
        parsed: ParsedCliArgs,
        minCoverage: Double?,
        minSteadyStateCoverage: Double?,
        report: io.mazewall.sbob.core.SinkSiteReconciliationReport,
    ) {
        if (parsed.hasFlag("fail-on-escape") && report.outOfModelEscapes.isNotEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Reconciliation found ${report.outOfModelEscapes.size} out-of-model escape(s)",
            )
        }
        enforceCoverageGate(report.primaryObservedCoveragePercent, minCoverage, "Primary observed", "--min-coverage")
        enforceCoverageGate(
            report.steadyStateObservedCoveragePercent,
            minSteadyStateCoverage,
            "Steady-state observed",
            "--min-steady-state-coverage",
        )
    }

    private fun enforceCoverageGate(
        actual: Double,
        threshold: Double?,
        label: String,
        flag: String,
    ) {
        if (threshold != null && actual < threshold) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "$label coverage ${"%.1f".format(Locale.ROOT, actual)}% is below $flag $threshold%",
            )
        }
    }

    private fun parseMinCoverage(
        raw: String?,
        flagName: String,
    ): Double? {
        if (raw == null) return null
        val value = raw.toDoubleOrNull()
        if (value == null || !value.isFinite() || value < 0.0 || value > MAX_COVERAGE_PERCENT) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid --$flagName '$raw'; expected finite number in [0, 100]",
            )
        }
        return value
    }

    private fun executeSealJar(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val inputJar = Path.of(parsed.requiredSingle("input-jar"))
        val outputJar = Path.of(parsed.requiredSingle("output-jar"))
        val options = parseGeneratorOptions(parsed, PackagingLayout.FAT_JAR)
        val result = JarSealer.sealFatJar(inputJar, outputJar, options)
        out.println("Sealed $outputJar (canonical=${result.canonicalContentSha256})")
    }

    private fun executeSealNative(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val inputBinary = Path.of(parsed.requiredSingle("input-binary"))
        val sbobDir = parsed.optionalSingle("sbob-dir")
        val classDirs = parsed.multi("classes-dir")
        require((sbobDir != null) xor classDirs.isNotEmpty()) {
            "seal-native requires exactly one of --sbob-dir or --classes-dir + --entry-class"
        }
        val outputBinary = parsed.optionalSingle("output-binary")
        val detachedSeal = parsed.optionalSingle("detached-seal")
        require((outputBinary != null) xor (detachedSeal != null)) {
            "seal-native requires exactly one of --output-binary or --detached-seal"
        }
        val (mode, outPath) =
            if (outputBinary != null) {
                NativeSealMode.EMBEDDED_ELF_SECTION to Path.of(outputBinary)
            } else {
                NativeSealMode.DETACHED_SIDECAR to Path.of(requireNotNull(detachedSeal))
            }
        val objcopy = parsed.optionalSingle("objcopy") ?: "objcopy"
        val sealed =
            if (sbobDir != null) {
                NativeBinarySealer.sealFromArtifactsDir(
                    inputBinary = inputBinary,
                    sbobArtifactsDir = Path.of(sbobDir),
                    outputPath = outPath,
                    mode = mode,
                    objcopyExecutable = objcopy,
                )
            } else {
                val entryClass = resolveEntryClassFlag(parsed)
                val depJars = parsed.multi("dependency-jar").map { Path.of(it) }
                val universe =
                    ExplodedAotUniverse.openPreNativeClasspath(
                        classesDirs = classDirs.map { Path.of(it) },
                        dependencyJars = depJars,
                        entryClass = entryClass,
                    )
                val options = parseGeneratorOptions(parsed, PackagingLayout.NATIVE_BINARY)
                val analysis = SbobGenerator.analyze(universe, options)
                NativeBinarySealer.sealFromGeneratorResult(
                    inputBinary = inputBinary,
                    result = analysis,
                    outputPath = outPath,
                    mode = mode,
                    objcopyExecutable = objcopy,
                )
            }
        out.println("Sealed native binary ${sealed.outputPath} (mode=${sealed.mode}, canonical=${sealed.canonicalBinarySha256})")
    }

    private fun executeAttachSignature(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val inputJar = Path.of(parsed.requiredSingle("input-jar"))
        val outputJar = Path.of(parsed.requiredSingle("output-jar"))
        val bundlePath = Path.of(parsed.requiredSingle("sigstore-bundle"))
        val seal = SignatureAttacher.attachSignature(inputJar, bundlePath, outputJar)
        out.println("Attached signature into $outputJar (canonical=${seal.subject.canonicalContentSha256})")
    }

    private fun executeVerifyDigest(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val jar = parsed.optionalSingle("jar")
        val extractedRoot = parsed.optionalSingle("extracted-root")
        val classpathDir = parsed.optionalSingle("classpath-dir")
        val nativeBinary = parsed.optionalSingle("native-binary")
        require(listOfNotNull(jar, extractedRoot, classpathDir, nativeBinary).size == 1) {
            "verify-digest requires exactly one of --jar, --extracted-root, --classpath-dir, or --native-binary"
        }
        val seal =
            when {
                jar != null -> SealVerifier.verifyFatJar(Path.of(jar))
                extractedRoot != null ->
                    SealVerifier.verifyExtractedLauncher(
                        Path.of(extractedRoot),
                        requireReadOnlyMount = parsed.hasFlag("require-readonly-mount"),
                    )
                classpathDir != null ->
                    SealVerifier.verifyClasspathDir(
                        Path.of(classpathDir),
                        requireReadOnlyMount = parsed.hasFlag("require-readonly-mount"),
                    )
                else ->
                    SealVerifier.verifyNativeBinary(
                        binaryPath = Path.of(requireNotNull(nativeBinary)),
                        detachedSealPath = parsed.optionalSingle("detached-seal")?.let { Path.of(it) },
                    )
            }
        out.println("VERIFIED ${seal.subject.jarName} canonical=${seal.subject.canonicalContentSha256}")
    }

    private fun executeBenchmarkGraalvm(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val (universe, _) = resolveUniverse(parsed)
        val options = parseGeneratorOptions(parsed, PackagingLayout.NATIVE_BINARY)
        val rta = SbobGenerator.analyze(universe, options)
        val callersByCallee = linkedMapOf<MethodSignature, MutableSet<MethodSignature>>()
        for ((caller, callees) in rta.callGraph.callEdges) {
            for (callee in callees) {
                callersByCallee.computeIfAbsent(callee) { linkedSetOf() }.add(caller)
            }
        }
        val invokedNodes =
            rta.callGraph.phaseAMethods.map { sig ->
                PointsToMethodNode(
                    signature = sig,
                    callers = callersByCallee[sig].orEmpty(),
                    directCalleeEffects = rta.callGraph.methodEffects(sig),
                )
            }
        val snapshotData =
            PointsToUniverseData(
                instantiatedTypes = rta.callGraph.instantiatedTypes,
                reachableClasses = rta.callGraph.reachableClasses,
                invokedMethods = invokedNodes,
            )
        val snapshot = PointsToUniverseExtractor.fromUniverseData(snapshotData, universe, options.waivers)
        val report = RtaVsPointsToBenchmark.compare(artifactName = universe.jarName, rtaResult = rta, pointsToSnapshot = snapshot)
        val json = report.toJson()
        val outputJson = parsed.optionalSingle("output-json")
        if (outputJson != null) {
            val dest = Path.of(outputJson)
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, json, StandardCharsets.UTF_8)
        }
        out.print(json)
    }

    private fun executePrintJlink(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val jlinkOut = parsed.optionalSingle("jlink-output") ?: "/opt/jre-minimal"
        val sbobJvmPath = parsed.optionalSingle("sbob-jvm")
        val jarPath = parsed.optionalSingle("jar")
        val jvmProfile =
            when {
                sbobJvmPath != null -> {
                    val path = Path.of(sbobJvmPath)
                    if (!Files.isRegularFile(path)) {
                        throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing sbob-jvm.yaml file: $path")
                    }
                    SbobJvmProfile.fromYaml(Files.readString(path))
                }
                jarPath != null -> loadOrAnalyzeJvmProfile(Path.of(jarPath), parsed)
                else -> throw IllegalArgumentException("print-jlink requires --jar or --sbob-jvm")
            }
        val modules = jvmProfile.jdkModules.jlinkModules.joinToString(",")
        out.println("jlink --add-modules $modules --strip-debug --no-man-pages --no-header-files --output $jlinkOut")
    }

    private fun loadOrAnalyzeJvmProfile(
        jarPath: Path,
        parsed: ParsedCliArgs,
    ): SbobJvmProfile {
        val hasSbobEntries =
            ZipFile(jarPath.toFile()).use { zf ->
                val entries = zf.entries()
                var found = false
                while (entries.hasMoreElements()) {
                    if (entries.nextElement().name.startsWith(SbobSealManifest.SBOB_PREFIX)) {
                        found = true
                        break
                    }
                }
                found
            }
        if (hasSbobEntries) {
            return SealVerifier.loadVerifiedFatJar(jarPath).jvmProfile
        }
        val options = parseGeneratorOptions(parsed, PackagingLayout.FAT_JAR)
        return SbobGenerator.analyze(FatJarUniverse.open(jarPath, options.packagingLayout), options).jvmProfile
    }

    private fun resolveUniverse(parsed: ParsedCliArgs): Pair<ClasspathUniverse, PackagingLayout> {
        val jar = parsed.optionalSingle("jar")
        val extracted = parsed.optionalSingle("extracted-root")
        val classpathDir = parsed.optionalSingle("classpath-dir")
        val classDirs = parsed.multi("classes-dir")
        return when {
            jar != null -> FatJarUniverse.open(Path.of(jar), parseLayout(parsed, PackagingLayout.FAT_JAR)) to PackagingLayout.FAT_JAR
            extracted != null -> ExplodedAotUniverse.openExtractedLauncher(Path.of(extracted)) to PackagingLayout.EXTRACTED_LAUNCHER
            classpathDir != null -> ExplodedAotUniverse.openClasspathDir(Path.of(classpathDir)) to PackagingLayout.CLASSPATH_DIR
            classDirs.isNotEmpty() -> {
                val entryClass = resolveEntryClassFlag(parsed)
                val depJars = parsed.multi("dependency-jar").map { Path.of(it) }
                ExplodedAotUniverse.openPreNativeClasspath(
                    classesDirs = classDirs.map { Path.of(it) },
                    dependencyJars = depJars,
                    entryClass = entryClass,
                ) to PackagingLayout.NATIVE_BINARY
            }
            else -> throw IllegalArgumentException("Expected --jar, --extracted-root, --classpath-dir, or --classes-dir + --entry-class")
        }
    }

    private fun resolveEntryClassFlag(parsed: ParsedCliArgs): String =
        parsed.optionalSingle("entry-class")
            ?: parsed.optionalSingle("start-class")
            ?: throw IllegalArgumentException("Missing required flag '--entry-class' for command '${parsed.subcommand}'")

    private fun parseGeneratorOptions(
        parsed: ParsedCliArgs,
        defaultLayout: PackagingLayout,
    ): GeneratorOptions {
        val waivers =
            parsed.optionalSingle("waivers")?.let { pathRaw ->
                val path = Path.of(pathRaw)
                if (!Files.isRegularFile(path)) {
                    throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing waivers file: $path")
                }
                SbobWaivers.fromYaml(Files.readString(path))
            } ?: SbobWaivers()
        val refDate =
            parsed.optionalSingle("reference-date")?.let(::parseReferenceDate)
                ?: System.getenv("SOURCE_DATE_EPOCH")?.toLongOrNull()?.let { epochSec ->
                    java.time.Instant
                        .ofEpochSecond(epochSec)
                        .atOffset(java.time.ZoneOffset.UTC)
                        .toLocalDate()
                }
        val libraryCapabilities = parseLibraryCapabilities(parsed)
        val embedProps = parsed.optionalSingle("embed-framework-properties")?.equals("false", ignoreCase = true) != true
        return GeneratorOptions(
            packagingLayout = parseLayout(parsed, defaultLayout),
            containerJarPath = parsed.optionalSingle("container-jar-path"),
            nativeBinaryPath = parsed.optionalSingle("native-binary-path"),
            profileName = parsed.optionalSingle("profile-name"),
            assertVendor = parsed.hasFlag("assert-vendor"),
            compiledActiveProfiles = parsed.multi("profile"),
            waivers = waivers,
            referenceDateUtc = refDate,
            targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let { Path.of(it) },
            embedFrameworkProperties = embedProps,
            metadataRepos = parsed.multi("metadata-repo").map { Path.of(it) },
            observeReports = parsed.multi("observe-report").map(Path::of),
            libraryCapabilities = libraryCapabilities,
            entryClass = parsed.optionalSingle("entry-class") ?: parsed.optionalSingle("start-class"),
            adapterJars = parsed.multi("adapter-jar").map(Path::of),
            appPackagePrefixes = parsed.multi("app-package").toSet(),
        )
    }

    private fun parseLibraryCapabilities(parsed: ParsedCliArgs): LibraryCapabilityPolicy {
        val base =
            parsed.optionalSingle("library-capabilities")?.let { pathRaw ->
                val path = Path.of(pathRaw)
                if (!Files.isRegularFile(path)) {
                    throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing library capabilities file: $path")
                }
                LibraryCapabilityPolicy.fromYaml(Files.readString(path))
            } ?: LibraryCapabilityPolicy()
        return if (parsed.hasFlag("no-builtin-library-summaries")) base.copy(useBuiltinCatalog = false) else base
    }

    private fun parseLayout(
        parsed: ParsedCliArgs,
        defaultLayout: PackagingLayout,
    ): PackagingLayout {
        val raw = parsed.optionalSingle("packaging-layout") ?: return defaultLayout
        return when (raw.lowercase(Locale.ROOT)) {
            "fat-jar", "fat_jar" -> PackagingLayout.FAT_JAR
            "extracted-launcher", "extracted_launcher" -> PackagingLayout.EXTRACTED_LAUNCHER
            "classpath-dir", "classpath_dir" -> PackagingLayout.CLASSPATH_DIR
            "native-binary", "native_binary" -> PackagingLayout.NATIVE_BINARY
            else -> throw IllegalArgumentException("Unsupported --packaging-layout '$raw'")
        }
    }

    private fun parseReferenceDate(raw: String): LocalDate =
        try {
            LocalDate.parse(raw)
        } catch (ex: DateTimeParseException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid --reference-date '$raw'; expected ISO-8601 YYYY-MM-DD",
            )
        }

    private fun sanitizeDraftProfileName(jarName: String): String {
        val base =
            jarName
                .removeSuffix(".jar")
                .lowercase(Locale.ROOT)
                .replace(Regex("[^a-z0-9-]"), "-")
                .replace(Regex("-+"), "-")
                .trim('-')
                .ifEmpty { "sbob" }
        return "$base-admission-draft"
    }

    private const val MAX_COVERAGE_PERCENT = 100.0
}
