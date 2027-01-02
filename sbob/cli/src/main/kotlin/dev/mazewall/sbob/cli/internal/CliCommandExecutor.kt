package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.FatJarUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.JarSealer
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.NativeBinarySealer
import dev.mazewall.sbob.core.NativeSealMode
import dev.mazewall.sbob.core.ResilienceCoverageReconciler
import dev.mazewall.sbob.core.ResilienceInventory
import dev.mazewall.sbob.core.SbobDiffFormat
import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.core.SbobProfileDiffer
import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.sbob.graalvm.PointsToMethodNode
import dev.mazewall.sbob.graalvm.PointsToUniverseData
import dev.mazewall.sbob.graalvm.PointsToUniverseExtractor
import dev.mazewall.sbob.graalvm.RtaVsPointsToBenchmark
import dev.mazewall.sbob.graalvm.SbobArtifactWriter
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.LibraryCapabilityPolicy
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.SbobWaivers
import java.io.PrintWriter
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.zip.ZipFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object CliCommandExecutor {
    private val universeInputFlags = listOf("jar", "extracted-root", "classpath-dir", "classes-dir")
    private val generatorOnlyFlags =
        listOf(
            "adapter-jar",
            "app-package",
            "assert-vendor",
            "container-jar-path",
            "embed-framework-properties",
            "entry-class",
            "library-capabilities",
            "metadata-repo",
            "native-binary-path",
            "no-builtin-library-summaries",
            "observe-report",
            "packaging-layout",
            "profile",
            "profile-name",
            "reference-date",
            "start-class",
            "target-jdk-home",
            "waivers",
        )
    private val jarCompatibleLayouts = setOf(PackagingLayout.FAT_JAR, PackagingLayout.EXTRACTED_LAUNCHER)
    private val benchmarkJarCompatibleLayouts =
        setOf(PackagingLayout.FAT_JAR, PackagingLayout.EXTRACTED_LAUNCHER, PackagingLayout.NATIVE_BINARY)

    private val subcommandHandlers: Map<String, (ParsedCliArgs, PrintWriter, PrintWriter) -> Unit> =
        mapOf(
            "generate" to { p, out, _ -> executeGenerate(p, out) },
            "explain" to { p, out, _ -> executeExplain(p, out) },
            "diff" to { p, out, _ -> executeDiff(p, out) },
            "reconcile" to { p, out, _ -> executeReconcile(p, out) },
            "xray" to { p, out, _ -> CliXrayCommand.execute(p, out) },
            "xray-diff" to { p, out, _ -> CliXrayDiffCommand.execute(p, out) },
            "xray-compare" to { p, out, _ -> CliXrayCompareCommand.execute(p, out) },
            "xray-aggregate" to { p, out, _ -> CliXrayAggregateCommand.execute(p, out) },
            "seal-jar" to { p, out, _ -> executeSealJar(p, out) },
            "seal-classpath-dir" to { p, out, _ ->
                CliLibraryCommands.executeSealClasspathDir(p, out, parseGeneratorOptions(p, PackagingLayout.CLASSPATH_DIR))
            },
            "seal-native" to { p, out, _ -> executeSealNative(p, out) },
            "generate-library" to { p, out, _ -> CliLibraryCommands.executeGenerateLibrary(p, out) },
            "seal-library" to { p, out, _ -> CliLibraryCommands.executeSealLibrary(p, out) },
            "attach-signature" to { p, out, _ -> executeAttachSignature(p, out) },
            "verify-digest" to { p, out, _ -> executeVerifyDigest(p, out) },
            "benchmark-graalvm" to ::executeBenchmarkGraalvm,
            "resilience-inventory" to { p, out, _ -> executeResilienceInventory(p, out) },
            "resilience-coverage" to { p, out, _ -> executeResilienceCoverage(p, out) },
            "print-jlink" to { p, out, _ -> executePrintJlink(p, out) },
        )

    fun run(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        err: PrintWriter,
    ): Int {
        val handler =
            subcommandHandlers[parsed.subcommand]
                ?: throw IllegalArgumentException("Unknown subcommand '${parsed.subcommand}'")
        handler(parsed, out, err)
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
        val format = parseTextOrJsonFormat(parsed.optionalSingle("format"), "text")
        val maxWitnesses = parseMaxWitnesses(parsed.optionalSingle("max-witnesses"))
        val (universe, defaultLayout) = resolveUniverse(parsed)
        val options = parseGeneratorOptions(parsed, defaultLayout)
        val targets = parsed.multi("target")
        val sinkSitesOutRaw = parsed.optionalSingle("sink-sites-out")
        val report =
            if (sinkSitesOutRaw != null) {
                val (explainReport, manifest) =
                    SbobGenerator.explainWithSinkSites(universe, options, maxWitnessesPerEffect = maxWitnesses, targets = targets)
                CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(sinkSitesOutRaw), manifest.toJson(), "sink-sites manifest")
                explainReport
            } else {
                SbobGenerator.explain(universe, options, maxWitnessesPerEffect = maxWitnesses, targets = targets)
            }
        val rendered = if (format == "json") report.toJson() else report.toText()
        parsed.optionalSingle("output")?.let { CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(it), rendered, "explain report") }
        writeToStdout(out, rendered)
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
                else -> CliFileIoSupport.failConfig("Unsupported --format '$formatRaw'; expected text | json | markdown | sarif")
            }
        val diff = SbobProfileDiffer.diffPaths(baselinePath, candidatePath)
        val rendered = diff.render(format)
        parsed.optionalSingle("output")?.let { CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(it), rendered, "diff report") }
        writeToStdout(out, rendered)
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
        val format = parseTextOrJsonFormat(parsed.optionalSingle("format"), "text")
        val traceFlag = CliFileIoSupport.requireExclusiveFlag(parsed, listOf("trace", "profile-doc"), "reconcile requires one trace input")
        val profilePath = Path.of(parsed.requiredSingle(traceFlag))
        val traceJson = CliFileIoSupport.readRegularTextFile(profilePath, "runtime trace file")
        val minCoverage = CliFileIoSupport.parseMinCoverage(parsed.optionalSingle("min-coverage"), "min-coverage")
        val minSteadyStateCoverage =
            CliFileIoSupport.parseMinCoverage(parsed.optionalSingle("min-steady-state-coverage"), "min-steady-state-coverage")
        val manifest = resolveManifestForReconcile(parsed)
        val report = SinkSiteReconciler.reconcileTraceJson(manifest, traceJson, parsed.optionalSingle("container"))
        val rendered = if (format == "json") report.toJson() else report.toText()
        val draftOutRaw = parsed.optionalSingle("admission-draft-out")
        val draftYaml =
            draftOutRaw?.let {
                val rawName = parsed.optionalSingle("profile-name") ?: manifest.jarName
                val draftName = CliFileIoSupport.sanitizeDraftProfileName(rawName)
                SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, draftName)
            }
        parsed.optionalSingle("sink-sites-out")?.let {
            CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(it), manifest.toJson(), "sink-sites manifest")
        }
        if (draftOutRaw != null && draftYaml != null) {
            CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(draftOutRaw), draftYaml, "admission draft")
        }
        parsed.optionalSingle("output")?.let { CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(it), rendered, "reconcile report") }
        writeToStdout(out, rendered)
        enforceReconcileGates(parsed, minCoverage, minSteadyStateCoverage, report)
    }

    private fun resolveManifestForReconcile(parsed: ParsedCliArgs): SinkSiteManifest {
        val hasSinkSites = parsed.optionalSingle("sink-sites") != null
        val hasUniverseFlag = universeInputFlags.any { parsed.optionalSingle(it) != null || (it == "classes-dir" && parsed.multi(it).isNotEmpty()) }
        if (hasSinkSites && (hasUniverseFlag || parsed.multi("dependency-jar").isNotEmpty())) {
            CliFileIoSupport.failConfig("Conflicting flags: --sink-sites cannot be combined with universe input flags")
        }
        val sinkSitesPathRaw = parsed.optionalSingle("sink-sites") ?: return run {
            val (universe, defaultLayout) = resolveUniverse(parsed)
            SbobGenerator.sinkSites(universe, parseGeneratorOptions(parsed, defaultLayout))
        }
        rejectDisallowedFlags(parsed, generatorOnlyFlags - "profile-name", "--sink-sites")
        return SinkSiteManifest.fromJson(CliFileIoSupport.readRegularTextFile(Path.of(sinkSitesPathRaw), "sink-sites manifest"))
    }

    private fun enforceReconcileGates(
        parsed: ParsedCliArgs,
        minCoverage: Double?,
        minSteadyStateCoverage: Double?,
        report: SinkSiteReconciliationReport,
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

    private fun executeSealJar(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val resolvedLayout = assertLayoutIn(parsed, PackagingLayout.FAT_JAR, jarCompatibleLayouts)
        val inputJar = Path.of(parsed.requiredSingle("input-jar"))
        val outputJar = Path.of(parsed.requiredSingle("output-jar"))
        val result = JarSealer.sealFatJar(inputJar, outputJar, parseGeneratorOptions(parsed, resolvedLayout))
        out.println("Sealed $outputJar (canonical=${result.canonicalContentSha256})")
    }

    private fun executeSealNative(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val inputBinary = Path.of(parsed.requiredSingle("input-binary"))
        val sourceFlag =
            CliFileIoSupport.requireExclusiveFlag(parsed, listOf("sbob-dir", "classes-dir"), "seal-native requires one SBoB source")
        if (sourceFlag == "sbob-dir" && parsed.multi("dependency-jar").isNotEmpty()) {
            CliFileIoSupport.failConfig("Conflicting flag: --dependency-jar cannot be combined with --sbob-dir")
        }
        val outFlag =
            CliFileIoSupport.requireExclusiveFlag(parsed, listOf("output-binary", "detached-seal"), "seal-native requires one output mode")
        val (mode, outPath) =
            if (outFlag == "output-binary") {
                NativeSealMode.EMBEDDED_ELF_SECTION to Path.of(parsed.requiredSingle("output-binary"))
            } else {
                NativeSealMode.DETACHED_SIDECAR to Path.of(parsed.requiredSingle("detached-seal"))
            }
        val objcopy = parsed.optionalSingle("objcopy") ?: "objcopy"
        val sealed =
            if (sourceFlag == "sbob-dir") {
                rejectDisallowedFlags(parsed, generatorOnlyFlags, "--sbob-dir")
                NativeBinarySealer.sealFromArtifactsDir(inputBinary, Path.of(parsed.requiredSingle("sbob-dir")), outPath, mode, objcopy)
            } else {
                assertLayoutCompatible(parsed, PackagingLayout.NATIVE_BINARY)
                val universe =
                    ExplodedAotUniverse.openPreNativeClasspath(
                        classesDirs = parsed.multi("classes-dir").map(Path::of),
                        dependencyJars = parsed.multi("dependency-jar").map(Path::of),
                        entryClass = resolveEntryClassFlag(parsed),
                    )
                val analysis = SbobGenerator.analyze(universe, parseGeneratorOptions(parsed, PackagingLayout.NATIVE_BINARY))
                NativeBinarySealer.sealFromGeneratorResult(inputBinary, analysis, outPath, mode, objcopy)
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
        val targetFlag =
            CliFileIoSupport.requireExclusiveFlag(
                parsed,
                listOf("jar", "extracted-root", "classpath-dir", "native-binary"),
                "verify-digest requires one verification target",
            )
        if (parsed.hasSeenFlag("require-readonly-mount") && targetFlag != "extracted-root" && targetFlag != "classpath-dir") {
            CliFileIoSupport.failConfig("Flag --require-readonly-mount is only valid with --extracted-root or --classpath-dir")
        }
        if (parsed.optionalSingle("detached-seal") != null && targetFlag != "native-binary") {
            CliFileIoSupport.failConfig("Flag --detached-seal is only valid with --native-binary")
        }
        val path = Path.of(parsed.requiredSingle(targetFlag))
        val seal =
            when (targetFlag) {
                "jar" -> SealVerifier.verifyFatJar(path)
                "extracted-root" -> SealVerifier.verifyExtractedLauncher(path, parsed.hasFlag("require-readonly-mount"))
                "classpath-dir" -> SealVerifier.verifyClasspathDir(path, parsed.hasFlag("require-readonly-mount"))
                else -> SealVerifier.verifyNativeBinary(path, parsed.optionalSingle("detached-seal")?.let(Path::of))
            }
        out.println("VERIFIED ${seal.subject.jarName} canonical=${seal.subject.canonicalContentSha256}")
    }

    private fun executeBenchmarkGraalvm(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        err: PrintWriter,
    ) {
        val (universe, _) = resolveUniverse(parsed, allowNativeLayoutOnJar = true)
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
                PointsToMethodNode(sig, callers = callersByCallee[sig].orEmpty(), directCalleeEffects = rta.callGraph.methodEffects(sig))
            }
        val snapshotData = PointsToUniverseData(rta.callGraph.instantiatedTypes, rta.callGraph.reachableClasses, invokedNodes)
        if (options.referenceDateUtc != null && options.waivers.waivers.isNotEmpty()) {
            err.println(
                "WARNING: PointsToUniverseExtractor.fromUniverseData does not yet accept --reference-date across the public API; " +
                    "waiver dates in benchmark-graalvm are re-checked against wall-clock UTC.",
            )
        }
        err.println(
            "WARNING: benchmark-graalvm currently feeds Path A RTA edges back into PointsToUniverseExtractor (self-benchmark, 0 pruned classes); " +
                "run SbobNativeImageFeature during native-image for true Path B points-to precision.",
        )
        val snapshot = PointsToUniverseExtractor.fromUniverseData(snapshotData, universe, options.waivers)
        val json = RtaVsPointsToBenchmark.compare(universe.jarName, rta, snapshot).toJson()
        parsed.optionalSingle("output-json")?.let {
            CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(it), json, "benchmark JSON")
        }
        out.print(json)
    }

    private fun executeResilienceInventory(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val format = parseTextOrJsonFormat(parsed.optionalSingle("format"), "json")
        val targetList = parsed.multi("target")
        val (universe, defaultLayout) =
            if (targetList.isNotEmpty()) {
                if (targetList.size != 1) {
                    CliFileIoSupport.failConfig("resilience-inventory accepts exactly one --target path")
                }
                val targetPath = Path.of(targetList.single())
                if (Files.isDirectory(targetPath)) {
                    ExplodedAotUniverse.openClasspathDir(targetPath) to PackagingLayout.CLASSPATH_DIR
                } else {
                    FatJarUniverse.open(targetPath, PackagingLayout.FAT_JAR) to PackagingLayout.FAT_JAR
                }
            } else {
                resolveUniverse(parsed)
            }
        val options = parseGeneratorOptions(parsed, defaultLayout)
        val inventory = SbobGenerator.resilienceInventory(universe, options)
        val rendered = if (format == "text") inventory.toText() else inventory.toJson()
        parsed.optionalSingle("output")?.let {
            CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(it), rendered, "resilience inventory")
        }
        writeToStdout(out, rendered)
    }

    private fun executePrintJlink(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val jlinkOut = parsed.optionalSingle("jlink-output") ?: "/opt/jre-minimal"
        val sourceFlag = CliFileIoSupport.requireExclusiveFlag(parsed, listOf("sbob-jvm", "jar"), "print-jlink requires one input")
        val jvmProfile =
            if (sourceFlag == "sbob-jvm") {
                rejectDisallowedFlags(parsed, generatorOnlyFlags, "--sbob-jvm")
                val yaml = CliFileIoSupport.readRegularTextFile(Path.of(parsed.requiredSingle("sbob-jvm")), "sbob-jvm.yaml")
                SbobJvmProfile.fromYaml(yaml)
            } else {
                loadOrAnalyzeJvmProfile(Path.of(parsed.requiredSingle("jar")), parsed)
            }
        out.println(CliFileIoSupport.buildJlinkCommand(jvmProfile.jdkModules.jlinkModules, jlinkOut))
    }

    private fun rejectDisallowedFlags(
        parsed: ParsedCliArgs,
        flags: Iterable<String>,
        context: String,
    ) {
        val conflicting = flags.filter { parsed.optionalSingle(it) != null || parsed.multi(it).isNotEmpty() || parsed.hasSeenFlag(it) }
        if (conflicting.isNotEmpty()) {
            CliFileIoSupport.failConfig("Conflicting flags with $context: ${conflicting.joinToString(", ") { "--$it" }}")
        }
    }

    private fun loadOrAnalyzeJvmProfile(
        jarPath: Path,
        parsed: ParsedCliArgs,
    ): SbobJvmProfile {
        val tempJar = Files.createTempFile("sbob-jlink-", ".jar")
        try {
            CliFileIoSupport.copyRegularFileBoundedTo(jarPath, tempJar, "JAR file", CliFileIoSupport.MAX_JAR_BYTES)
            val hasSbobEntries =
                ZipFile(tempJar.toFile()).use { zf ->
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
                rejectDisallowedFlags(parsed, generatorOnlyFlags, "sealed --jar")
                return SealVerifier.loadVerifiedFatJar(tempJar).jvmProfile
            }
            val layout = assertLayoutIn(parsed, PackagingLayout.FAT_JAR, jarCompatibleLayouts)
            val options = parseGeneratorOptions(parsed, layout)
            return SbobGenerator.analyze(FatJarUniverse.open(tempJar, layout), options).jvmProfile
        } finally {
            Files.deleteIfExists(tempJar)
        }
    }

    private fun resolveUniverse(
        parsed: ParsedCliArgs,
        allowNativeLayoutOnJar: Boolean = false,
    ): Pair<ClasspathUniverse, PackagingLayout> {
        val sourceFlag = CliFileIoSupport.requireExclusiveFlag(parsed, universeInputFlags, "Expected one application universe input")
        if (sourceFlag != "classes-dir" && parsed.multi("dependency-jar").isNotEmpty()) {
            CliFileIoSupport.failConfig("Conflicting flag: --dependency-jar is only valid with --classes-dir")
        }
        return when (sourceFlag) {
            "jar" -> {
                val allowed = if (allowNativeLayoutOnJar) benchmarkJarCompatibleLayouts else jarCompatibleLayouts
                val layout = assertLayoutIn(parsed, PackagingLayout.FAT_JAR, allowed)
                FatJarUniverse.open(Path.of(parsed.requiredSingle("jar")), layout) to layout
            }
            "extracted-root" -> {
                assertLayoutCompatible(parsed, PackagingLayout.EXTRACTED_LAUNCHER)
                ExplodedAotUniverse.openExtractedLauncher(Path.of(parsed.requiredSingle("extracted-root"))) to PackagingLayout.EXTRACTED_LAUNCHER
            }
            "classpath-dir" -> {
                assertLayoutCompatible(parsed, PackagingLayout.CLASSPATH_DIR)
                ExplodedAotUniverse.openClasspathDir(Path.of(parsed.requiredSingle("classpath-dir"))) to PackagingLayout.CLASSPATH_DIR
            }
            else -> {
                assertLayoutCompatible(parsed, PackagingLayout.NATIVE_BINARY)
                val universe =
                    ExplodedAotUniverse.openPreNativeClasspath(
                        classesDirs = parsed.multi("classes-dir").map(Path::of),
                        dependencyJars = parsed.multi("dependency-jar").map(Path::of),
                        entryClass = resolveEntryClassFlag(parsed),
                    )
                universe to PackagingLayout.NATIVE_BINARY
            }
        }
    }

    private fun assertLayoutCompatible(
        parsed: ParsedCliArgs,
        expected: PackagingLayout,
    ) {
        val actual = parseLayout(parsed, expected)
        if (actual != expected) {
            CliFileIoSupport.failConfig("Conflicting --packaging-layout '$actual' for selected input (expected '$expected')")
        }
    }

    private fun assertLayoutIn(
        parsed: ParsedCliArgs,
        defaultLayout: PackagingLayout,
        allowedLayouts: Set<PackagingLayout>,
    ): PackagingLayout {
        val actual = parseLayout(parsed, defaultLayout)
        if (actual !in allowedLayouts) {
            CliFileIoSupport.failConfig(
                "Conflicting --packaging-layout '$actual' for selected input (expected one of ${allowedLayouts.joinToString(", ")})",
            )
        }
        return actual
    }

    private fun resolveEntryClassFlag(parsed: ParsedCliArgs): String {
        val entry = parsed.optionalSingle("entry-class")
        val start = parsed.optionalSingle("start-class")
        if (entry != null && start != null) {
            CliFileIoSupport.failConfig("Conflicting flags: specify only one of --entry-class or --start-class")
        }
        return entry ?: start ?: throw IllegalArgumentException("Missing required flag '--entry-class' for command '${parsed.subcommand}'")
    }

    private fun parseGeneratorOptions(
        parsed: ParsedCliArgs,
        defaultLayout: PackagingLayout,
    ): GeneratorOptions {
        val entry = parsed.optionalSingle("entry-class")
        val start = parsed.optionalSingle("start-class")
        if (entry != null && start != null) {
            CliFileIoSupport.failConfig("Conflicting flags: specify only one of --entry-class or --start-class")
        }
        val waivers =
            parsed.optionalSingle("waivers")?.let {
                SbobWaivers.fromYaml(CliFileIoSupport.readRegularTextFile(Path.of(it), "waivers file"))
            } ?: SbobWaivers()
        val refDate =
            parsed.optionalSingle("reference-date")?.let(CliFileIoSupport::parseReferenceDate)
                ?: CliFileIoSupport.parseSourceDateEpoch(System.getenv("SOURCE_DATE_EPOCH"))
        val embedProps = CliFileIoSupport.parseStrictBoolean(parsed.optionalSingle("embed-framework-properties"), "embed-framework-properties", true)
        return GeneratorOptions(
            packagingLayout = parseLayout(parsed, defaultLayout),
            containerJarPath = parsed.optionalSingle("container-jar-path"),
            nativeBinaryPath = parsed.optionalSingle("native-binary-path"),
            profileName = parsed.optionalSingle("profile-name"),
            assertVendor = parsed.hasFlag("assert-vendor"),
            compiledActiveProfiles = parsed.multi("profile"),
            waivers = waivers,
            referenceDateUtc = refDate,
            targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let(Path::of),
            embedFrameworkProperties = embedProps,
            metadataRepos = parsed.multi("metadata-repo").map(Path::of),
            observeReports = parsed.multi("observe-report").map(Path::of),
            libraryCapabilities = parseLibraryCapabilities(parsed),
            entryClass = entry ?: start,
            adapterJars = parsed.multi("adapter-jar").map(Path::of),
            appPackagePrefixes = parsed.multi("app-package").toSet(),
        )
    }

    private fun parseLibraryCapabilities(parsed: ParsedCliArgs): LibraryCapabilityPolicy {
        val base =
            parsed.optionalSingle("library-capabilities")?.let {
                LibraryCapabilityPolicy.fromYaml(CliFileIoSupport.readRegularTextFile(Path.of(it), "library capabilities file"))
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

    private fun parseTextOrJsonFormat(
        raw: String?,
        defaultFormat: String,
    ): String {
        val fmt = (raw ?: defaultFormat).lowercase(Locale.ROOT)
        if (fmt != "text" && fmt != "json") {
            CliFileIoSupport.failConfig("Unsupported --format '$fmt'; expected text | json")
        }
        return fmt
    }

    private fun parseMaxWitnesses(raw: String?): Int {
        if (raw == null) return SbobGenerator.DEFAULT_MAX_WITNESSES_PER_EFFECT
        return raw.toIntOrNull()?.takeIf { it >= 1 }
            ?: CliFileIoSupport.failConfig("Invalid --max-witnesses '$raw'; expected positive integer")
    }

    private fun writeToStdout(
        out: PrintWriter,
        rendered: String,
    ) {
        out.print(rendered)
        if (!rendered.endsWith("\n")) {
            out.println()
        }
    }
}

private fun executeResilienceCoverage(
    parsed: ParsedCliArgs,
    out: PrintWriter,
) {
    val formatRaw = (parsed.optionalSingle("format") ?: "json").lowercase(Locale.ROOT)
    if (formatRaw != "json" && formatRaw != "markdown" && formatRaw != "md") {
        CliFileIoSupport.failConfig("Unsupported --format '$formatRaw'; expected json | markdown")
    }
    val inventoryPath = Path.of(parsed.requiredSingle("inventory"))
    val inventoryJson = CliFileIoSupport.readRegularTextFile(inventoryPath, "resilience inventory")
    val inventory = ResilienceInventory.fromJson(inventoryJson)
    val eventFiles = parsed.multi("events").map(Path::of)
    val report = ResilienceCoverageReconciler.reconcile(inventory, eventFiles)
    val rendered = if (formatRaw == "json") report.toJson() else report.toMarkdown()
    parsed.optionalSingle("output")?.let {
        CliFileIoSupport.writeTextAtomicallyNoSymlink(Path.of(it), rendered, "resilience coverage report")
    }
    out.print(rendered)
    if (!rendered.endsWith("\n")) {
        out.println()
    }
}
