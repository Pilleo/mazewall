package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.ClasspathDirSealer
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.LibraryGeneratorOptions
import dev.mazewall.sbob.core.LibrarySbobGenerator
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobLibraryManifest
import dev.mazewall.sbob.schema.SbobWaivers
import java.io.PrintWriter
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object CliLibraryCommands {
    fun executeSealClasspathDir(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        options: GeneratorOptions,
    ) {
        val rawLayout = parsed.optionalSingle("packaging-layout")?.lowercase(Locale.ROOT)
        if (rawLayout != null && rawLayout != "classpath-dir" && rawLayout != "classpath_dir") {
            CliFileIoSupport.failConfig("Conflicting --packaging-layout '$rawLayout' for seal-classpath-dir; expected classpath-dir")
        }
        val inputDir = Path.of(parsed.requiredSingle("input-dir"))
        val outputDir = parsed.optionalSingle("output-dir")?.let(Path::of) ?: inputDir
        val result =
            ClasspathDirSealer.sealClasspathDir(
                appRoot = inputDir,
                outputDir = outputDir,
                options = options.copy(packagingLayout = PackagingLayout.CLASSPATH_DIR),
            )
        out.println("Sealed CLASSPATH_DIR $outputDir (canonical=${result.canonicalContentSha256})")
    }

    fun executeGenerateLibrary(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val inputJar = Path.of(parsed.requiredSingle("input-jar"))
        val outputPath = Path.of(parsed.requiredSingle("output"))
        val baseline = loadOptionalBaseline(parsed)
        val manifest = LibrarySbobGenerator.analyzeLibraryJar(inputJar, parseLibraryOptions(parsed))
        CliFileIoSupport.writeTextAtomicallyNoSymlink(outputPath, manifest.toYaml(), "library SBoB manifest")
        out.println(
            "Generated library SBoB $outputPath for ${manifest.module} " +
                "(effects=${manifest.ceilingEffects.size}, canonical=${manifest.canonicalContentSha256})",
        )
        if (baseline != null) {
            checkBaselineDiff(parsed, baseline, manifest, out)
        }
    }

    fun executeSealLibrary(
        parsed: ParsedCliArgs,
        out: PrintWriter,
    ) {
        val inputJar = Path.of(parsed.requiredSingle("input-jar"))
        val outputJar = Path.of(parsed.requiredSingle("output-jar"))
        val manifest = LibrarySbobGenerator.sealLibraryJar(inputJar, outputJar, parseLibraryOptions(parsed))
        out.println(
            "Sealed library JAR $outputJar for ${manifest.module} " +
                "(effects=${manifest.ceilingEffects.size}, canonical=${manifest.canonicalContentSha256})",
        )
    }

    private fun parseLibraryOptions(parsed: ParsedCliArgs): LibraryGeneratorOptions {
        val waivers =
            parsed.optionalSingle("waivers")?.let { pathRaw ->
                SbobWaivers.fromYaml(CliFileIoSupport.readRegularTextFile(Path.of(pathRaw), "waivers file"))
            } ?: SbobWaivers()
        return LibraryGeneratorOptions(
            module = parsed.optionalSingle("module"),
            version = parsed.optionalSingle("version"),
            targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let(Path::of),
            waivers = waivers,
            metadataRepos = parsed.multi("metadata-repo").map(Path::of),
        )
    }

    private fun loadOptionalBaseline(parsed: ParsedCliArgs): SbobLibraryManifest? {
        val baselineRaw = parsed.optionalSingle("baseline") ?: return null
        return SbobLibraryManifest.fromYaml(CliFileIoSupport.readRegularTextFile(Path.of(baselineRaw), "baseline library manifest"))
    }

    private fun checkBaselineDiff(
        parsed: ParsedCliArgs,
        baseline: SbobLibraryManifest,
        candidate: SbobLibraryManifest,
        out: PrintWriter,
    ) {
        val diff = LibrarySbobGenerator.diff(baseline, candidate)
        out.println(
            "Library diff (${diff.baselineModule} -> ${diff.candidateModule}): " +
                "addedEffects=${diff.addedEffects} addedEnvVars=${diff.addedEnvVars} " +
                "addedNativeLibs=${diff.addedNativeLibraries} addedEscapes=${diff.addedReflectiveEscapes}",
        )
        if (parsed.hasFlag("fail-on-escalation") && diff.hasEscalation) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Library capability escalation detected between ${diff.baselineModule} and ${diff.candidateModule}",
            )
        }
    }
}
