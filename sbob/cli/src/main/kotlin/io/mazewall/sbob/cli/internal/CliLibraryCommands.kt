package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.ClasspathDirSealer
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.LibraryGeneratorOptions
import io.mazewall.sbob.core.LibrarySbobGenerator
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobLibraryManifest
import io.mazewall.sbob.schema.SbobWaivers
import java.io.PrintWriter
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object CliLibraryCommands {
    fun executeSealClasspathDir(
        parsed: ParsedCliArgs,
        out: PrintWriter,
        options: GeneratorOptions,
    ) {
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
        val manifest = LibrarySbobGenerator.analyzeLibraryJar(inputJar, parseLibraryOptions(parsed))
        outputPath.parent?.let { Files.createDirectories(it) }
        Files.writeString(outputPath, manifest.toYaml(), StandardCharsets.UTF_8)
        out.println(
            "Generated library SBoB $outputPath for ${manifest.module} " +
                "(effects=${manifest.ceilingEffects.size}, canonical=${manifest.canonicalContentSha256})",
        )
        checkBaselineDiff(parsed, manifest, out)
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
                val path = Path.of(pathRaw)
                if (!Files.isRegularFile(path)) {
                    throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing waivers file: $path")
                }
                SbobWaivers.fromYaml(Files.readString(path))
            } ?: SbobWaivers()
        return LibraryGeneratorOptions(
            module = parsed.optionalSingle("module"),
            version = parsed.optionalSingle("version"),
            targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let(Path::of),
            waivers = waivers,
            metadataRepos = parsed.multi("metadata-repo").map(Path::of),
        )
    }

    private fun checkBaselineDiff(
        parsed: ParsedCliArgs,
        candidate: SbobLibraryManifest,
        out: PrintWriter,
    ) {
        val baselineRaw = parsed.optionalSingle("baseline") ?: return
        val baselinePath = Path.of(baselineRaw)
        if (!Files.isRegularFile(baselinePath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing baseline library manifest: $baselinePath")
        }
        val baseline = SbobLibraryManifest.fromYaml(Files.readString(baselinePath, StandardCharsets.UTF_8))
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
