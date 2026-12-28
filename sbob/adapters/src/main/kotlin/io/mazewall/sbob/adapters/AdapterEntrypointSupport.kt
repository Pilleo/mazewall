package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object AdapterEntrypointSupport {
    data class ResolvedAdapterEntrypoint(
        val entryInternal: String,
        val launcherMain: String,
    )

    fun resolve(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        frameworkLabel: String,
    ): ResolvedAdapterEntrypoint {
        val rawEntry =
            options.entryClass?.takeIf(String::isNotBlank)
                ?: universe.mainAttributes["Main-Class"]?.takeIf(String::isNotBlank)
                ?: throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "$frameworkLabel archive is missing Main-Class in META-INF/MANIFEST.MF (and no --entry-class provided)",
                )
        val entryInternal = rawEntry.replace('.', '/')
        if (universe.findClassBytes(entryInternal) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "$frameworkLabel entrypoint class bytecode not found in archive: $entryInternal",
            )
        }
        val launcherMain = universe.mainAttributes["Main-Class"]?.takeIf(String::isNotBlank) ?: rawEntry
        return ResolvedAdapterEntrypoint(
            entryInternal = entryInternal,
            launcherMain = launcherMain,
        )
    }
}
