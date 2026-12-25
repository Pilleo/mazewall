package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.FrameworkContribution
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.SbobFrameworkAdapter
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Thin `ServiceLoader` adapter for Helidon 4 SE / Inject applications driven strictly by
 * compile-time service registry metadata (`META-INF/helidon/`, `META-INF/services/io.helidon.*`,
 * `*__ServiceDescriptor`, `*__ServiceProvider`).
 */
public class HelidonFrameworkAdapter : SbobFrameworkAdapter {
    override val id: String = "helidon"
    override val priority: Int = ADAPTER_PRIORITY

    override fun matches(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): Boolean = DETECTION_PREFIXES.any { prefix -> universe.listResources(prefix).isNotEmpty() }

    override fun extract(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): FrameworkContribution {
        val rawEntry =
            options.entryClass?.takeIf(String::isNotBlank)
                ?: universe.mainAttributes["Main-Class"]?.takeIf(String::isNotBlank)
                ?: throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "Helidon archive is missing Main-Class in META-INF/MANIFEST.MF (and no --entry-class provided)",
                )
        val entryInternal = rawEntry.replace('.', '/')
        if (universe.findClassBytes(entryInternal) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Helidon entrypoint class bytecode not found in archive: $entryInternal",
            )
        }
        val generated =
            (universe.appClassNames + universe.libraryClassNames)
                .filterTo(sortedSetOf(), ::isHelidonGenerated)
        val launcherMain = universe.mainAttributes["Main-Class"]?.takeIf(String::isNotBlank) ?: rawEntry
        return FrameworkContribution(
            entryClassInternal = entryInternal,
            launcherMainClass = launcherMain,
            defaultProfileName = "helidon-app",
            frameworkMetadata =
                mapOf(
                    "framework" to "helidon",
                    "wiringModel" to "service-registry-compile-time",
                ),
            phaseARootClasses = generated,
            phaseAInstantiatedClasses = generated,
            syntheticGlueClasses = generated,
        )
    }

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean = isHelidonGenerated(internalName)

    private fun isHelidonGenerated(internalName: String): Boolean =
        GENERATED_SUFFIXES.any { internalName.endsWith(it) } ||
            GENERATED_MARKERS.any { internalName.contains(it) }

    private companion object {
        const val ADAPTER_PRIORITY = 80
        val DETECTION_PREFIXES =
            listOf(
                "META-INF/helidon/",
                "META-INF/services/io.helidon.",
            )
        val GENERATED_SUFFIXES =
            listOf(
                "__ServiceDescriptor",
                "__ServiceProvider",
            )
        val GENERATED_MARKERS =
            listOf(
                "\$Helidon",
            )
    }
}
