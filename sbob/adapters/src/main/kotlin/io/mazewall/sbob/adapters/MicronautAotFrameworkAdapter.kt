package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.FrameworkContribution
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.SbobFrameworkAdapter
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Thin `ServiceLoader` adapter for Micronaut compile-time DI / AOT applications driven strictly by
 * generated `META-INF/micronaut/` and `META-INF/services/` bean definition descriptors.
 */
public class MicronautAotFrameworkAdapter : SbobFrameworkAdapter {
    override val id: String = "micronaut-aot"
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
                    "Micronaut archive is missing Main-Class in META-INF/MANIFEST.MF (and no --entry-class provided)",
                )
        val entryInternal = rawEntry.replace('.', '/')
        if (universe.findClassBytes(entryInternal) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Micronaut entrypoint class bytecode not found in archive: $entryInternal",
            )
        }
        val aotClasses = collectAotDescriptorClasses(universe)
        val launcherMain = universe.mainAttributes["Main-Class"]?.takeIf(String::isNotBlank) ?: rawEntry
        return FrameworkContribution(
            entryClassInternal = entryInternal,
            launcherMainClass = launcherMain,
            defaultProfileName = "micronaut-app",
            frameworkMetadata =
                mapOf(
                    "framework" to "micronaut",
                    "wiringModel" to "compile-time-di-aot",
                ),
            phaseARootClasses = aotClasses,
            phaseAInstantiatedClasses = aotClasses,
        )
    }

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean =
        GENERATED_MARKERS.any { internalName.contains(it) } ||
            internalName.startsWith(AOT_GENERATED_PREFIX)

    private fun collectAotDescriptorClasses(universe: ClasspathUniverse): Set<String> {
        val discovered = sortedSetOf<String>()
        for (prefix in DESCRIPTOR_PREFIXES) {
            for (path in universe.listResources(prefix)) {
                collectFromDirectorySuffix(prefix, path, discovered)
                for (raw in universe.readAllResources(path)) {
                    String(raw, StandardCharsets.UTF_8)
                        .lineSequence()
                        .map { it.substringBefore('#').trim() }
                        .filter { it.isNotEmpty() && !it.contains(' ') }
                        .forEach { discovered.add(it.replace('.', '/')) }
                }
            }
        }
        val resolved = sortedSetOf<String>()
        for (internal in discovered) {
            if (universe.findClassBytes(internal) != null) {
                resolved.add(internal)
            }
            val targetBean = stripGeneratedSuffix(internal)
            if (targetBean != null && universe.findClassBytes(targetBean) != null) {
                resolved.add(targetBean)
            }
        }
        return resolved
    }

    private fun collectFromDirectorySuffix(
        prefix: String,
        path: String,
        out: MutableSet<String>,
    ) {
        val marker = "$prefix/"
        if (path.startsWith(marker)) {
            val className = path.removePrefix(marker).trim()
            if (className.isNotEmpty() && !className.contains('/')) {
                out.add(className.replace('.', '/'))
            }
        }
    }

    private fun stripGeneratedSuffix(internalName: String): String? {
        for (suffix in STRIPPABLE_SUFFIXES) {
            val idx = internalName.indexOf(suffix)
            if (idx > 0) {
                return internalName.substring(0, idx)
            }
        }
        return null
    }

    private companion object {
        const val ADAPTER_PRIORITY = 85
        const val AOT_GENERATED_PREFIX = "io/micronaut/aot/generated/"
        const val BEAN_DEF_SPI = "io.micronaut.inject.BeanDefinitionReference"
        const val INTROSPECTION_SPI = "io.micronaut.core.beans.BeanIntrospectionReference"
        const val CONFIGURER_SPI = "io.micronaut.context.ApplicationContextConfigurer"
        val DETECTION_PREFIXES =
            listOf(
                "META-INF/micronaut/$BEAN_DEF_SPI",
                "META-INF/micronaut/$INTROSPECTION_SPI",
                "META-INF/services/$CONFIGURER_SPI",
            )
        val DESCRIPTOR_PREFIXES =
            listOf(
                "META-INF/micronaut/$BEAN_DEF_SPI",
                "META-INF/micronaut/$INTROSPECTION_SPI",
                "META-INF/services/$BEAN_DEF_SPI",
                "META-INF/services/$INTROSPECTION_SPI",
                "META-INF/services/$CONFIGURER_SPI",
            )
        val GENERATED_MARKERS = listOf("\$Definition", "\$Introspection", "\$Intercepted")
        val STRIPPABLE_SUFFIXES = listOf("\$Definition", "\$Introspection")
    }
}
