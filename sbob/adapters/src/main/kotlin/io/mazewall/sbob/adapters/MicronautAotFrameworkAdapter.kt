package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.FrameworkContribution
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.ReflectiveLookupWrapper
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
        val generatedGlue = universe.appClassNames.filterTo(sortedSetOf(), ::isMicronautGenerated)
        aotClasses.filterTo(generatedGlue, ::isMicronautGenerated)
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
            phaseARootClasses = aotClasses + generatedGlue,
            phaseAInstantiatedClasses = aotClasses + generatedGlue,
            additionalLoggingXmlPaths = listOf("logback.xml", "log4j2.xml"),
            exemptReflectiveBootstrapOwners = EXEMPT_BOOTSTRAP_OWNERS,
            reflectiveLookupWrappers =
                listOf(
                    ReflectiveLookupWrapper(
                        ownerInternal = CLASS_UTILS_INTERNAL,
                        lookupMethods = setOf("forName", "isPresent"),
                        presenceCheckMethods = setOf("isPresent"),
                    ),
                ),
            syntheticGlueClasses = generatedGlue,
        )
    }

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean = isMicronautGenerated(internalName)

    private fun isMicronautGenerated(internalName: String): Boolean =
        GENERATED_MARKERS.any { internalName.contains(it) } ||
            internalName.startsWith(AOT_GENERATED_PREFIX)

    private fun collectAotDescriptorClasses(universe: ClasspathUniverse): Set<String> {
        val discovered = sortedSetOf<String>()
        for (prefix in DESCRIPTOR_PREFIXES) {
            for (path in universe.listResources(prefix)) {
                collectFromDirectorySuffix(prefix, path, discovered)
                for (raw in universe.readAllResources(path)) {
                    val isServicesList = path == prefix
                    String(raw, StandardCharsets.UTF_8)
                        .lineSequence()
                        .map { it.substringBefore('#').trim() }
                        .filter { line ->
                            line.isNotEmpty() &&
                                ((isServicesList && !line.contains(' ')) || isJavaClassName(line))
                        }.forEach { discovered.add(it.replace('.', '/')) }
                }
            }
        }
        val resolved = sortedSetOf<String>()
        for (internal in discovered) {
            val baseGenerated = internal.removeSuffix("\$Reference").removeSuffix("Ref")
            addIfPresent(universe, internal, resolved)
            addIfPresent(universe, "$internal\$Exec", resolved)
            if (baseGenerated != internal) {
                addIfPresent(universe, baseGenerated, resolved)
                addIfPresent(universe, "$baseGenerated\$Exec", resolved)
            }
            val targetBean = stripGeneratedSuffix(internal)
            if (targetBean != null) {
                addIfPresent(universe, targetBean, resolved)
            }
        }
        return resolved
    }

    private fun addIfPresent(
        universe: ClasspathUniverse,
        internalName: String,
        out: MutableSet<String>,
    ) {
        if (universe.findClassBytes(internalName) != null) {
            out.add(internalName)
        }
    }

    private fun isJavaClassName(candidate: String): Boolean = candidate.isNotEmpty() && candidate.all { ch -> ch.isJavaIdentifierPart() || ch == '.' || ch == '$' }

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
        val suffix = STRIPPABLE_SUFFIXES.firstOrNull { internalName.contains(it) } ?: return null
        val idx = internalName.indexOf(suffix)
        val raw = if (idx > 0) internalName.substring(0, idx) else return null
        val slash = raw.lastIndexOf('/')
        val simple = if (slash >= 0) raw.substring(slash + 1) else raw
        val cleanSimple = simple.removePrefix("$")
        return cleanSimple.takeIf(String::isNotEmpty)?.let { name ->
            if (slash >= 0) "${raw.substring(0, slash + 1)}$name" else name
        }
    }

    private companion object {
        const val ADAPTER_PRIORITY = 85
        const val AOT_GENERATED_PREFIX = "io/micronaut/aot/generated/"
        const val CLASS_UTILS_INTERNAL = "io/micronaut/core/reflect/ClassUtils"
        const val BEAN_DEF_SPI = "io.micronaut.inject.BeanDefinitionReference"
        const val INTROSPECTION_SPI = "io.micronaut.core.beans.BeanIntrospectionReference"
        const val BEAN_CONFIG_SPI = "io.micronaut.inject.BeanConfiguration"
        const val GRAAL_REFLECT_SPI = "io.micronaut.core.graal.GraalReflectionConfigurer"
        const val CONFIGURER_SPI = "io.micronaut.context.ApplicationContextConfigurer"
        val EXEMPT_BOOTSTRAP_OWNERS =
            setOf(
                "io/micronaut/core/io/service/SoftServiceLoader",
                "io/micronaut/core/io/service/MicronautMetaServiceLoaderUtils",
                "io/micronaut/core/io/service/ServiceScanner",
                "io/micronaut/core/reflect/ReflectionUtils",
                "io/micronaut/core/reflect/InstantiationUtils",
            )
        val DETECTION_PREFIXES =
            listOf(
                "META-INF/micronaut/$BEAN_DEF_SPI",
                "META-INF/micronaut/$INTROSPECTION_SPI",
                "META-INF/micronaut/$BEAN_CONFIG_SPI",
                "META-INF/micronaut/$GRAAL_REFLECT_SPI",
                "META-INF/services/$CONFIGURER_SPI",
            )
        val DESCRIPTOR_PREFIXES =
            listOf(
                "META-INF/micronaut/$BEAN_DEF_SPI",
                "META-INF/micronaut/$INTROSPECTION_SPI",
                "META-INF/micronaut/$BEAN_CONFIG_SPI",
                "META-INF/micronaut/$GRAAL_REFLECT_SPI",
                "META-INF/services/$BEAN_DEF_SPI",
                "META-INF/services/$INTROSPECTION_SPI",
                "META-INF/services/$BEAN_CONFIG_SPI",
                "META-INF/services/$GRAAL_REFLECT_SPI",
                "META-INF/services/$CONFIGURER_SPI",
            )
        val GENERATED_MARKERS =
            listOf(
                "\$Definition",
                "\$Introspection",
                "\$Intercepted",
                "\$ReflectConfig",
                "\$BeanConfiguration",
            )
        val STRIPPABLE_SUFFIXES =
            listOf(
                "\$Definition",
                "\$Introspection",
                "\$ReflectConfig",
                "\$Intercepted",
            )
    }
}
