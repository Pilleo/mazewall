package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.ReflectiveLookupWrapper
import dev.mazewall.sbob.core.SbobFrameworkAdapter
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
    ): Boolean = DETECTION_PREFIXES.any { prefix -> matchingDescriptorResources(universe, prefix).isNotEmpty() }

    override fun extract(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): FrameworkContribution {
        val (entryInternal, launcherMain) = AdapterEntrypointSupport.resolve(universe, options, "Micronaut")
        val aotClasses = collectAotDescriptorClasses(universe)
        val generatedGlue = universe.appClassNames.filterTo(sortedSetOf(), ::isMicronautGenerated)
        aotClasses.filterTo(generatedGlue, ::isMicronautGenerated)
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
        internalName.startsWith(AOT_GENERATED_PREFIX) ||
            GENERATED_CLASS_PATTERN.matches(internalName)

    private fun matchingDescriptorResources(
        universe: ClasspathUniverse,
        prefix: String,
    ): List<String> =
        universe.listResources(prefix).filter { path ->
            path == prefix || path.startsWith("$prefix/")
        }

    private fun collectAotDescriptorClasses(universe: ClasspathUniverse): Set<String> {
        val discovered = sortedSetOf<String>()
        for (prefix in DESCRIPTOR_PREFIXES) {
            for (path in matchingDescriptorResources(universe, prefix)) {
                collectFromDirectorySuffix(prefix, path, discovered)
                readDescriptorLines(universe, path, isServicesList = path == prefix, discovered)
            }
        }
        val resolved = sortedSetOf<String>()
        for (internal in discovered) {
            addDescriptorAndCompanions(universe, internal, resolved)
        }
        return resolved
    }

    private fun readDescriptorLines(
        universe: ClasspathUniverse,
        path: String,
        isServicesList: Boolean,
        out: MutableSet<String>,
    ) {
        for (raw in universe.readAllResources(path)) {
            String(raw, StandardCharsets.UTF_8)
                .lineSequence()
                .map { it.substringBefore('#').trim() }
                .filter { line ->
                    line.isNotEmpty() &&
                        ((isServicesList && !line.contains(' ')) || AdapterEntrypointSupport.isValidJavaClassName(line))
                }.forEach { out.add(it.replace('.', '/')) }
        }
    }

    private fun addDescriptorAndCompanions(
        universe: ClasspathUniverse,
        internal: String,
        resolved: MutableSet<String>,
    ) {
        val baseGenerated = internal.removeSuffix("\$Reference").removeSuffix("Ref")
        addIfPresent(universe, internal, resolved)
        addIfPresent(universe, "$internal\$Exec", resolved)
        if (baseGenerated != internal) {
            addIfPresent(universe, baseGenerated, resolved)
            addIfPresent(universe, "$baseGenerated\$Exec", resolved)
        }
        addIfPresent(universe, "$baseGenerated\$Intercepted", resolved)
        addIfPresent(universe, "$baseGenerated\$Intercepted\$Definition", resolved)
        val targetBean = stripGeneratedSuffix(baseGenerated)
        if (targetBean != null) {
            addIfPresent(universe, targetBean, resolved)
            addIfPresent(universe, "$targetBean\$Intercepted", resolved)
            addIfPresent(universe, "$targetBean\$Intercepted\$Definition", resolved)
            addIfPresent(universe, "$targetBean\$Intercepted\$Definition\$Exec", resolved)
        }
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

    private fun collectFromDirectorySuffix(
        prefix: String,
        path: String,
        out: MutableSet<String>,
    ) {
        val marker = "$prefix/"
        if (path.startsWith(marker)) {
            val className = path.removePrefix(marker).trim()
            if (AdapterEntrypointSupport.isValidJavaClassName(className)) {
                out.add(className.replace('.', '/'))
            }
        }
    }

    private fun stripGeneratedSuffix(internalName: String): String? {
        val suffix = STRIPPABLE_SUFFIXES.firstOrNull { internalName.endsWith(it) } ?: return null
        val raw = internalName.removeSuffix(suffix)
        if (raw.isEmpty()) {
            return null
        }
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

        // Verified via javap on micronaut-core-5.2.30: only these two service loaders call Class.forName / Lookup directly.
        // ReflectionUtils and ServiceScanner make zero such calls; InstantiationUtils routes through ClassUtils (modeled above).
        val EXEMPT_BOOTSTRAP_OWNERS =
            setOf(
                "io/micronaut/core/io/service/SoftServiceLoader",
                "io/micronaut/core/io/service/MicronautMetaServiceLoaderUtils",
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
        val GENERATED_CLASS_PATTERN =
            Regex(
                "^(?:.*/)?(?:[^/]+\\$(?:Definition(?:\\\$Exec|\\\$Intercepted(?:\\\$Definition(?:\\\$Exec)?)?)?" +
                    "|Introspection|Intercepted(?:\\\$Definition(?:\\\$Exec)?)?|ReflectConfig)(?:\\\$Reference)?" +
                    "|[^/]*\\\$BeanConfiguration)$",
            )
        val STRIPPABLE_SUFFIXES =
            listOf(
                "\$Definition\$Intercepted\$Definition\$Exec",
                "\$Definition\$Intercepted\$Definition",
                "\$Definition\$Intercepted",
                "\$Definition\$Exec",
                "\$Intercepted\$Definition\$Exec",
                "\$Intercepted\$Definition",
                "\$Definition",
                "\$Introspection",
                "\$ReflectConfig",
                "\$Intercepted",
            )
    }
}
