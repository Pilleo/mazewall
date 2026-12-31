package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.SbobFrameworkAdapter
import java.lang.classfile.ClassFile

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
        val (entryInternal, launcherMain) = AdapterEntrypointSupport.resolve(universe, options, "Helidon")
        val registryDescriptors = collectServiceRegistryDescriptors(universe)
        val appGenerated = universe.appClassNames.filterTo(sortedSetOf(), ::isHelidonGenerated)
        val libGenerated =
            universe.libraryClassNames.filterTo(sortedSetOf()) { name ->
                isHelidonGenerated(name) &&
                    (name in registryDescriptors || implementsHelidonServiceType(universe, name))
            }
        val generated = (appGenerated + libGenerated).toSortedSet()
        val roots = (generated + registryDescriptors).toSortedSet()
        return FrameworkContribution(
            entryClassInternal = entryInternal,
            launcherMainClass = launcherMain,
            defaultProfileName = "helidon-app",
            frameworkMetadata =
                mapOf(
                    "framework" to "helidon",
                    "wiringModel" to "service-registry-compile-time",
                ),
            phaseARootClasses = roots,
            phaseAInstantiatedClasses = roots,
            syntheticGlueClasses = generated,
        )
    }

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean = isHelidonGenerated(internalName)

    private fun isHelidonGenerated(internalName: String): Boolean = GENERATED_DESCRIPTOR_PATTERN.matches(internalName)

    private fun collectServiceRegistryDescriptors(universe: ClasspathUniverse): Set<String> {
        val descriptors = sortedSetOf<String>()
        val paths =
            universe
                .listResources(HELIDON_META_INF_PREFIX)
                .filter { path -> path == SERVICE_REGISTRY_PATH || path.endsWith(SERVICE_REGISTRY_SUFFIX) }
        for (path in paths) {
            for (raw in universe.readAllResources(path)) {
                for (descriptor in HelidonServiceRegistryParser.parseDescriptors(raw, path)) {
                    if (universe.findClassBytes(descriptor) != null) {
                        descriptors.add(descriptor)
                    }
                }
            }
        }
        return descriptors
    }

    private fun implementsHelidonServiceType(
        universe: ClasspathUniverse,
        internalName: String,
    ): Boolean {
        val bytes = universe.findClassBytes(internalName) ?: return false
        return try {
            val model = ClassFile.of().parse(bytes)
            val superName = model.superclass().map { it.asInternalName() }.orElse(null)
            superName in HELIDON_SERVICE_TYPES ||
                model.interfaces().any { it.asInternalName() in HELIDON_SERVICE_TYPES }
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    private companion object {
        const val ADAPTER_PRIORITY = 80
        const val HELIDON_META_INF_PREFIX = "META-INF/helidon/"
        const val SERVICE_REGISTRY_PATH = "META-INF/helidon/service-registry.json"
        const val SERVICE_REGISTRY_SUFFIX = "/service-registry.json"
        val DETECTION_PREFIXES =
            listOf(
                HELIDON_META_INF_PREFIX,
                "META-INF/services/io.helidon.",
            )
        val GENERATED_DESCRIPTOR_PATTERN = Regex("^(?:.*/)?[^/]+__(?:ServiceDescriptor|ServiceProvider)$")
        val HELIDON_SERVICE_TYPES =
            setOf(
                "io/helidon/service/registry/ServiceDescriptor",
                "io/helidon/service/registry/ServiceProvider",
                "io/helidon/inject/api/ServiceProvider",
            )
    }
}
