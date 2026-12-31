// @ref: docs/architecture/portals.md
package dev.mazewall.portal.codegen

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.portal.processor.internal.PortalNativeDispatcherEmitter
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.MapProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path

/**
 * Cacheable Gradle task emitting zero-reflection Path A Java `PortalNativeDispatcher` +
 * `main(String[])` entrypoints for configured `portalCodegen.nativeWorkers` specs.
 *
 * Delegates all source emission directly to `:portals:processor`'s shared
 * [PortalNativeDispatcherEmitter], supporting pure Kotlin contracts and DTOs with zero `kapt`.
 */
@CacheableTask
public abstract class GeneratePortalNativeWorkersTask : DefaultTask() {
    /** Mapping of worker spec name -> JVM binary name of the public contract interface. */
    @get:Input
    public abstract val contractClasses: MapProperty<String, String>

    /** Mapping of worker spec name -> JVM binary name of the concrete implementation class. */
    @get:Input
    public abstract val implementationClasses: MapProperty<String, String>

    /** Optional mapping of worker spec name -> explicit entrypoint class name override. */
    @get:Input
    public abstract val entrypointClassNames: MapProperty<String, String>

    /** Compiled contract/DTO/implementation classes and compile classpath. */
    @get:Classpath
    public abstract val classpath: ConfigurableFileCollection

    /** Output directory receiving generated Java entrypoint sources. */
    @get:OutputDirectory
    public abstract val outputDir: DirectoryProperty

    @TaskAction
    public fun generate() {
        val contracts = contractClasses.get()
        val implementations = implementationClasses.get()
        val overrides = entrypointClassNames.get()
        require(contracts.keys == implementations.keys) {
            "generatePortalNativeWorkers requires matching contractClasses and implementationClasses keys " +
                "(contracts=${contracts.keys.sorted()}, implementations=${implementations.keys.sorted()})"
        }
        val unknownOverrides = overrides.keys - contracts.keys
        require(unknownOverrides.isEmpty()) {
            "generatePortalNativeWorkers entrypointClassNames contains unknown worker keys: ${unknownOverrides.sorted()}"
        }

        val tempParent = temporaryDir.toPath()
        Files.createDirectories(tempParent)
        val stagingRoot = Files.createTempDirectory(tempParent, "portal-native-workers-")
        val stagedSources = Files.createDirectory(stagingRoot.resolve("sources"))
        ResourceRetirement.runWithCleanup(
            action = {
                if (contracts.isNotEmpty()) {
                    emitAll(contracts, implementations, overrides, stagedSources)
                }
                GeneratedOutputPublisher.publish(listOf(stagedSources to outputDir.get().asFile.toPath()))
            },
            cleanup = { attempt { deleteTreeRecursive(stagingRoot) } },
        )
    }

    private fun emitAll(
        contracts: Map<String, String>,
        implementations: Map<String, String>,
        overrides: Map<String, String>,
        stagedSources: Path,
    ) {
        val urls = classpath.files.map { it.toURI().toURL() }.toTypedArray()
        URLClassLoader(urls, PortalNativeModelAdapter::class.java.classLoader).use { loader ->
            val emittedQualifiedNames = linkedMapOf<String, String>()
            for (workerName in contracts.keys.sorted()) {
                val contractName = contracts.getValue(workerName)
                val implName = implementations.getValue(workerName)
                val contractClass = loadClassOrFail(loader, contractName, workerName, "contractClass")
                val implClass = loadClassOrFail(loader, implName, workerName, "implementationClass")
                val spec =
                    PortalNativeModelAdapter.adapt(
                        contract = contractClass,
                        implementation = implClass,
                        entrypointClassName = overrides[workerName],
                    )
                val qualifiedName = spec.generatedQualifiedName()
                val priorOwner = emittedQualifiedNames.putIfAbsent(qualifiedName, workerName)
                require(priorOwner == null) {
                    "portalCodegen.nativeWorkers generated entrypoint collision on '$qualifiedName' " +
                        "between workers '${checkNotNull(priorOwner)}' and '$workerName'"
                }
                val sourceText = PortalNativeDispatcherEmitter.emit(spec)
                val packageDir =
                    if (spec.generatedPackageName().isEmpty()) {
                        stagedSources
                    } else {
                        stagedSources.resolve(spec.generatedPackageName().replace('.', '/'))
                    }
                Files.createDirectories(packageDir)
                Files.writeString(packageDir.resolve("${spec.generatedSimpleName()}.java"), sourceText)
            }
        }
    }

    private fun loadClassOrFail(
        loader: URLClassLoader,
        className: String,
        workerName: String,
        fieldName: String,
    ): Class<*> =
        try {
            Class.forName(className, false, loader)
        } catch (missing: ClassNotFoundException) {
            throw IllegalArgumentException(
                "portalCodegen.nativeWorkers '$workerName': $fieldName '$className' not found on classpath",
                missing,
            )
        }

    private fun deleteTreeRecursive(path: Path) {
        if (Files.notExists(path, NOFOLLOW_LINKS)) return
        Files.walk(path).use { paths ->
            paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
        }
    }
}
