package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.SbobFrameworkAdapter
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.Closeable
import java.net.URL
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.Collections
import java.util.Enumeration
import java.util.ServiceConfigurationError
import java.util.ServiceLoader

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object FrameworkAdapterRegistry {
    private val parentFirstPrefixes =
        listOf(
            "java.",
            "javax.",
            "jdk.",
            "sun.",
            "kotlin.",
            "dev.mazewall.sbob.core.",
            "dev.mazewall.sbob.schema.",
        )

    class LoadedAdapters(
        val adapters: List<SbobFrameworkAdapter>,
        private val loaderToClose: Closeable?,
    ) : Closeable {
        fun matchingAdapter(
            universe: ClasspathUniverse,
            options: GeneratorOptions,
        ): SbobFrameworkAdapter? = adapters.firstOrNull { it.matches(universe, options) }

        override fun close() {
            loaderToClose?.close()
        }
    }

    fun load(options: GeneratorOptions): LoadedAdapters {
        val byId = LinkedHashMap<String, SbobFrameworkAdapter>()
        for (adapter in options.frameworkAdapters) {
            byId.putIfAbsent(adapter.id, adapter)
        }
        val jarLoader = openAdapterJarLoader(options.adapterJars)
        var succeeded = false
        try {
            if (jarLoader != null) {
                loadFromServiceLoader(jarLoader, byId, "adapter JAR")
            }
            if (options.discoverClasspathAdapters) {
                val baseLoader = SbobFrameworkAdapter::class.java.classLoader
                loadFromServiceLoader(baseLoader, byId, "classpath")
            }
            val ordered =
                byId.values.sortedWith(
                    compareByDescending<SbobFrameworkAdapter> { it.priority }.thenBy { it.id },
                )
            succeeded = true
            return LoadedAdapters(ordered, jarLoader)
        } finally {
            if (!succeeded) {
                jarLoader?.close()
            }
        }
    }

    private fun loadFromServiceLoader(
        loader: ClassLoader,
        byId: MutableMap<String, SbobFrameworkAdapter>,
        sourceLabel: String,
    ) {
        try {
            for (adapter in ServiceLoader.load(SbobFrameworkAdapter::class.java, loader)) {
                byId.putIfAbsent(adapter.id, adapter)
            }
        } catch (ex: ServiceConfigurationError) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Failed loading framework adapter from $sourceLabel: ${ex.message.orEmpty()}",
                cause = ex,
            )
        }
    }

    private fun openAdapterJarLoader(adapterJars: List<Path>): URLClassLoader? {
        if (adapterJars.isEmpty()) {
            return null
        }
        val urls =
            adapterJars
                .map { jar ->
                    if (!Files.isRegularFile(jar)) {
                        throw SbobFailureException(
                            ExitCode.ERR_INVALID_CONFIGURATION,
                            "Framework adapter JAR does not exist or is not a regular file: $jar",
                        )
                    }
                    jar.toUri().toURL()
                }.toTypedArray()
        return ChildFirstAdapterClassLoader(urls, SbobFrameworkAdapter::class.java.classLoader)
    }

    private class ChildFirstAdapterClassLoader(
        urls: Array<URL>,
        parent: ClassLoader,
    ) : URLClassLoader(urls, parent) {
        override fun loadClass(
            name: String,
            resolve: Boolean,
        ): Class<*> {
            if (parentFirstPrefixes.any { name.startsWith(it) }) {
                return super.loadClass(name, resolve)
            }
            val found =
                synchronized(getClassLoadingLock(name)) {
                    findLoadedClass(name) ?: try {
                        findClass(name)
                    } catch (_: ClassNotFoundException) {
                        null
                    }
                }
            if (found != null) {
                if (resolve) resolveClass(found)
                return found
            }
            return super.loadClass(name, resolve)
        }

        override fun getResource(name: String): URL? =
            findResource(name)
                ?: if (name.startsWith("META-INF/services/")) null else super.getResource(name)

        override fun getResources(name: String): Enumeration<URL> {
            val child = findResources(name)
            if (name.startsWith("META-INF/services/")) {
                return child
            }
            val combined = ArrayList<URL>()
            while (child.hasMoreElements()) {
                combined.add(child.nextElement())
            }
            val parentRes = super.getResources(name)
            while (parentRes.hasMoreElements()) {
                combined.add(parentRes.nextElement())
            }
            return Collections.enumeration(combined)
        }
    }
}
