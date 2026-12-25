package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.SbobFrameworkAdapter
import java.io.Closeable
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.ServiceLoader

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object FrameworkAdapterRegistry {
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
                for (adapter in ServiceLoader.load(SbobFrameworkAdapter::class.java, jarLoader)) {
                    byId.putIfAbsent(adapter.id, adapter)
                }
            }
            if (options.discoverClasspathAdapters) {
                val baseLoader = SbobFrameworkAdapter::class.java.classLoader
                for (adapter in ServiceLoader.load(SbobFrameworkAdapter::class.java, baseLoader)) {
                    byId.putIfAbsent(adapter.id, adapter)
                }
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

    private fun openAdapterJarLoader(adapterJars: List<Path>): URLClassLoader? {
        val urls =
            adapterJars
                .filter { Files.exists(it) }
                .map { it.toUri().toURL() }
                .toTypedArray()
        if (urls.isEmpty()) {
            return null
        }
        return URLClassLoader(urls, SbobFrameworkAdapter::class.java.classLoader)
    }
}
