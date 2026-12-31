package dev.mazewall.enforcer.internal

import dev.mazewall.platform.lifecycle.SandboxedPath
import java.io.File

/** Resolves `java.home` and `java.class.path` entries into exact [SandboxedPath] read grants. */
internal object JvmClasspathPaths {
    internal fun resolve(
        javaHome: String?,
        classPath: String?,
        pathSeparator: String = File.pathSeparator,
        exists: (File) -> Boolean = File::exists,
        modulePath: String? = null,
    ): List<SandboxedPath> =
        buildList {
            javaHome?.takeIf { it.isNotEmpty() }?.let {
                add(SandboxedPath.of(it, allowNonExistent = true))
            }
            for (rawPath in listOf(classPath, modulePath)) {
                if (rawPath.isNullOrEmpty()) continue
                rawPath
                    .split(pathSeparator)
                    .asSequence()
                    .filter { it.isNotEmpty() }
                    .map(::File)
                    .filter(exists)
                    .map { SandboxedPath.of(it.absolutePath, allowNonExistent = true) }
                    .forEach(::add)
            }
        }
}
