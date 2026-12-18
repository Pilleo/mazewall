package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.SealedProcessSpawner
import io.mazewall.ffi.networking.SeqpacketSocket
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path

/**
 * Resolves the minimal pure-JVM helper runtime classpath (`:enforcer`, `:platform`, `kotlin-stdlib`)
 * from `ProtectionDomain.codeSource.location`, avoiding host `java.class.path` bloat and
 * `kotlinx-serialization` exposure.
 */
@OptIn(MazewallExperimental::class)
internal object SealedSpawnerClasspath {
    private val CORE_ANCHORS: List<Class<*>> =
        listOf(
            SealedProcessSpawner::class.java,
            SeqpacketSocket::class.java,
            Unit::class.java,
        )

    fun resolve(
        explicitOverride: List<Path>,
        allowDirectoryEntries: Boolean,
        anchors: List<Class<*>> = CORE_ANCHORS,
    ): List<Path> {
        val rawPaths =
            if (explicitOverride.isNotEmpty()) {
                explicitOverride
            } else {
                anchors.map(::codeSourcePath)
            }
        val deduplicated = LinkedHashSet<Path>()
        for (entry in rawPaths) {
            val canonical = canonicalizeEntry(entry, allowDirectoryEntries)
            deduplicated.add(canonical)
        }
        require(deduplicated.isNotEmpty()) { "Helper runtime classpath must not be empty" }
        return deduplicated.toList()
    }

    fun codeSourcePath(anchor: Class<*>): Path {
        val location =
            anchor.protectionDomain?.codeSource?.location
                ?: error("Missing CodeSource location for ${anchor.name}; pass Builder.helperClasspath(...) explicitly")
        return uriToPath(location.toURI(), anchor.name)
    }

    internal fun uriToPath(
        uri: URI,
        label: String,
    ): Path {
        require(uri.scheme == "file") {
            "Unsupported CodeSource URI '$uri' for $label; nested fat-JAR archives require an explicit Builder.helperClasspath(...)"
        }
        return Path.of(uri)
    }

    private fun canonicalizeEntry(
        entry: Path,
        allowDirectoryEntries: Boolean,
    ): Path {
        require(entry.isAbsolute) { "Helper classpath entry must be absolute: $entry" }
        require(Files.exists(entry)) { "Helper classpath entry does not exist: $entry" }
        val canonical = entry.toRealPath()
        if (Files.isDirectory(canonical)) {
            require(allowDirectoryEntries) {
                "Exploded classpath directory is forbidden for SealedProcessSpawner helper: $canonical"
            }
        } else {
            require(Files.isRegularFile(canonical)) {
                "Helper classpath entry must be a regular JAR file: $canonical"
            }
        }
        return canonical
    }
}
