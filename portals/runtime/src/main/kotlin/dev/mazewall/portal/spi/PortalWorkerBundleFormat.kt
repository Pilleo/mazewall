package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.File
import java.nio.file.Path

/** Intrinsic limits shared by the worker bundle producer and runtime verifier. */
@MazewallInternal
public object PortalWorkerBundleFormat {
    public const val MAX_ENTRIES: Int = 256
    private const val MAX_BYTES: Long = 64L * 1024L * 1024L

    public fun requireEntryCount(count: Int) {
        require(count <= MAX_ENTRIES) { "worker bundle contains more than $MAX_ENTRIES entries" }
    }

    public fun requireExpandedSize(bytes: Long) {
        require(bytes <= MAX_BYTES) { "worker bundle expands beyond $MAX_BYTES bytes" }
    }

    public fun requireCompressedSize(bytes: Long) {
        require(bytes <= MAX_BYTES) { "worker artifact exceeds compressed byte bound" }
    }

    public fun requireLibraryName(name: String) {
        require('/' !in name && '\\' !in name && File.pathSeparatorChar !in name) {
            "worker bundle library name cannot contain ZIP path characters or a classpath separator: $name"
        }
    }

    public fun requireClasspathEntry(path: Path) {
        require(File.pathSeparatorChar !in path.toString()) { "worker classpath entry contains a classpath separator: $path" }
    }
}
