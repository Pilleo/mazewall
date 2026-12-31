package dev.mazewall.portal.worker

import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/** Parses and validates `--guest-classpath` entries loaded post-Seccomp in a child `URLClassLoader`. */
internal object PortalWorkerGuestClasspath {
    fun parse(
        args: Array<String>,
        containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    ): List<Path> {
        val raw =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.GUEST_CLASSPATH,
                duplicateMessage = "duplicate ${PortalWorkerArgs.GUEST_CLASSPATH} flag",
                missingMessage = "missing value for ${PortalWorkerArgs.GUEST_CLASSPATH}",
            ) ?: return emptyList()
        require(raw.isNotBlank() && !raw.startsWith("--") && raw.length <= PortalMeasurementBudget.MAX_CLASSPATH_CHARS) {
            "guest classpath exceeds bounds or is invalid"
        }
        val entries = raw.split(File.pathSeparatorChar)
        require(entries.size in 1..PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "guest classpath entry count out of bounds"
        }
        val strictMode = containmentPolicy != PortalContainmentPolicy.CrossPlatformDevOnly
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        for (entry in entries) {
            require(
                entry.isNotBlank() &&
                    '*' !in entry &&
                    '\r' !in entry &&
                    '\n' !in entry &&
                    '\u0000' !in entry,
            ) {
                "invalid guest classpath entry: $entry"
            }
            val absolute = Path.of(entry).toAbsolutePath()
            val normalized =
                if (strictMode) {
                    RawPortalClasspathValidation.requireNoSymlinkChain(absolute)
                    absolute.normalize()
                } else {
                    try {
                        absolute.toRealPath()
                    } catch (missing: IOException) {
                        throw IllegalArgumentException("guest classpath entry does not exist: $absolute", missing)
                    }
                }
            require(normalized.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true) {
                "guest classpath entries must be .jar files: $normalized"
            }
            require(Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
                "guest classpath entry must be a regular JAR file: $normalized"
            }
            val real = normalized.toRealPath()
            require(seen.add(real)) { "duplicate guest classpath entry: $real" }
            validated.add(real)
        }
        return validated
    }

    fun combineWithBootPath(
        guestClasspath: List<Path>,
        modulePathProp: String? = System.getProperty("jdk.module.path"),
        classPathProp: String? = System.getProperty("java.class.path"),
    ): String {
        val boot = modulePathProp?.takeIf(String::isNotBlank) ?: classPathProp.orEmpty()
        if (guestClasspath.isEmpty()) return boot
        val guest = guestClasspath.joinToString(File.pathSeparator) { it.toString() }
        return if (boot.isBlank()) guest else "$boot${File.pathSeparator}$guest"
    }
}
