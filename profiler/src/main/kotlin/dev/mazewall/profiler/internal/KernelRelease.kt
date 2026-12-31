package dev.mazewall.profiler.internal

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

internal fun readKernelRelease(): String =
    try {
        Files.readString(Path.of("/proc/sys/kernel/osrelease")).trim()
    } catch (_: IOException) {
        System.getProperty("os.version") ?: "unknown"
    }
