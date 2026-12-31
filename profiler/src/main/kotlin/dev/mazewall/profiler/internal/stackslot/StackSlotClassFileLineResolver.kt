package dev.mazewall.profiler.internal.stackslot

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipException
import java.util.zip.ZipFile

/**
 * Offline JDK 25 `java.lang.classfile` resolver for `SourceFile` and `LineNumberTable` metadata.
 * Performs zero classloading and executes zero user code.
 */
internal class StackSlotClassFileLineResolver(
    classpathEntries: List<Path>,
) : AutoCloseable {
    internal data class SourceLocation(
        val fileName: String?,
        val lineNumber: Int,
    )

    private sealed interface ClasspathEntry {
        data class Directory(
            val realPath: Path,
        ) : ClasspathEntry

        data class Jar(
            val path: Path,
        ) : ClasspathEntry
    }

    private data class MethodKey(
        val name: String,
        val descriptor: String,
    )

    private data class LineEntry(
        val startPc: Int,
        val lineNumber: Int,
    )

    private data class ParsedClass(
        val sourceFile: String?,
        val lineTables: Map<MethodKey, List<LineEntry>>,
    )

    private val entries: List<ClasspathEntry> =
        classpathEntries
            .distinct()
            .mapNotNull(::classifyEntry)
    private val openZips: MutableMap<Path, ZipFile?> = hashMapOf()
    private val positiveCache: MutableMap<String, ParsedClass> = boundedLruMap(MAX_POSITIVE_CACHE_ENTRIES)
    private val negativeCache: MutableMap<String, Boolean> = boundedLruMap(MAX_NEGATIVE_CACHE_ENTRIES)
    private val classFileParser: ClassFile = ClassFile.of()

    internal val openZipCount: Int
        get() = openZips.values.count { it != null }

    internal val positiveCacheSize: Int
        get() = positiveCache.size

    internal val negativeCacheSize: Int
        get() = negativeCache.size

    fun resolve(
        className: String,
        methodName: String,
        descriptor: String,
        bci: Int,
    ): SourceLocation {
        val parsed = loadClass(className)
        if (bci < 0) {
            return SourceLocation(parsed?.sourceFile, NATIVE_LINE_NUMBER)
        }
        val line =
            if (parsed != null) {
                lookupLine(parsed.lineTables[MethodKey(methodName, descriptor)], bci)
            } else {
                UNKNOWN_LINE_NUMBER
            }
        return SourceLocation(parsed?.sourceFile, line)
    }

    override fun close() {
        for (zip in openZips.values) {
            if (zip != null) {
                try {
                    zip.close()
                } catch (_: IOException) {
                    // Best-effort cleanup so remaining handles are still closed.
                }
            }
        }
        openZips.clear()
        positiveCache.clear()
        negativeCache.clear()
    }

    private fun lookupLine(
        table: List<LineEntry>?,
        bci: Int,
    ): Int {
        if (table.isNullOrEmpty()) return UNKNOWN_LINE_NUMBER
        var best = UNKNOWN_LINE_NUMBER
        for (entry in table) {
            if (entry.startPc <= bci) {
                best = entry.lineNumber
            } else {
                break
            }
        }
        return best
    }

    private fun loadClass(className: String): ParsedClass? {
        positiveCache[className]?.let { return it }
        if (negativeCache.containsKey(className)) return null
        val parsed = readClassBytes(className)?.let(::parseClass)
        if (parsed != null) {
            positiveCache[className] = parsed
        } else {
            negativeCache[className] = true
        }
        return parsed
    }

    private fun parseClass(bytes: ByteArray): ParsedClass? =
        try {
            val model = classFileParser.parse(bytes)
            val sourceFile = model.findAttribute(Attributes.sourceFile()).map { it.sourceFile().stringValue() }.orElse(null)
            val lineTables = mutableMapOf<MethodKey, List<LineEntry>>()
            for (method in model.methods()) {
                val code = method.findAttribute(Attributes.code()).orElse(null) ?: continue
                val table = code.findAttribute(Attributes.lineNumberTable()).orElse(null) ?: continue
                val entries = table.lineNumbers().map { LineEntry(it.startPc(), it.lineNumber()) }
                if (entries.isNotEmpty()) {
                    lineTables[MethodKey(method.methodName().stringValue(), method.methodType().stringValue())] = entries
                }
            }
            ParsedClass(sourceFile, lineTables)
        } catch (_: IllegalArgumentException) {
            null
        }

    private fun readClassBytes(className: String): ByteArray? {
        val resourcePath = className.replace('.', '/') + ".class"
        for (entry in entries) {
            val bytes =
                when (entry) {
                    is ClasspathEntry.Directory -> readDirectoryClassBytes(entry.realPath, resourcePath)
                    is ClasspathEntry.Jar -> readJarClassBytes(entry.path, resourcePath)
                }
            if (bytes != null) return bytes
        }
        return null
    }

    private fun readDirectoryClassBytes(
        realDir: Path,
        resourcePath: String,
    ): ByteArray? {
        val realCandidate = resolveContainedFile(realDir, resourcePath) ?: return null
        return try {
            if (Files.size(realCandidate) > MAX_CLASS_BYTES.toLong()) {
                null
            } else {
                Files.newInputStream(realCandidate).use { readBounded(it, MAX_CLASS_BYTES) }
            }
        } catch (_: IOException) {
            null
        }
    }

    private fun resolveContainedFile(
        realDir: Path,
        resourcePath: String,
    ): Path? {
        val candidate = realDir.resolve(resourcePath).normalize()
        if (!candidate.startsWith(realDir) || !Files.isRegularFile(candidate)) return null
        return try {
            candidate.toRealPath().takeIf { it.startsWith(realDir) && Files.isRegularFile(it) }
        } catch (_: IOException) {
            null
        }
    }

    // SUPPRESSION-RATIONALE: [lifecycle] Cached ZipFile handles stay open across lookups and are closed in close().
    @Suppress("MissingUseCall")
    private fun readJarClassBytes(
        jarPath: Path,
        resourcePath: String,
    ): ByteArray? {
        val zip = getOrOpenZip(jarPath) ?: return null
        return try {
            val zipEntry = zip.getEntry(resourcePath)
            if (zipEntry == null || zipEntry.size > MAX_CLASS_BYTES.toLong()) {
                null
            } else {
                zip.getInputStream(zipEntry).use { readBounded(it, MAX_CLASS_BYTES) }
            }
        } catch (_: ZipException) {
            null
        } catch (_: IOException) {
            null
        }
    }

    private fun getOrOpenZip(jarPath: Path): ZipFile? {
        if (openZips.containsKey(jarPath)) return openZips[jarPath]
        val zip =
            try {
                ZipFile(jarPath.toFile())
            } catch (_: ZipException) {
                null
            } catch (_: IOException) {
                null
            }
        openZips[jarPath] = zip
        return zip
    }

    private fun readBounded(
        input: InputStream,
        maxBytes: Int,
    ): ByteArray? {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(READ_BUFFER_BYTES)
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read < 0) return out.toByteArray()
            total += read
            if (total > maxBytes) return null
            out.write(buffer, 0, read)
        }
    }

    companion object {
        private const val NATIVE_LINE_NUMBER = -2
        private const val UNKNOWN_LINE_NUMBER = -1
        private const val READ_BUFFER_BYTES = 8192
        private const val INITIAL_CACHE_CAPACITY = 16
        private const val CACHE_LOAD_FACTOR = 0.75f
        internal const val MAX_POSITIVE_CACHE_ENTRIES = 4096
        internal const val MAX_NEGATIVE_CACHE_ENTRIES = 4096
        internal const val MAX_CLASS_BYTES = 4 * 1024 * 1024

        private fun classifyEntry(entry: Path): ClasspathEntry? =
            when {
                Files.isDirectory(entry) ->
                    try {
                        ClasspathEntry.Directory(entry.toRealPath())
                    } catch (_: IOException) {
                        null
                    }
                Files.isRegularFile(entry) -> ClasspathEntry.Jar(entry)
                else -> null
            }

        private fun <V : Any> boundedLruMap(maxEntries: Int): MutableMap<String, V> =
            object : LinkedHashMap<String, V>(INITIAL_CACHE_CAPACITY, CACHE_LOAD_FACTOR, true) {
                override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, V>): Boolean = size > maxEntries
            }
    }
}
