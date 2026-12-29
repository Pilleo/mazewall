package io.mazewall.profiler.internal.stackslot

import java.io.IOException
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.nio.file.Files
import java.nio.file.Path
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

    private val entries: List<Path> = classpathEntries.distinct()
    private val openZips: MutableMap<Path, ZipFile> = linkedMapOf()
    private val cache: MutableMap<String, ParsedClass?> = linkedMapOf()
    private val classFileParser: ClassFile = ClassFile.of()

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
        var firstError: IOException? = null
        for (zip in openZips.values) {
            try {
                zip.close()
            } catch (failure: IOException) {
                if (firstError == null) firstError = failure else firstError.addSuppressed(failure)
            }
        }
        openZips.clear()
        cache.clear()
        if (firstError != null) throw firstError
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
        if (cache.containsKey(className)) return cache[className]
        val parsed = readClassBytes(className)?.let(::parseClass)
        if (cache.size < MAX_CACHE_ENTRIES) {
            cache[className] = parsed
        }
        return parsed
    }

    private fun parseClass(bytes: ByteArray): ParsedClass? =
        runCatching {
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
        }.getOrNull()

    private fun readClassBytes(className: String): ByteArray? {
        val resourcePath = className.replace('.', '/') + ".class"
        for (entry in entries) {
            val bytes =
                when {
                    Files.isDirectory(entry) -> {
                        val candidate = entry.resolve(resourcePath).normalize()
                        if (candidate.startsWith(entry.normalize()) && Files.isRegularFile(candidate)) {
                            runCatching { Files.readAllBytes(candidate) }.getOrNull()
                        } else {
                            null
                        }
                    }
                    Files.isRegularFile(entry) -> {
                        runCatching {
                            val zip = openZips.getOrPut(entry) { ZipFile(entry.toFile()) }
                            val zipEntry = zip.getEntry(resourcePath) ?: return@runCatching null
                            zip.getInputStream(zipEntry).use { it.readAllBytes() }
                        }.getOrNull()
                    }
                    else -> null
                }
            if (bytes != null) return bytes
        }
        return null
    }

    companion object {
        private const val NATIVE_LINE_NUMBER = -2
        private const val UNKNOWN_LINE_NUMBER = -1
        private const val MAX_CACHE_ENTRIES = 4096
    }
}
