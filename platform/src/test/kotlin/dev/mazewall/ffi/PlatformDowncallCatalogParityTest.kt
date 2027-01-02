package dev.mazewall.ffi

import dev.mazewall.ffi.internal.DowncallLayout
import dev.mazewall.ffi.internal.PlatformDowncallCatalog
import dev.mazewall.platform.lifecycle.MazewallInternal
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.lang.foreign.Linker
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

@OptIn(MazewallInternal::class)
class PlatformDowncallCatalogParityTest {
    @Test
    fun `catalog contains every declared spec property and has no duplicate keys`() {
        val ffiDir = locatePlatformFfiDir()
        assumeTrue(ffiDir != null && Files.isDirectory(ffiDir), "platform ffi source dir not found relative to cwd")
        val catalogSource = Files.readString(checkNotNull(ffiDir).resolve("internal/PlatformDowncallCatalog.kt"), StandardCharsets.UTF_8)
        val declaredNames =
            Regex("""public val ([A-Z0-9_]+): PlatformDowncallSpec\b""")
                .findAll(catalogSource)
                .map { it.groupValues[1] }
                .toList()
        assertTrue(declaredNames.isNotEmpty(), "Expected declared PlatformDowncallSpec properties")

        val allSection = catalogSource.substringAfter("public val all: List<PlatformDowncallSpec> =").substringAfter("listOf(")
        val listedNames =
            Regex("""\b([A-Z0-9_]+)\b""")
                .findAll(allSection.substringBefore(")"))
                .map { it.groupValues[1] }
                .toList()
        assertEquals(declaredNames.toSet(), listedNames.toSet(), "PlatformDowncallCatalog.all must match declared specs 1:1")
        assertEquals(declaredNames.size, PlatformDowncallCatalog.all.size, "PlatformDowncallCatalog.all size mismatch")

        val keys =
            PlatformDowncallCatalog.all.map { spec ->
                listOf(
                    spec.symbolName,
                    spec.returnLayout,
                    spec.parameterLayouts,
                    spec.capturesErrno,
                    spec.firstVariadicArg,
                    spec.critical,
                )
            }
        assertEquals(keys.size, keys.toSet().size, "Duplicate entries found in PlatformDowncallCatalog.all")
    }

    @Test
    fun `critical syscall3 spec emits critical false linker option alongside errno capture`() {
        val critical = PlatformDowncallCatalog.CRITICAL_SYSCALL3
        assertEquals("syscall", critical.symbolName)
        assertEquals(DowncallLayout.LONG, critical.returnLayout)
        assertEquals(listOf(DowncallLayout.LONG, DowncallLayout.LONG, DowncallLayout.LONG, DowncallLayout.LONG), critical.parameterLayouts)
        assertTrue(critical.critical)
        assertTrue(critical.capturesErrno)
        assertEquals(1, critical.firstVariadicArg)

        val options = critical.toLinkerOptions()
        assertTrue(options.contains(Linker.Option.critical(false)), "Expected Linker.Option.critical(false) in ${options.toList()}")
        assertTrue(options.contains(Linker.Option.firstVariadicArg(1)))
        assertTrue(options.contains(Linker.Option.captureCallState("errno")))
    }

    @Test
    fun `every downcall spec builds a valid FunctionDescriptor and Linker Option array`() {
        for (spec in PlatformDowncallCatalog.all) {
            val descriptor = spec.toFunctionDescriptor()
            assertEquals(spec.returnLayout.toValueLayout(), descriptor.returnLayout().orElseThrow())
            assertEquals(spec.parameterLayouts.map(DowncallLayout::toValueLayout), descriptor.argumentLayouts())
            val options = spec.toLinkerOptions()
            assertEquals(spec.critical, options.contains(Linker.Option.critical(false)), "critical mismatch for ${spec.symbolName}")
            assertEquals(spec.capturesErrno, options.contains(Linker.Option.captureCallState("errno")), "errno mismatch for ${spec.symbolName}")
        }
    }

    @Test
    fun `platform ffi sources route every downcall through PlatformDowncallCatalog`() {
        val ffiDir = locatePlatformFfiDir()
        assumeTrue(ffiDir != null && Files.isDirectory(ffiDir), "platform ffi source dir not found relative to cwd")
        val catalogSource = Files.readString(checkNotNull(ffiDir).resolve("internal/PlatformDowncallCatalog.kt"), StandardCharsets.UTF_8)
        val rawDowncallRegex = Regex("""(?:RealNativeHelper\.downcall|optionalDowncall)\(\s*"""")
        val catalogRefRegex = Regex("""PlatformDowncallCatalog\.([A-Z0-9_]+)""")
        val declaredNames =
            Regex("""public val ([A-Z0-9_]+): PlatformDowncallSpec\b""")
                .findAll(catalogSource)
                .map { it.groupValues[1] }
                .toSet()

        val referenced = mutableSetOf<String>()
        Files.walk(checkNotNull(ffiDir)).use { stream ->
            stream
                .filter { Files.isRegularFile(it) && it.toString().endsWith(".kt") }
                .forEach { file ->
                    val content = Files.readString(file, StandardCharsets.UTF_8)
                    val fileName = file.fileName.toString()
                    assertFalse(
                        rawDowncallRegex.containsMatchIn(content),
                        "Raw string-literal downcall found in $fileName; route through PlatformDowncallCatalog instead",
                    )
                    if (fileName != "RealNativeMemory.kt" && fileName != "RealNativeSubprocess.kt" && fileName != "RealNativeStackContexts.kt") {
                        assertFalse(
                            content.contains("linker.downcallHandle("),
                            "Direct linker.downcallHandle call found in $fileName; route through PlatformDowncallCatalog instead",
                        )
                    }
                    if (fileName != "PlatformDowncallCatalog.kt") {
                        catalogRefRegex.findAll(content).forEach { referenced.add(it.groupValues[1]) }
                    }
                }
        }

        val unreferenced = declaredNames - referenced
        assertTrue(unreferenced.isEmpty(), "Unused PlatformDowncallCatalog entries not referenced in platform/src/main: $unreferenced")
    }

    private fun locatePlatformFfiDir(): Path? {
        var dir: Path? = Path.of("").toAbsolutePath()
        repeat(6) {
            val candidate = dir?.resolve("platform/src/main/kotlin/dev/mazewall/ffi")
            if (candidate != null && Files.isDirectory(candidate)) {
                return candidate
            }
            dir = dir?.parent
        }
        return null
    }
}
