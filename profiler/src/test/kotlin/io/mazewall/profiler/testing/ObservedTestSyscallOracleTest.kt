package io.mazewall.profiler.testing

import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.internal.testing.ObservedTestSyscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ObservedTestSyscallOracleTest {
    @Test
    fun `all ObservedTestSyscall numbers match host sys_syscall_h headers`() {
        val arch = Arch.current()
        val macros = readHostSyscallMacros(ObservedTestSyscall.entries.map { it.linuxName })
        assertTrue(macros.size >= 25, "Expected >= 25 expanded __NR_* macros, got ${macros.size}")
        for (entry in ObservedTestSyscall.entries) {
            val nr = entry.numberFor(arch)
            if (nr < 0) continue
            assertEquals(nr, macros[entry.linuxName], "Mismatch for ${entry.name} (${entry.linuxName}) on $arch")
        }
    }

    @Test
    fun `preprocessor expands aarch64-style NR3264 macro aliases`() {
        val expanded =
            readPreprocessedSyscallProbes(
                extraDefines =
                    listOf(
                        "#define __NR3264_mazewall_probe 79",
                        "#define __NR_mazewall_probe __NR3264_mazewall_probe",
                    ),
                names = listOf("mazewall_probe"),
            )
        assertEquals(79, expanded["mazewall_probe"])
    }

    @Test
    fun `byNumber maps every supported syscall uniquely per architecture`() {
        for (arch in Arch.entries) {
            val table = ObservedTestSyscall.byNumber(arch)
            val supported = ObservedTestSyscall.entries.filter { it.numberFor(arch) >= 0 }
            assertEquals(supported.size, table.size, "Duplicate syscall number in ObservedTestSyscall for $arch")
            for (entry in supported) {
                assertEquals(entry, table[entry.numberFor(arch)], "Reverse lookup failed for ${entry.name} on $arch")
            }
        }
    }

    private fun readHostSyscallMacros(names: List<String>): Map<String, Int> = readPreprocessedSyscallProbes(emptyList(), names)

    private fun readPreprocessedSyscallProbes(
        extraDefines: List<String>,
        names: List<String>,
    ): Map<String, Int> {
        val process = ProcessBuilder("cc", "-E", "-P", "-x", "c", "-").start()
        process.outputStream.bufferedWriter().use { writer ->
            writer.write("#include <sys/syscall.h>\n")
            for (define in extraDefines) {
                writer.write("$define\n")
            }
            for (name in names.distinct()) {
                writer.write("#ifdef __NR_$name\nMAZEWALL_NR_$name = __NR_$name\n#endif\n")
            }
        }
        val regex = Regex("""^MAZEWALL_NR_([a-zA-Z0-9_]+)\s*=\s*([0-9]+)$""")
        val macros = LinkedHashMap<String, Int>()
        process.inputStream.bufferedReader().useLines { lines ->
            for (line in lines) {
                val match = regex.matchEntire(line.trim()) ?: continue
                macros[match.groupValues[1]] = match.groupValues[2].toInt()
            }
        }
        assertEquals(0, process.waitFor(), "cc preprocessor failed reading <sys/syscall.h>")
        return macros
    }
}
