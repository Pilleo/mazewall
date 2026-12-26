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
        val macros = readHostSyscallMacros()
        assertTrue(macros.size >= 250, "Expected >= 250 __NR_* macros, got ${macros.size}")
        for (entry in ObservedTestSyscall.entries) {
            val nr = entry.numberFor(arch)
            if (nr < 0) continue
            assertEquals(nr, macros[entry.linuxName], "Mismatch for ${entry.name} (${entry.linuxName}) on $arch")
        }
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

    private fun readHostSyscallMacros(): Map<String, Int> {
        val process = ProcessBuilder("cc", "-dM", "-E", "-x", "c", "-").start()
        process.outputStream.bufferedWriter().use { writer ->
            writer.write("#include <sys/syscall.h>\n")
        }
        val regex = Regex("""^#define __NR_([a-zA-Z0-9_]+)\s+([0-9]+)$""")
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
