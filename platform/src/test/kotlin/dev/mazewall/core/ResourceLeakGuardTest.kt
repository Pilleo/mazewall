package dev.mazewall.core

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.fd.FdEpoch
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ResourceLeakGuardTest {
    @Test
    fun `assertNoResourceLeaks passes when arena and owned fd are closed`() {
        val prev = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        try {
            val result = ResourceLeakAssertions.assertNoResourceLeaks {
                NativeArena.withConfined { allocator -> allocator.allocate(8L).byteSize() }
                val fd = 999_234
                val gen = FdEpoch.adoptKernelReuse(fd)
                check(FdEpoch.retire(fd, gen))
                "ok"
            }
            assertTrue(result == "ok")
        } finally {
            if (prev == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prev)
        }
    }

    @Test
    fun `assertNoResourceLeaks fails with stack trace on unclosed NativeArena and owned fd`() {
        val prev = System.getProperty("mazewall.leakAudit")
        System.setProperty("mazewall.leakAudit", "true")
        try {
            lateinit var escapedArena: NativeArena
            val arenaError = assertFailsWith<AssertionError> {
                try {
                    ResourceLeakAssertions.assertNoResourceLeaks {
                        escapedArena = NativeArena.ofConfined()
                    }
                } finally {
                    escapedArena.close()
                }
            }
            assertTrue(arenaError.message.orEmpty().contains("NativeArena"))
            assertTrue(arenaError.message.orEmpty().contains("allocated at:"))

            var escapedGen = 0L
            val fdError = assertFailsWith<AssertionError> {
                try {
                    ResourceLeakAssertions.assertNoResourceLeaks {
                        escapedGen = FdEpoch.adoptKernelReuse(999_236)
                    }
                } finally {
                    FdEpoch.retire(999_236, escapedGen)
                }
            }
            assertTrue(fdError.message.orEmpty().contains("OwnedFileDescriptor"))
            assertTrue(fdError.message.orEmpty().contains("adopted at:"))
        } finally {
            if (prev == null) System.clearProperty("mazewall.leakAudit") else System.setProperty("mazewall.leakAudit", prev)
        }
    }
}
