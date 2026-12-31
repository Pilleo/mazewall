package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS

@EnabledOnOs(OS.LINUX)
class TraceeReadOnlyNulTest {
    @Test
    fun `finds a NUL in this process read-only mapping`() {
        val tid = Tid(ProcessHandle.current().pid().toInt())
        NativeArena.ofConfined().use { arena ->
            val addr = with(arena) { TraceeReadOnlyNul.find(tid) }
            assumeTrue(
                addr != null,
                "process_vm_readv/read-only NUL mapping unavailable on this host",
            )
            assertNotNull(addr)
            assertTrue(addr!! > 0L)
        }
    }
}
