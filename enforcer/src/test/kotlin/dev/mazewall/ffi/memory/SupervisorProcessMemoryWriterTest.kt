package dev.mazewall.ffi.memory

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.enforcer.memory.SupervisorProcessMemoryWriter
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

class SupervisorProcessMemoryWriterTest {
    @Test
    fun `test writing bytes returns false for invalid arguments`() {
        val tid = Tid(1234)

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                with(MockNativeEngine()) {
                    // Zero remote address
                    val res1 = SupervisorProcessMemoryWriter.writeBytes(tid, 0L, byteArrayOf(1, 2, 3))
                    assertFalse(res1)

                    // Empty bytes
                    val res2 = SupervisorProcessMemoryWriter.writeBytes(tid, 1000L, ByteArray(0))
                    assertFalse(res2)
                }
            }
        }
    }
}
