package dev.mazewall.ffi.memory

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import java.lang.foreign.MemorySegment
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull

class NativeScopeTest {
    @Test
    fun `nativeScope closes arena even when exception is thrown`() {
        var allocated: MemorySegment? = null
        assertFailsWith<IllegalStateException> {
            nativeScope {
                allocated = allocate(16).unwrap
                throw IllegalStateException("Simulated failure")
            }
        }
        val segment = assertNotNull(allocated)
        assertFalse(segment.scope().isAlive, "NativeScope arena should be closed after an exception")
    }
}
