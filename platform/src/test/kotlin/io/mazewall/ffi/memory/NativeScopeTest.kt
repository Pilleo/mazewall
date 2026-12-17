package io.mazewall.ffi.memory

import io.mazewall.*
import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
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
