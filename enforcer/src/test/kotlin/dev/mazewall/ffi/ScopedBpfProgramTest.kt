package dev.mazewall.ffi

import dev.mazewall.ffi.enforcer.ScopedBpfProgram
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStaticVerifier
import java.lang.foreign.ValueLayout
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class ScopedBpfProgramTest {
    @Test
    fun `native BPF program is live only inside installation callback`() {
        var escaped: ManagedSegment? = null

        val verified = BpfStaticVerifier.verify(BpfProgram.dsl(Arch.current()) { allow() })
        ScopedBpfProgram.withProgram(verified, LinuxNative) { program ->
            escaped = program
            assertNotEquals(0L, program.address())
        }

        assertFailsWith<IllegalStateException> {
            escaped!!.native.get(ValueLayout.JAVA_BYTE, 0)
        }
    }
}
