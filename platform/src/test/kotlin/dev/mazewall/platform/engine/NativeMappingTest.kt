package dev.mazewall.platform.engine

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.platform.engine.LinuxNative.SyscallHandledState
import dev.mazewall.platform.engine.LinuxNative.SyscallResult
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class NativeMappingTest {
    @Test
    fun `close retries munmap after a failed unmap`() {
        val unmapped = mutableListOf<Long>()
        var failOnce = true
        val native = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): SyscallResult<Long, SyscallHandledState.Unhandled> =
                when (nr) {
                    Syscall.MMAP.numberFor(Arch.current()).toLong() ->
                        SyscallResult.Success<Long, SyscallHandledState.Unhandled>(0x1000L)
                    Syscall.MUNMAP.numberFor(Arch.current()).toLong() -> {
                        val address = (a1 as NativeArg.LongArg).value
                        unmapped += address
                        if (failOnce) {
                            failOnce = false
                            SyscallResult.Error<SyscallHandledState.Unhandled>(22, -1L)
                        } else {
                            SyscallResult.Success<Long, SyscallHandledState.Unhandled>(0L)
                        }
                    }
                    else -> error("unexpected syscall $nr")
                }
        }

        val mapping = NativeMapping.map(native, 7, 4096, 1, 0)
        assertFailsWith<NativeSyscallException> { mapping.close() }
        mapping.close()
        assertEquals(listOf(0x1000L, 0x1000L), unmapped)
    }
}
