package io.mazewall.ffi.internal

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class RawNativeTransferTest {
    @Test
    fun `rejects unknown landlock_add_rule rule type fail-closed`() {
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(16L)
            assertThrows<IllegalArgumentException> {
                RawNativeTransfer.validate(
                    nr = NativeConstants.LANDLOCK_ADD_RULE_NR,
                    args = arrayOf(
                        NativeArg.LongArg(1L),
                        NativeArg.LongArg(999L),
                        NativeArg.MemoryArg(buf),
                        NativeArg.LongArg(0L),
                    ),
                )
            }
        }
    }

    @Test
    fun `rejects unknown seccomp operation fail-closed and accepts strict mode`() {
        val arch = Arch.current()
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(16L)
            RawNativeTransfer.validate(
                nr = arch.seccompSyscallNumber.toLong(),
                args = arrayOf(
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                ),
            )
            assertThrows<IllegalArgumentException> {
                RawNativeTransfer.validate(
                    nr = arch.seccompSyscallNumber.toLong(),
                    args = arrayOf(
                        NativeArg.LongArg(999L),
                        NativeArg.LongArg(0L),
                        NativeArg.MemoryArg(buf),
                    ),
                )
            }
        }
    }
}
