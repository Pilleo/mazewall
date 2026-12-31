package dev.mazewall.ffi.internal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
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

    @Test
    fun `fstat schema accepts STAT_SIZE buffer and rejects undersized buffer`() {
        val arch = Arch.current()
        NativeArena.ofConfined().use { arena ->
            val okBuf = arena.allocate(Layouts.statLayoutFor(arch))
            RawNativeTransfer.validate(
                nr = arch[Syscall.FSTAT].toLong(),
                args = arrayOf(
                    NativeArg.LongArg(3L),
                    NativeArg.MemoryArg(okBuf),
                ),
            )
            val tinyBuf = arena.allocate(Layouts.STAT_SIZE - 1L)
            assertThrows<IllegalArgumentException> {
                RawNativeTransfer.validate(
                    nr = arch[Syscall.FSTAT].toLong(),
                    args = arrayOf(
                        NativeArg.LongArg(3L),
                        NativeArg.MemoryArg(tinyBuf),
                    ),
                )
            }
        }
    }
}
