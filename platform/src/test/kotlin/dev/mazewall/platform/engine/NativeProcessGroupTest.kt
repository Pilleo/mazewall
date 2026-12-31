package dev.mazewall.platform.engine

import dev.mazewall.ffi.NativeConstants
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class NativeProcessGroupTest {
    @Test
    fun `getpgrp matches getpgid(0) and kill probes process existence with 32-bit pid_t ABI`() {
        val process = LinuxNative.snapshot().process
        val pgrp = assertIsSuccess(process.getpgrp())
        val pgidSelf = assertIsSuccess(process.getpgid(0))
        assertTrue(pgrp > 0L, "Expected positive process group ID, got $pgrp")
        assertEquals(pgidSelf, pgrp)

        val currentPid = ProcessHandle.current().pid().toInt()
        assertEquals(0L, assertIsSuccess(process.kill(currentPid, 0)))

        val missing = process.kill(Int.MAX_VALUE, 0)
        assertTrue(missing is LinuxNative.SyscallResult.Error)
        assertEquals(NativeConstants.ESRCH, (missing as LinuxNative.SyscallResult.Error).errno)
    }

    private fun assertIsSuccess(result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>): Long {
        assertTrue(result is LinuxNative.SyscallResult.Success, "Expected syscall success, got $result")
        return (result as LinuxNative.SyscallResult.Success).value
    }
}
