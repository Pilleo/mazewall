package io.mazewall.seccomp

import io.mazewall.ffi.NativeConstants
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SeccompLogFlagTest {
    @Test
    fun `ProcessWideTsyncWithLog sets TSYNC and LOG without NEW_LISTENER`() {
        val flags = SeccompInstallMode.ProcessWideTsyncWithLog.kernelFlags()
        assertEquals(
            (NativeConstants.SECCOMP_FILTER_FLAG_TSYNC or NativeConstants.SECCOMP_FILTER_FLAG_LOG).toLong(),
            flags,
        )
        assertTrue((flags and NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()) != 0L)
        assertTrue((flags and NativeConstants.SECCOMP_FILTER_FLAG_LOG.toLong()) != 0L)
        assertEquals(0L, flags and NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER)
    }

    @Test
    fun `PortalWorkerSeccompComposer installFlags toggles LOG while preserving TSYNC and forbidding NEW_LISTENER`() {
        val withoutLog = PortalWorkerSeccompComposer.installFlags(logDenials = false)
        assertEquals(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong(), withoutLog)
        assertEquals(0L, withoutLog and NativeConstants.SECCOMP_FILTER_FLAG_LOG.toLong())
        assertEquals(0L, withoutLog and NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER)

        val withLog = PortalWorkerSeccompComposer.installFlags(logDenials = true)
        assertEquals(
            (NativeConstants.SECCOMP_FILTER_FLAG_TSYNC or NativeConstants.SECCOMP_FILTER_FLAG_LOG).toLong(),
            withLog,
        )
        assertEquals(0L, withLog and NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER)
    }
}
