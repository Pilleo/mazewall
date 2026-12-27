package io.mazewall.seccomp

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

internal class DaemonSecurityAttestationTest {
    @Test
    fun `verifyAllThreadsStatus passes when every thread satisfies NNP, Seccomp=2, and filter count`(
        @TempDir tempDir: Path,
    ) {
        writeStatus(tempDir, "101", noNewPrivs = 1, seccomp = 2, filters = 1)
        writeStatus(tempDir, "102", noNewPrivs = 1, seccomp = 2, filters = 2)
        assertEquals(2, DaemonSecurityAttestation.verifyAllThreadsStatus(UserNotifDaemonRole.ProfilerDaemon, minExpectedFilters = 1, taskDir = tempDir))
    }

    @Test
    fun `verifyAllThreadsStatus fails closed when a single thread is unconfined`(
        @TempDir tempDir: Path,
    ) {
        writeStatus(tempDir, "101", noNewPrivs = 1, seccomp = 2, filters = 2)
        writeStatus(tempDir, "102", noNewPrivs = 1, seccomp = 0, filters = 0)
        val failure =
            assertThrows<IllegalStateException> {
                DaemonSecurityAttestation.verifyAllThreadsStatus(UserNotifDaemonRole.SupervisorDaemonConfined, minExpectedFilters = 2, taskDir = tempDir)
            }
        assertTrue(failure.message.orEmpty().contains("tid=102"))
    }

    @Test
    fun `verifyAllThreadsStatus fails closed when filter count did not increase`(
        @TempDir tempDir: Path,
    ) {
        writeStatus(tempDir, "101", noNewPrivs = 1, seccomp = 2, filters = 1)
        val failure =
            assertThrows<IllegalStateException> {
                DaemonSecurityAttestation.verifyAllThreadsStatus(UserNotifDaemonRole.ProfilerDaemon, minExpectedFilters = 2, taskDir = tempDir)
            }
        assertTrue(failure.message.orEmpty().contains("Seccomp_filters=1"))
    }

    @Test
    fun `verifyAllThreadsStatus fails closed when zero threads are inspected`(
        @TempDir tempDir: Path,
    ) {
        val failure =
            assertThrows<IllegalStateException> {
                DaemonSecurityAttestation.verifyAllThreadsStatus(UserNotifDaemonRole.ProfilerPreparation, minExpectedFilters = 1, taskDir = tempDir)
            }
        assertTrue(failure.message.orEmpty().contains("zero OS threads"))
    }

    @Test
    fun `verifySingleThreadStatus rejects missing NoNewPrivs`() {
        val status = "NoNewPrivs:\t0\nSeccomp:\t2\nSeccomp_filters:\t1\n"
        val failure =
            assertThrows<IllegalStateException> {
                DaemonSecurityAttestation.verifySingleThreadStatus(UserNotifDaemonRole.ProfilerDaemon, "200", status, minExpectedFilters = 1)
            }
        assertTrue(failure.message.orEmpty().contains("NoNewPrivs=1"))
    }

    @Test
    fun `lockAndInstall rejects virtual thread execution`() {
        var caught: Throwable? = null
        val vt =
            Thread.ofVirtual().start {
                try {
                    DaemonSecurityAttestation.lockAndInstall(LinuxNative.snapshot(), Arch.current(), UserNotifDaemonRole.ProfilerDaemon)
                } catch (t: Throwable) {
                    caught = t
                }
            }
        vt.join()
        val error = caught
        assertTrue(error is IllegalStateException && error.message.orEmpty().contains("platform thread"))
    }

    @Test
    fun `lockAndInstall fails closed when read-only Landlock ABI is below 1 or lacks TSYNC`() {
        for (abi in listOf(0L, 7L)) {
            val mockEngine =
                object : MockNativeEngine() {
                    override fun syscall(
                        nr: Long,
                        a1: NativeArg,
                        a2: NativeArg,
                        a3: NativeArg,
                        a4: NativeArg,
                        a5: NativeArg,
                        a6: NativeArg,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                        if (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                            if (abi == 0L) {
                                LinuxNative.SyscallResult.Error(NativeConstants.EOPNOTSUPP, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(abi)
                            }
                        } else {
                            super.syscall(nr, a1, a2, a3, a4, a5, a6)
                        }
                }
            val ex =
                assertThrows<UnsupportedKernelFeatureException> {
                    DaemonSecurityAttestation.lockAndInstall(
                        engine = mockEngine,
                        arch = Arch.current(),
                        role = UserNotifDaemonRole.ProfilerDaemon,
                        installReadOnlyLandlock = true,
                        lockNonDumpable = false,
                        verifyProcTaskStatus = false,
                    )
                }
            assertTrue(
                ex.message.orEmpty().contains("Landlock"),
                "Expected fail-closed Landlock message for ABI $abi, got: ${ex.message}",
            )
        }
    }

    @Test
    fun `installReadOnlyLandlock rejects ABI below 1`() {
        assertThrows<IllegalArgumentException> {
            DaemonSecurityAttestation.installReadOnlyLandlock(MockNativeEngine(), abi = 0)
        }
    }

    private fun writeStatus(
        taskDir: Path,
        tid: String,
        noNewPrivs: Int,
        seccomp: Int,
        filters: Int,
    ) {
        val dir = taskDir.resolve(tid)
        Files.createDirectories(dir)
        Files.writeString(
            dir.resolve("status"),
            "Name:\tjava\nNoNewPrivs:\t$noNewPrivs\nSeccomp:\t$seccomp\nSeccomp_filters:\t$filters\n",
        )
    }
}
