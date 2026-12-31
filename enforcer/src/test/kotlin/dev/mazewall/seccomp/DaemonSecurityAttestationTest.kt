package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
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

    @Test
    fun `installReadOnlyLandlock succeeds on ABI 8 and fails closed on ABI 7 or syscall errors`() {
        val okEngine = landlockMockEngine(createOk = true, addOk = true, restrictOk = true)
        DaemonSecurityAttestation.installReadOnlyLandlock(okEngine, abi = 8)

        assertThrows<UnsupportedKernelFeatureException> {
            DaemonSecurityAttestation.installReadOnlyLandlock(okEngine, abi = 7)
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.installReadOnlyLandlock(
                landlockMockEngine(createOk = false, addOk = true, restrictOk = true),
                abi = 8,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.installReadOnlyLandlock(
                landlockMockEngine(createOk = true, addOk = false, restrictOk = true),
                abi = 8,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.installReadOnlyLandlock(
                landlockMockEngine(createOk = true, addOk = true, restrictOk = false),
                abi = 8,
            )
        }
    }

    @Test
    fun `attest rejects virtual thread execution`() {
        var caught: Throwable? = null
        val vt =
            Thread.ofVirtual().start {
                try {
                    DaemonSecurityAttestation.attest(
                        MockNativeEngine(),
                        Arch.current(),
                        UserNotifDaemonRole.ProfilerDaemon,
                        verifyProcTaskStatus = false,
                    )
                } catch (t: Throwable) {
                    caught = t
                }
            }
        vt.join()
        assertTrue(caught is IllegalStateException && caught?.message.orEmpty().contains("platform thread"))
    }

    @Test
    fun `attest via prctl and negative probes verifies every invariant`() {
        val arch = Arch.current()
        DaemonSecurityAttestation.attest(
            engine = attestMockEngine(arch),
            arch = arch,
            role = UserNotifDaemonRole.SocketHelperConfined,
            expectNonDumpable = true,
            verifyProcTaskStatus = false,
            expectNetworkDenied = true,
        )
        // expectNetworkDenied = false should skip socket(AF_INET) probe
        DaemonSecurityAttestation.attest(
            engine = attestMockEngine(arch, socketResult = LinuxNative.SyscallResult.Success(3L)),
            arch = arch,
            role = UserNotifDaemonRole.ProfilerDaemon,
            expectNonDumpable = false,
            verifyProcTaskStatus = false,
            expectNetworkDenied = false,
        )
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.attest(
                engine = attestMockEngine(arch, dumpable = 1L),
                arch = arch,
                role = UserNotifDaemonRole.SocketHelperConfined,
                expectNonDumpable = true,
                verifyProcTaskStatus = false,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.attest(
                engine = attestMockEngine(arch, nnp = 0L),
                arch = arch,
                role = UserNotifDaemonRole.SocketHelperConfined,
                verifyProcTaskStatus = false,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.attest(
                engine = attestMockEngine(arch, seccomp = 0L),
                arch = arch,
                role = UserNotifDaemonRole.SocketHelperConfined,
                verifyProcTaskStatus = false,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.attest(
                engine = attestMockEngine(arch, procOpenErrno = NativeConstants.EPERM),
                arch = arch,
                role = UserNotifDaemonRole.SocketHelperConfined,
                verifyProcTaskStatus = false,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.attest(
                engine = attestMockEngine(arch, ioUringResult = LinuxNative.SyscallResult.Success(0L)),
                arch = arch,
                role = UserNotifDaemonRole.SocketHelperConfined,
                verifyProcTaskStatus = false,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.attest(
                engine = attestMockEngine(arch, memfdResult = LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L)),
                arch = arch,
                role = UserNotifDaemonRole.SocketHelperConfined,
                verifyProcTaskStatus = false,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.attest(
                engine = attestMockEngine(arch, socketResult = LinuxNative.SyscallResult.Success(5L)),
                arch = arch,
                role = UserNotifDaemonRole.SocketHelperConfined,
                verifyProcTaskStatus = false,
                expectNetworkDenied = true,
            )
        }
    }

    @Test
    fun `verifySingleThreadStatus rejects wrong Seccomp mode and missing fields`() {
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.verifySingleThreadStatus(
                UserNotifDaemonRole.ProfilerDaemon,
                "300",
                "NoNewPrivs:\t1\nSeccomp:\t1\nSeccomp_filters:\t2\n",
                minExpectedFilters = 1,
            )
        }
        assertThrows<IllegalStateException> {
            DaemonSecurityAttestation.verifySingleThreadStatus(
                UserNotifDaemonRole.ProfilerDaemon,
                "301",
                "NoNewPrivs:\t1\nSeccomp:\t2\n",
                minExpectedFilters = 1,
            )
        }
    }

    private fun landlockMockEngine(
        createOk: Boolean,
        addOk: Boolean,
        restrictOk: Boolean,
    ): MockNativeEngine {
        val engine =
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
                    when (nr) {
                        NativeConstants.LANDLOCK_CREATE_RULESET_NR ->
                            if (createOk) {
                                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(77L).testAcquisition()
                            } else {
                                LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                            }
                        NativeConstants.LANDLOCK_ADD_RULE_NR ->
                            if (addOk) {
                                LinuxNative.SyscallResult.Success(0L)
                            } else {
                                LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                            }
                        NativeConstants.LANDLOCK_RESTRICT_SELF_NR ->
                            if (restrictOk) {
                                LinuxNative.SyscallResult.Success(0L)
                            } else {
                                LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
                            }
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(88L) }
        return engine
    }

    private fun attestMockEngine(
        arch: Arch,
        dumpable: Long = 0L,
        nnp: Long = 1L,
        seccomp: Long = 2L,
        procOpenErrno: Int = NativeConstants.EACCES,
        ioUringResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L),
        memfdResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L),
        socketResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
            LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L),
    ): MockNativeEngine {
        val prctlNr =
            dev.mazewall.platform.syscall.Syscall.PRCTL
                .numberFor(arch)
                .toLong()
        val ioUringNr =
            dev.mazewall.platform.syscall.Syscall.IO_URING_SETUP
                .numberFor(arch)
                .toLong()
        val memfdNr =
            dev.mazewall.platform.syscall.Syscall.MEMFD_CREATE
                .numberFor(arch)
                .toLong()
        val socketNr =
            dev.mazewall.platform.syscall.Syscall.SOCKET
                .numberFor(arch)
                .toLong()
        val engine =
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
                    when (nr) {
                        prctlNr -> {
                            val cmd = (a1 as NativeArg.LongArg).value.toInt()
                            when (cmd) {
                                NativeConstants.PR_GET_NO_NEW_PRIVS -> LinuxNative.SyscallResult.Success(nnp)
                                NativeConstants.PR_GET_SECCOMP -> LinuxNative.SyscallResult.Success(seccomp)
                                else -> LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        ioUringNr -> ioUringResult
                        memfdNr -> memfdResult
                        socketNr -> socketResult
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        engine.process.onPrctl = { cmd ->
            when (cmd) {
                dev.mazewall.platform.syscall.PrctlCommand.GetDumpable -> LinuxNative.SyscallResult.Success(dumpable)
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(procOpenErrno, -1L) }
        return engine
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
