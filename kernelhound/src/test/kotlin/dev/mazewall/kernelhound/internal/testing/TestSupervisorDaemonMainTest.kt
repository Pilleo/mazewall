package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals

class TestSupervisorDaemonMainTest {
    @Test
    fun `invalid args exit non-zero without executing supervisor`() {
        val exits = mutableListOf<Int>()

        TestSupervisorDaemonMain.run(emptyArray(), onExit = exits::add)
        TestSupervisorDaemonMain.run(arrayOf("--test-supervisor"), onExit = exits::add)
        TestSupervisorDaemonMain.run(arrayOf("/tmp/legacy.sock"), onExit = exits::add)
        TestSupervisorDaemonMain.run(arrayOf("--fd3", "extra"), onExit = exits::add)

        assertEquals(listOf(1, 1, 1, 1), exits)
    }

    @Test
    fun `verifyPreExecReadOnlyLandlock accepts NNP=1 with EACCES and fails closed otherwise`() {
        val happy =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, rawValue = -1L) }
            }
        TestSupervisorDaemonMain.verifyPreExecReadOnlyLandlock(happy)

        val nnpZero =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(0L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, rawValue = -1L) }
            }
        assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyPreExecReadOnlyLandlock(nnpZero) }

        val nnpError =
            MockNativeEngine().apply {
                process.onPrctl = { LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, rawValue = -1L) }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, rawValue = -1L) }
            }
        assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyPreExecReadOnlyLandlock(nnpError) }

        val closedFds = mutableListOf<Int>()
        val openSucceeded =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(42L) }
                fileSystem.onClose = { fd ->
                    closedFds.add(fd.value)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyPreExecReadOnlyLandlock(openSucceeded) }
        assertEquals(listOf(42), closedFds)

        for (errno in listOf(NativeConstants.ENOENT, NativeConstants.EPERM)) {
            val wrongErrno =
                MockNativeEngine().apply {
                    process.onPrctl = { cmd ->
                        if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                    }
                    fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(errno, rawValue = -1L) }
                }
            assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyPreExecReadOnlyLandlock(wrongErrno) }
        }
    }

    @Test
    fun `parseDaemonConfinementMode parses fd3 and explicit bpf-only flag strictly`() {
        assertEquals(
            TestSupervisorDaemonMain.DaemonConfinementMode.PRE_EXEC_LANDLOCK,
            TestSupervisorDaemonMain.parseDaemonConfinementMode(arrayOf("--fd3")),
        )
        assertEquals(
            TestSupervisorDaemonMain.DaemonConfinementMode.SECCOMP_BPF_ONLY,
            TestSupervisorDaemonMain.parseDaemonConfinementMode(arrayOf("--fd3", "--bpf-only-no-landlock")),
        )
        assertEquals(null, TestSupervisorDaemonMain.parseDaemonConfinementMode(emptyArray()))
        assertEquals(null, TestSupervisorDaemonMain.parseDaemonConfinementMode(arrayOf("--bpf-only-no-landlock")))
        assertEquals(null, TestSupervisorDaemonMain.parseDaemonConfinementMode(arrayOf("--fd3", "--unknown")))
        assertEquals(null, TestSupervisorDaemonMain.parseDaemonConfinementMode(arrayOf("--fd3", "--bpf-only-no-landlock", "extra")))
    }

    @Test
    fun `verifyBpfReadOnlyOpen accepts NNP=1 with EPERM and fails closed otherwise`() {
        val happy =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, rawValue = -1L) }
            }
        TestSupervisorDaemonMain.verifyBpfReadOnlyOpen(happy)

        val nnpZero =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(0L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, rawValue = -1L) }
            }
        assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyBpfReadOnlyOpen(nnpZero) }

        val nnpError =
            MockNativeEngine().apply {
                process.onPrctl = { LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, rawValue = -1L) }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, rawValue = -1L) }
            }
        assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyBpfReadOnlyOpen(nnpError) }

        val closedFds = mutableListOf<Int>()
        val openSucceeded =
            MockNativeEngine().apply {
                process.onPrctl = { cmd ->
                    if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(77L) }
                fileSystem.onClose = { fd ->
                    closedFds.add(fd.value)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyBpfReadOnlyOpen(openSucceeded) }
        assertEquals(listOf(77), closedFds)

        for (errno in listOf(NativeConstants.EACCES, NativeConstants.ENOENT)) {
            val wrongErrno =
                MockNativeEngine().apply {
                    process.onPrctl = { cmd ->
                        if (cmd is PrctlCommand.GetNoNewPrivs) LinuxNative.SyscallResult.Success(1L) else LinuxNative.SyscallResult.Success(0L)
                    }
                    fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(errno, rawValue = -1L) }
                }
            assertThrows<IllegalStateException> { TestSupervisorDaemonMain.verifyBpfReadOnlyOpen(wrongErrno) }
        }
    }
}
