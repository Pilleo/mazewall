package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.enforcer.api.MockNativeProcess
import dev.mazewall.enforcer.api.PolicyCompilationCache
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.compile
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class SeccompLogFlagTest {
    private lateinit var savedProcessState: ContainerState
    private lateinit var savedThreadState: ContainerState

    @BeforeEach
    fun captureState() {
        savedProcessState = ContainmentStateRegistry.processState
        savedThreadState = ContainmentStateRegistry.threadState
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    @AfterEach
    fun restoreState() {
        ContainmentStateRegistry.processState = savedProcessState
        ContainmentStateRegistry.threadState = savedThreadState
        PolicyCompilationCache.clear()
    }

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

    @Test
    fun `installWithPublication passes TSYNC and LOG flags to seccomp syscall when logSeccompDenials is true`() {
        for (arch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val observedCalls = mutableListOf<Triple<Long, NativeArg, NativeArg>>()
            val mockProcess =
                MockNativeProcess().apply {
                    onPrctl = { cmd ->
                        when (cmd) {
                            PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(2L)
                            else -> LinuxNative.SyscallResult.Success(0L)
                        }
                    }
                }
            val mockEngine =
                MockNativeEngine(process = mockProcess, memory = MockNativeMemory()).apply {
                    onSyscall = { nr, arg1, arg2, _, _, _, _ ->
                        observedCalls += Triple(nr, arg1, arg2)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
            val compiled =
                ProcessPolicyBuilder
                    .denyList()
                    .build()
                    .definition
                    .compile(arch)

            PureJavaBpfEngine.installWithPublication(
                policy = compiled,
                processWide = true,
                native = mockEngine,
                isLinux = true,
                tsyncSupported = true,
                arch = arch,
                logSeccompDenials = true,
            ) {}

            assertEquals(1, observedCalls.size, "Expected single seccomp(2) invocation for ${arch.name}")
            val (nr, opArg, flagsArg) = observedCalls.single()
            assertEquals(arch.seccompSyscallNumber.toLong(), nr)
            assertEquals(NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()), opArg)
            val expectedFlags = (NativeConstants.SECCOMP_FILTER_FLAG_TSYNC or NativeConstants.SECCOMP_FILTER_FLAG_LOG).toLong()
            assertEquals(NativeArg.LongArg(expectedFlags), flagsArg)
        }
    }

    @Test
    fun `installWithPublication omits LOG flag when logSeccompDenials is false`() {
        val observedFlags = mutableListOf<NativeArg>()
        val mockProcess =
            MockNativeProcess().apply {
                onPrctl = { cmd ->
                    when (cmd) {
                        PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(2L)
                        else -> LinuxNative.SyscallResult.Success(0L)
                    }
                }
            }
        val mockEngine =
            MockNativeEngine(process = mockProcess, memory = MockNativeMemory()).apply {
                onSyscall = { _, _, arg2, _, _, _, _ ->
                    observedFlags += arg2
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        val compiled =
            ProcessPolicyBuilder
                .denyList()
                .build()
                .definition
                .compile(Arch.AMD64)

        PureJavaBpfEngine.installWithPublication(
            policy = compiled,
            processWide = true,
            native = mockEngine,
            isLinux = true,
            tsyncSupported = true,
            arch = Arch.AMD64,
            logSeccompDenials = false,
        ) {}

        assertEquals(listOf(NativeArg.LongArg(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong())), observedFlags)
    }
}
