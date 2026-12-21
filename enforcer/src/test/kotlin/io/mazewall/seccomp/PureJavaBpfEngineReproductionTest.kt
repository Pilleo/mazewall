package io.mazewall.seccomp

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.enforcer.api.MockNativeProcess
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.compile
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PureJavaBpfEngineReproductionTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        io.mazewall.enforcer.api.PolicyCompilationCache
            .clear()
    }

    @Test
    fun `reproduce no_new_privs being set before filter building failure`() {
        val mockProcess = MockNativeProcess()
        val prctlCommands = mutableListOf<PrctlCommand>()
        mockProcess.onPrctl = { command ->
            prctlCommands.add(command)
            mockProcess.prctlResult
        }
        val mockMemory = object : MockNativeMemory() {
            context(arena: NativeArena)
            override fun newSockFProg(filters: List<BpfInstruction>): ManagedSegment {
                throw IllegalStateException("Simulated filter building failure")
            }
        }
        val mockEngine = MockNativeEngine(process = mockProcess, memory = mockMemory)
        LinuxNative.setEngine(mockEngine)

        val policy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).build()
        val compiled = policy.definition.compile(Arch.current())

        assertFailsWith<RuntimeException> {
            PureJavaBpfEngine.install(compiled)
        }

        // After the fix, this should be null because buildFilter() is called before privilege locking.
        val calledSetNoNewPrivs = prctlCommands.any { it is PrctlCommand.SetNoNewPrivs }
        assertFalse(calledSetNoNewPrivs, "PR_SET_NO_NEW_PRIVS should NOT have been called after the fix")
    }

    @Test
    fun `test error propagation and state logging on JVM Error`() {
        val mockProcess = MockNativeProcess()
        val mockMemory = object : MockNativeMemory() {
            context(arena: NativeArena)
            override fun newSockFProg(filters: List<BpfInstruction>): ManagedSegment {
                throw AssertionError("Simulated fatal AssertionError")
            }
        }
        val mockEngine = MockNativeEngine(process = mockProcess, memory = mockMemory)
        LinuxNative.setEngine(mockEngine)

        val policy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).build()
        val compiled = policy.definition.compile(Arch.current())

        assertFailsWith<AssertionError> {
            PureJavaBpfEngine.install(compiled)
        }

        val currentState = io.mazewall.enforcer.state.ContainmentStateRegistry.threadState.engineState
        assertTrue(currentState is SeccompInstallationState.Failed, "Engine state should transition to Failed under fatal JVM Error")
        kotlin.test.assertEquals("buildFilter", currentState.step)
        assertTrue(currentState.error is AssertionError, "Wrapped error must be the AssertionError")
    }

    enum class EintrStage(
        val description: String,
    ) {
        SECCOMP_SYSCALL("seccomp syscall"),
        FALLBACK_PRCTL("prctl seccomp"),
        SET_NO_NEW_PRIVS("setNoNewPrivs"),
        VERIFY_INSTALLATION("GetSeccomp"),
    }

    @ParameterizedTest(name = "test {0} retries on EINTR")
    @EnumSource(EintrStage::class)
    fun `test install stages retry on EINTR`(stage: EintrStage) {
        val mockProcess = MockNativeProcess()
        var stageCalls = 0
        mockProcess.onPrctl = { command ->
            val matched = when (stage) {
                EintrStage.FALLBACK_PRCTL -> command is PrctlCommand.SetSeccomp
                EintrStage.SET_NO_NEW_PRIVS -> command is PrctlCommand.SetNoNewPrivs
                EintrStage.VERIFY_INSTALLATION -> command is PrctlCommand.GetSeccomp
                EintrStage.SECCOMP_SYSCALL -> false
            }
            when {
                matched -> {
                    stageCalls++
                    if (stageCalls == 1) {
                        LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.EINTR, -1L)
                    } else if (command is PrctlCommand.GetSeccomp) {
                        LinuxNative.SyscallResult.Success(2L)
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                command is PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(2L)
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }

        val mockEngine = MockNativeEngine(process = mockProcess)
        if (stage == EintrStage.SECCOMP_SYSCALL || stage == EintrStage.FALLBACK_PRCTL) {
            mockEngine.onSyscall = { _, _, _, _, _, _, _ ->
                if (stage == EintrStage.SECCOMP_SYSCALL) {
                    stageCalls++
                    if (stageCalls == 1) {
                        LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.EINTR, -1L)
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
                } else {
                    LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.ENOSYS, -1L)
                }
            }
        }
        LinuxNative.setEngine(mockEngine)

        val policy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).build()
        val compiled = policy.definition.compile(Arch.current())

        PureJavaBpfEngine.install(compiled)

        kotlin.test.assertEquals(2, stageCalls, "Should retry ${stage.description} on EINTR")
    }

    @Test
    fun `test lockNoNewPrivileges falls back to GetNoNewPrivs when SetNoNewPrivs is denied`() {
        val mockProcess = MockNativeProcess()
        val mockEngine = MockNativeEngine(process = mockProcess)
        LinuxNative.setEngine(mockEngine)

        var getCalls = 0
        denyNoNewPrivsWrite(mockProcess) {
            getCalls++
            if (getCalls == 1) {
                LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.EINTR, -1L)
            } else {
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        PureJavaBpfEngine.lockNoNewPrivileges()
        kotlin.test.assertEquals(2, getCalls)

        denyNoNewPrivsWrite(mockProcess) { LinuxNative.SyscallResult.Success(0L) }
        val zeroEx = assertFailsWith<io.mazewall.platform.engine.NativeSyscallException> { PureJavaBpfEngine.lockNoNewPrivileges() }
        assertTrue(zeroEx.message.orEmpty().contains("PR_GET_NO_NEW_PRIVS=0"))

        denyNoNewPrivsWrite(mockProcess) { LinuxNative.SyscallResult.Error(13, -1L) }
        val errEx = assertFailsWith<io.mazewall.platform.engine.NativeSyscallException> { PureJavaBpfEngine.lockNoNewPrivileges() }
        assertTrue(errEx.message.orEmpty().contains("PR_GET_NO_NEW_PRIVS failed with errno=13"))
    }

    private fun denyNoNewPrivsWrite(
        process: MockNativeProcess,
        read: () -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
    ) {
        process.onPrctl = { command ->
            when (command) {
                is PrctlCommand.SetNoNewPrivs -> LinuxNative.SyscallResult.Error(io.mazewall.ffi.NativeConstants.EPERM, -1L)
                PrctlCommand.GetNoNewPrivs -> read()
                PrctlCommand.GetSeccomp,
                is PrctlCommand.SetSeccomp,
                is PrctlCommand.SetName,
                is PrctlCommand.GetName,
                is PrctlCommand.SetPdeathsig,
                PrctlCommand.GetDumpable,
                is PrctlCommand.SetDumpable,
                is PrctlCommand.SetMm,
                is PrctlCommand.CapAmbient,
                is PrctlCommand.SetPtracer,
                -> error("Unexpected prctl command while verifying no-new-privileges: $command")
            }
        }
    }
}
