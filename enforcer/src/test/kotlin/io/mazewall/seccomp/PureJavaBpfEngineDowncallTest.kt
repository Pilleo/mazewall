package io.mazewall.seccomp

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.enforcer.api.MockNativeProcess
import io.mazewall.enforcer.api.PolicyCompilationCache
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.compile
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.params.ParameterizedClass
import org.junit.jupiter.params.provider.EnumSource
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@ParameterizedClass(name = "{0}")
@EnumSource(PureJavaBpfEngineDowncallTest.TargetArch::class)
class PureJavaBpfEngineDowncallTest(
    private val target: TargetArch,
) {
    enum class TargetArch(
        val arch: Arch,
        val expectedSeccompNr: Int,
        val expectedPrctlNr: Int,
        val expectedAudit: Int,
    ) {
        AMD64(Arch.AMD64, 317, 157, Arch.AUDIT_ARCH_X86_64),
        AARCH64(Arch.AARCH64, 277, 167, Arch.AUDIT_ARCH_AARCH64),
    }

    private lateinit var savedThreadState: ContainerState

    @BeforeEach
    fun captureThreadState() {
        savedThreadState = ContainmentStateRegistry.threadState
    }

    @AfterEach
    fun restoreThreadState() {
        ContainmentStateRegistry.threadState = savedThreadState
        PolicyCompilationCache.clear()
    }

    @Test
    fun `architecture constants match expected UAPI numbers`() {
        assertEquals(target.expectedSeccompNr, target.arch.seccompSyscallNumber)
        assertEquals(target.expectedPrctlNr, target.arch[Syscall.PRCTL])
        assertEquals(target.expectedAudit, target.arch.audit)
        assertTrue(target.arch[Syscall.PRCTL] > 0)
    }

    @Test
    fun `BPF downcall compilation invokes architecture seccomp syscall`() {
        var seccompCalled = false
        val mockProcess = MockNativeProcess().apply {
            onPrctl = { cmd ->
                if (cmd is PrctlCommand.GetSeccomp) LinuxNative.SyscallResult.Success(2L) else LinuxNative.SyscallResult.Success(0L)
            }
        }
        val mockEngine = MockNativeEngine(process = mockProcess, memory = MockNativeMemory()).apply {
            onSyscall = { nr, _, _, _, _, _, _ ->
                seccompCalled = true
                assertEquals(target.expectedSeccompNr.toLong(), nr)
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        val compiled = ProcessPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .build()
            .definition
            .compile(target.arch)
        PureJavaBpfEngine.installWithPublication(
            policy = compiled,
            processWide = false,
            native = mockEngine,
            isLinux = true,
            arch = target.arch,
        ) {}

        assertTrue(seccompCalled, "Expected seccomp syscall ${target.expectedSeccompNr} for ${target.arch.name}")
    }

    @Test
    fun `BPF downcall falls back to prctl when seccomp returns ENOSYS`() {
        var prctlSetSeccompCalled = false
        val mockProcess = MockNativeProcess().apply {
            onPrctl = { cmd ->
                when (cmd) {
                    is PrctlCommand.SetSeccomp -> {
                        prctlSetSeccompCalled = true
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(2L)
                    else -> LinuxNative.SyscallResult.Success(0L)
                }
            }
        }
        val mockEngine = MockNativeEngine(process = mockProcess, memory = MockNativeMemory()).apply {
            onSyscall = { _, _, _, _, _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L) }
        }

        val compiled = ProcessPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .build()
            .definition
            .compile(target.arch)
        PureJavaBpfEngine.installWithPublication(
            policy = compiled,
            processWide = false,
            native = mockEngine,
            isLinux = true,
            arch = target.arch,
        ) {}

        assertTrue(prctlSetSeccompCalled, "prctl SetSeccomp should be called as fallback on ${target.arch.name}")
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "seccomp errno={0} fails closed without prctl fallback")
    @org.junit.jupiter.params.provider.ValueSource(ints = [NativeConstants.EPERM, NativeConstants.EACCES, NativeConstants.EINVAL])
    fun `BPF downcall never falls back to prctl on non-ENOSYS errors`(errno: Int) {
        var prctlSetSeccompCalled = false
        val mockProcess = MockNativeProcess().apply {
            onPrctl = { cmd ->
                when (cmd) {
                    is PrctlCommand.SetSeccomp -> {
                        prctlSetSeccompCalled = true
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(0L)
                    else -> LinuxNative.SyscallResult.Success(0L)
                }
            }
        }
        val mockEngine = MockNativeEngine(process = mockProcess, memory = MockNativeMemory()).apply {
            onSyscall = { _, _, _, _, _, _, _ -> LinuxNative.SyscallResult.Error(errno, -1L) }
        }
        val compiled = ProcessPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .build()
            .definition
            .compile(target.arch)

        val thrown = org.junit.jupiter.api.assertThrows<io.mazewall.platform.engine.NativeSyscallException> {
            PureJavaBpfEngine.installWithPublication(
                policy = compiled,
                processWide = false,
                native = mockEngine,
                isLinux = true,
                arch = target.arch,
            ) {}
        }
        assertEquals(errno, thrown.errno)
        assertTrue(!prctlSetSeccompCalled, "prctl(PR_SET_SECCOMP) must never be called when seccomp(2) fails with errno=$errno")
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    fun `lockNoNewPrivileges invokes SetNoNewPrivs prctl`() {
        var prctlCommand: PrctlCommand? = null
        val mockProcess = MockNativeProcess().apply {
            onPrctl = { cmd ->
                prctlCommand = cmd
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        PureJavaBpfEngine.lockNoNewPrivileges(MockNativeEngine(process = mockProcess))

        val setNoNewPrivs = assertTrueAndReturnSetNoNewPrivs(prctlCommand)
        assertTrue(setNoNewPrivs.enabled)
    }

    @Test
    fun `installWithPublication rejects virtual thread before touching native engine`() {
        var nativeCalled = false
        val mockEngine = MockNativeEngine(memory = MockNativeMemory()).apply {
            onSyscall = { _, _, _, _, _, _, _ ->
                nativeCalled = true
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val compiled = ProcessPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .build()
            .definition
            .compile(target.arch)

        var caught: Throwable? = null
        val vt = Thread.ofVirtual().start {
            try {
                PureJavaBpfEngine.installWithPublication(
                    policy = compiled,
                    processWide = false,
                    native = mockEngine,
                    isLinux = true,
                    arch = target.arch,
                ) {}
            } catch (t: Throwable) {
                caught = t
            }
        }
        vt.join()

        assertTrue(caught is IllegalStateException, "Expected IllegalStateException on virtual thread, got $caught")
        assertTrue(!nativeCalled, "Native syscall must not be invoked from a virtual thread")
    }

    private fun assertTrueAndReturnSetNoNewPrivs(cmd: PrctlCommand?): PrctlCommand.SetNoNewPrivs {
        assertTrue(cmd is PrctlCommand.SetNoNewPrivs, "Expected SetNoNewPrivs command, got $cmd")
        return cmd
    }
}
