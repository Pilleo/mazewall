package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Unit tests for verifier plumbing (probe selection, current evidence, opt-out, failure mapping).
 * The mock engine derives its verdicts from the shared oracle, so these tests do not re-assert
 * filter semantics — kernel-vs-oracle truth is covered by SeccompDifferentialVerdictTest.
 */
class InstallSelfVerifierTest {
    private val arch = Arch.AMD64

    @BeforeEach
    fun enableUnderMock() {
        // Verification logic is exercised against mocks by forcing the gate on.
        System.setProperty("dev.mazewall.selfVerify", "true")
    }

    @AfterEach
    fun tearDown() {
        System.clearProperty("dev.mazewall.selfVerify")
        LinuxNative.resetToDefault()
    }

    private fun blacklistProgram(): BpfProgram<BpfStatus.Verified> =
        BpfFilter.build(
            arch,
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .block(Syscall.CONNECT)
                .build()
                .definition,
        )

    /** Kernel emulation: oracle verdict → ALLOW becomes success; ERRNO-class becomes its errno. */
    private fun oracleMock(
        program: BpfProgram<BpfStatus.Verified>,
        override: (Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? = { null },
    ): MockNativeEngine {
        val engine = MockNativeEngine()
        engine.onSyscall = { nr, _, _, _, _, _, _ ->
            override(nr.toInt()) ?: run {
                val action = BpfSimulator.simulate(program.instructions, nr.toInt(), arch)
                when {
                    action == NativeConstants.SECCOMP_RET_ALLOW -> LinuxNative.SyscallResult.Success(4321)
                    action != null && (action ushr 16) == (NativeConstants.SECCOMP_RET_ERRNO ushr 16) ->
                        LinuxNative.SyscallResult.Error(action and 0xFFFF, -1)
                    else -> LinuxNative.SyscallResult.Success(0)
                }
            }
        }
        LinuxNative.setEngine(engine)
        return engine
    }

    @Test
    fun `matching kernel passes verification`() {
        val program = blacklistProgram()
        oracleMock(program)
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            InstallSelfVerifier.verify(program, arch)
        }
    }

    @Test
    fun `liveness callback cannot redirect denied probes to another backend`() {
        val program = blacklistProgram()
        val foreign = MockNativeEngine().apply {
            onSyscall = { _, _, _, _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
        }
        oracleMock(program) { nr ->
            if (nr == arch[Syscall.GETPID]) LinuxNative.setEngine(foreign)
            null
        }

        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            InstallSelfVerifier.verify(program, arch)
        }
    }

    @Test
    fun `installation callback cannot disable previously selected self verification`() {
        val policy = WorkerPolicyBuilder.denyList().block(Syscall.CONNECT).build()
        val program = BpfFilter.build(Arch.current(), policy.definition)
        val engine = oracleMock(program) { nr ->
            if (nr == Arch.current().seccompSyscallNumber) LinuxNative.SyscallResult.Success(0L) else null
        }
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.GetSeccomp) {
                System.setProperty("dev.mazewall.selfVerify", "false")
                engine.onSyscall = { _, _, _, _, _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
            }
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName(): String = "Linux"

            override fun hasKernelSeccompSupport(): Boolean = true

            override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1L)

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(8)

            override fun getLandlockAbiVersion(): Int = 8

            override fun probeSeccompTsync(): Boolean = true

            override fun probeSeccompUserNotif(): Boolean = true

            override fun probeCetSupported(): Boolean = false
        })
        try {
            val failure = assertFailsWith<PartialInstallationException> {
                ContainedExecutors.installOnCurrentThread(policy).use { it.requireInstalled() }
            }
            assertTrue(failure.progress.seccompApplied)
            assertTrue(failure.cause!!.message!!.contains("liveness"))
        } finally {
            Platform.resetToDefault()
            dev.mazewall.enforcer.state.ContainmentStateRegistry.threadState = dev.mazewall.enforcer.state
                .ContainerState()
            dev.mazewall.enforcer.state.ContainmentStateRegistry.processState = dev.mazewall.enforcer.state
                .ContainerState()
        }
    }

    @Test
    fun `diverging kernel verdict throws with program attached`() {
        val program = blacklistProgram()
        val connectNr = Syscall.CONNECT.numberFor(arch)
        oracleMock(program) { nr -> if (nr == connectNr) LinuxNative.SyscallResult.Success(0) else null }

        val ex = assertFailsWith<InstallSelfVerifier.SelfVerificationException> {
            InstallSelfVerifier.verify(program, arch)
        }
        assertEquals(program.instructions, ex.program)
        assertTrue(ex.message!!.contains("nr=$connectNr"))
    }

    @Test
    fun `failed liveness aborts with clear message`() {
        val program = blacklistProgram()
        oracleMock(program) { nr ->
            if (nr == arch[Syscall.GETPID]) LinuxNative.SyscallResult.Error(13, -1) else null
        }

        val ex = assertFailsWith<IllegalStateException> { InstallSelfVerifier.verify(program, arch) }
        assertTrue(ex.message!!.contains("liveness"))
    }

    @Test
    fun `each verification probes the current installation`() {
        val program = blacklistProgram()
        var probeCount = 0
        oracleMock(program) { _ ->
            probeCount++
            null
        }

        InstallSelfVerifier.verify(program, arch)
        val afterFirst = probeCount
        assertTrue(afterFirst > 0, "expected probes on first verification")

        // Identical instructions cannot attest the current installation.
        InstallSelfVerifier.verify(program, arch)
        val afterReuse = probeCount
        assertTrue(afterReuse > afterFirst, "expected probes when reusing the same verified program")

        InstallSelfVerifier.verify(BpfStaticVerifier.verify(BpfProgram.unverified(program.instructions)), arch)
        assertTrue(probeCount > afterReuse, "expected probes for a rebuilt program with identical instructions")
    }

    @Test
    fun `prior successful program cannot conceal a divergent current backend`() {
        val program = blacklistProgram()
        oracleMock(program)
        InstallSelfVerifier.verify(program, arch)
        oracleMock(program) { nr -> if (nr == Syscall.CONNECT.numberFor(arch)) LinuxNative.SyscallResult.Success(0L) else null }

        assertFailsWith<InstallSelfVerifier.SelfVerificationException> { InstallSelfVerifier.verify(program, arch) }
    }

    @Test
    fun `prior successful program cannot attest a different merged filter state`() {
        val program = blacklistProgram()
        oracleMock(program)
        InstallSelfVerifier.verify(program, arch)
        val merged = dev.mazewall.enforcer.state
            .ContainerState(syscallActions = mapOf(Syscall.GETPID to SeccompAction.ACT_ERRNO(1)))

        assertFailsWith<InstallSelfVerifier.SelfVerificationException> {
            InstallSelfVerifier.verify(program, arch, priorFilterDepth = 1, mergedState = merged)
        }
    }

    @Test
    fun `stacked verification requires merged filter evidence`() {
        val program = blacklistProgram()
        oracleMock(program)

        assertFailsWith<IllegalArgumentException> { InstallSelfVerifier.verify(program, arch, priorFilterDepth = 1) }
    }

    @Test
    fun `arg-dependent decisions are excluded from probing`() {
        val program = blacklistProgram()
        val engine = oracleMock(program)
        // Force a mismatch on EVERY probe; verification passes only because arg-dependent NRs
        // (prctl et al.) are never selected.
        engine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (nr == arch[Syscall.GETPID].toLong()) {
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(4321)
            } else {
                LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(
                    NativeConstants.ENOSYS,
                    -1L,
                )
            }
        }
        val ex = assertFailsWith<InstallSelfVerifier.SelfVerificationException> {
            InstallSelfVerifier.verify(program, arch)
        }
        // prctl is arg-inspected; the verifier must have skipped it despite predicting EPERM
        // for zero-filled args.
        assertTrue(!ex.message!!.contains("nr=${arch[Syscall.PRCTL]}"))
    }

    @Test
    fun `opt-out property disables probing`() {
        System.setProperty("dev.mazewall.selfVerify", "false")
        var probeCount = 0
        val engine = MockNativeEngine()
        engine.onSyscall = { _, _, _, _, _, _, _ ->
            probeCount++
            LinuxNative.SyscallResult.Success(1)
        }
        LinuxNative.setEngine(engine)

        InstallSelfVerifier.verify(blacklistProgram(), arch)
        assertEquals(0, probeCount)
    }
}
