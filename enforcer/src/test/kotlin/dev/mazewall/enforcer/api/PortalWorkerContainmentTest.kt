package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.enforcer.state.InstallationEvidence
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.readString
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.landlock.LandlockIpcScope
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.nio.file.Path

internal class PortalWorkerContainmentTest {
    @BeforeEach
    @AfterEach
    fun resetState() {
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }

    private fun preExecEngine(
        nnpResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(1L),
        openHandler: (String, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ ->
            LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
        },
        tsyncResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L),
        setDumpableResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L),
        getDumpableResult: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(0L),
        prctlRecorder: (PrctlCommand) -> Unit = {},
    ): MockNativeEngine {
        val engine = MockNativeEngine()
        engine.process.onPrctl = { cmd ->
            prctlRecorder(cmd)
            when (cmd) {
                PrctlCommand.GetNoNewPrivs -> nnpResult
                is PrctlCommand.SetDumpable -> setDumpableResult
                PrctlCommand.GetDumpable -> getDumpableResult
                PrctlCommand.GetSeccomp -> LinuxNative.SyscallResult.Success(2L)
                is PrctlCommand.SetSeccomp ->
                    if (cmd.mode == -1L) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
                is PrctlCommand.SetNoNewPrivs -> LinuxNative.SyscallResult.Success(0L)
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.fileSystem.onOpen = { pathSeg, flags, _ ->
            openHandler(pathSeg.readString(0L), flags.value)
        }
        engine.onSyscall = { nr, a1, a2, a3, _, _, _ ->
            if (nr == Arch.AMD64.seccompSyscallNumber.toLong() &&
                (a1 as NativeArg.LongArg).value == NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() &&
                ((a2 as NativeArg.LongArg).value and NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()) != 0L
            ) {
                if (a3 is NativeArg.NullArg) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EFAULT, -1L)
                } else {
                    tsyncResult
                }
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        return engine
    }

    @Test
    fun `verifyPreExecLandlockActive accepts complete EACCES probes with no_new_privs and closes unexpected opens`() {
        val closed = mutableListOf<Int>()
        val okEngine = preExecEngine()
        PortalWorkerContainment.verifyPreExecLandlockActive(okEngine, Path.of("/tmp/canary"))

        val spoofCases: List<Pair<String, MockNativeEngine>> =
            listOf(
                "no_new_privs=0" to preExecEngine(nnpResult = LinuxNative.SyscallResult.Success(0L)),
                "no_new_privs=err" to preExecEngine(nnpResult = LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)),
                "root readable" to
                    preExecEngine(
                        openHandler = { path, _ ->
                            if (path == "/") LinuxNative.SyscallResult.Success(41L) else LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                        },
                    ).also { e ->
                        e.fileSystem.onClose = { fd ->
                        closed += fd.value
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    },
                "proc status ENOENT" to
                    preExecEngine(
                        openHandler = { path, _ ->
                            if (path == "/proc/self/status") {
                                LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                            } else {
                                LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                            }
                        },
                    ),
                "proc comm writable" to
                    preExecEngine(
                        openHandler = { path, _ ->
                            if (path == "/proc/self/comm") LinuxNative.SyscallResult.Success(42L) else LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                        },
                    ).also { e ->
                        e.fileSystem.onClose = { fd ->
                        closed += fd.value
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    },
                "canary write succeeds" to
                    preExecEngine(
                        openHandler = { path, flags ->
                            if (path == "/tmp/canary" && (flags and 3) == NativeConstants.O_WRONLY) {
                                LinuxNative.SyscallResult.Success(43L)
                            } else {
                                LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                            }
                        },
                    ).also { e ->
                        e.fileSystem.onClose = { fd ->
                        closed += fd.value
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    },
            )

        for ((label, engine) in spoofCases) {
            assertThrows(IllegalStateException::class.java, {
                PortalWorkerContainment.verifyPreExecLandlockActive(engine, Path.of("/tmp/canary"))
            }, label)
        }
        assertEquals(listOf(41, 42, 43), closed)
    }

    @Test
    fun `installVerified records ABI-conditional signal scope and fails closed on TSYNC error`() {
        val abi1Receipt = PortalWorkerContainment.installVerified(preExecEngine(), abi = 1, selfPid = 500, arch = Arch.AMD64)
        assertEquals(1, abi1Receipt.landlockAbi)
        assertFalse(abi1Receipt.signalScopedByLandlock)
        assertTrue(abi1Receipt.installationReceipt.installed)
        assertTrue(abi1Receipt.installationReceipt.landlockApplied)
        assertEquals(true, abi1Receipt.installationReceipt.progress?.seccompApplied)

        val abi6Receipt = PortalWorkerContainment.installVerified(preExecEngine(), abi = 6, selfPid = 500, arch = Arch.AMD64)
        assertEquals(6, abi6Receipt.landlockAbi)
        assertTrue(abi6Receipt.signalScopedByLandlock)

        assertThrows(dev.mazewall.platform.engine.NativeSyscallException::class.java) {
            PortalWorkerContainment.installVerified(
                preExecEngine(tsyncResult = LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)),
                abi = 6,
                selfPid = 500,
                arch = Arch.AMD64,
            )
        }
    }

    @Test
    fun `installVerified locks PR_SET_DUMPABLE to 0 and fails closed on error or nonzero readback`() {
        val recorded = mutableListOf<PrctlCommand>()
        PortalWorkerContainment.installVerified(
            preExecEngine(prctlRecorder = { recorded += it }),
            abi = 6,
            selfPid = 500,
            arch = Arch.AMD64,
        )
        val setIdx = recorded.indexOfFirst { it is PrctlCommand.SetDumpable && !it.enabled }
        val getIdx = recorded.indexOf(PrctlCommand.GetDumpable)
        assertTrue(setIdx >= 0, "expected PrctlCommand.SetDumpable(false) to be invoked, got $recorded")
        assertTrue(getIdx > setIdx, "expected PrctlCommand.GetDumpable after SetDumpable(false), got $recorded")

        resetState()
        assertThrows(dev.mazewall.platform.engine.NativeSyscallException::class.java) {
            PortalWorkerContainment.installVerified(
                preExecEngine(setDumpableResult = LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)),
                abi = 6,
                selfPid = 500,
                arch = Arch.AMD64,
            )
        }

        resetState()
        assertThrows(IllegalStateException::class.java) {
            PortalWorkerContainment.installVerified(
                preExecEngine(getDumpableResult = LinuxNative.SyscallResult.Success(1L)),
                abi = 6,
                selfPid = 500,
                arch = Arch.AMD64,
            )
        }
    }

    @Test
    fun `installPostExecVerified enforces Landlock TSYNC before Seccomp TSYNC and records partial progress on failure`() {
        val order = mutableListOf<String>()
        val abi8Caps =
            KernelFeatureSnapshot(
                matrix =
                    KernelFeatureMatrix(
                        seccompSupported = true,
                        seccompTsyncSupported = true,
                        seccompUserNotifSupported = true,
                        landlockAbiVersion = 8,
                    ),
                landlockCapability = KernelCapability.Available(8),
            )
        val engine = preExecEngine()
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(50L) }
        engine.fileSystem.onClose = { LinuxNative.SyscallResult.Success(0L) }
        engine.onSyscall = { nr, a1, a2, a3, _, _, _ ->
            when {
                nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR -> LinuxNative.SyscallResult.Success(51L)
                nr == NativeConstants.LANDLOCK_ADD_RULE_NR -> LinuxNative.SyscallResult.Success(0L)
                nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> {
                    val flags = (a2 as NativeArg.LongArg).value
                    assertTrue((flags and (1L shl 3)) != 0L, "expected LANDLOCK_RESTRICT_SELF_TSYNC flag")
                    order += "landlock_tsync"
                    LinuxNative.SyscallResult.Success(0L)
                }
                nr == Arch.AMD64.seccompSyscallNumber.toLong() &&
                    (a1 as NativeArg.LongArg).value == NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() &&
                    ((a2 as NativeArg.LongArg).value and NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()) != 0L -> {
                    if (a3 is NativeArg.NullArg) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EFAULT, -1L)
                    } else {
                        order += "seccomp_tsync"
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        val receipt = PortalWorkerContainment.installPostExecVerified(engine, abi8Caps, selfPid = 500, arch = Arch.AMD64)
        assertTrue(receipt.installed)
        assertTrue(receipt.processWide)
        assertTrue(receipt.landlockApplied)
        receipt.requireProcessWideSignalIsolation()
        assertEquals(listOf("landlock_tsync", "seccomp_tsync"), order)

        resetState()
        val abi7Caps =
            KernelFeatureSnapshot(
                matrix =
                    KernelFeatureMatrix(
                        seccompSupported = true,
                        seccompTsyncSupported = true,
                        seccompUserNotifSupported = true,
                        landlockAbiVersion = 7,
                    ),
                landlockCapability = KernelCapability.Available(7),
            )
        assertThrows(IllegalStateException::class.java) {
            PortalWorkerContainment.installPostExecVerified(engine, abi7Caps, selfPid = 500, arch = Arch.AMD64)
        }

        resetState()
        ContainmentStateRegistry.processState =
            ContainerState(
            landlockPolicy = WorkerPolicyBuilder
                .denyList()
                .allowJvmClasspath()
                .build()
                .definition,
        )
        assertThrows(IllegalStateException::class.java) {
            PortalWorkerContainment.installPostExecVerified(engine, abi8Caps, selfPid = 500, arch = Arch.AMD64)
        }

        resetState()
        val failingSeccomp = preExecEngine(tsyncResult = LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L))
        failingSeccomp.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(50L) }
        failingSeccomp.fileSystem.onClose = { LinuxNative.SyscallResult.Success(0L) }
        failingSeccomp.onSyscall = { nr, a1, a2, a3, _, _, _ ->
            when {
                nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR -> LinuxNative.SyscallResult.Success(51L)
                nr == NativeConstants.LANDLOCK_ADD_RULE_NR -> LinuxNative.SyscallResult.Success(0L)
                nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> LinuxNative.SyscallResult.Success(0L)
                nr == Arch.AMD64.seccompSyscallNumber.toLong() &&
                    (a1 as NativeArg.LongArg).value == NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() &&
                    ((a2 as NativeArg.LongArg).value and NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()) != 0L -> {
                    if (a3 is NativeArg.NullArg) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EFAULT, -1L)
                    } else {
                        LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                    }
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        val partial =
            assertThrows(PartialInstallationException::class.java) {
                PortalWorkerContainment.installPostExecVerified(failingSeccomp, abi8Caps, selfPid = 500, arch = Arch.AMD64)
            }
        assertTrue(partial.progress.landlockApplied)
        assertFalse(partial.progress.seccompApplied)
        assertTrue(partial.progress.processWide)
    }

    @Test
    fun `installSeccompOnlyVerified installs TSYNC seccomp without Landlock and fails closed on errors`() {
        val recordedPrctl = mutableListOf<PrctlCommand>()
        val landlockCalls = mutableListOf<Long>()
        val seccompCalls = mutableListOf<Long>()
        val engine = preExecEngine(prctlRecorder = { recordedPrctl += it })
        engine.onSyscall = { nr, a1, a2, a3, _, _, _ ->
            when {
                nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR ||
                    nr == NativeConstants.LANDLOCK_ADD_RULE_NR ||
                    nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> {
                    landlockCalls += nr
                    LinuxNative.SyscallResult.Success(0L)
                }
                nr == Arch.AMD64.seccompSyscallNumber.toLong() &&
                    (a1 as NativeArg.LongArg).value == NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() &&
                    ((a2 as NativeArg.LongArg).value and NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong()) != 0L -> {
                    if (a3 is NativeArg.NullArg) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EFAULT, -1L)
                    } else {
                        seccompCalls += (a2).value
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }

        val receipt =
            PortalWorkerContainment.installSeccompOnlyVerified(
                native = engine,
                selfPid = 500,
                arch = Arch.AMD64,
                logSeccompDenials = true,
            )
        assertTrue(receipt.installed)
        assertTrue(receipt.processWide)
        assertFalse(receipt.landlockApplied)
        val installedOutcome = receipt.outcome as InstallationReceipt.Outcome.Installed
        assertEquals(LandlockIpcScope.NONE, installedOutcome.landlockScope)
        assertEquals(true, receipt.progress?.seccompApplied)
        assertEquals(false, receipt.progress?.landlockApplied)
        assertEquals(emptyList<Long>(), landlockCalls)
        assertEquals(1, seccompCalls.size)
        assertTrue(
            (seccompCalls.single() and NativeConstants.SECCOMP_FILTER_FLAG_LOG.toLong()) != 0L,
            "expected SECCOMP_FILTER_FLAG_LOG when logSeccompDenials=true",
        )
        assertTrue(recordedPrctl.any { it is PrctlCommand.SetDumpable && !it.enabled })
        assertTrue(recordedPrctl.contains(PrctlCommand.GetDumpable))
        assertEquals(1, ContainmentStateRegistry.processState.filterDepth)

        resetState()
        assertThrows(UnsupportedOperationException::class.java) {
            PortalWorkerContainment.installSeccompOnlyVerified(
                native = preExecEngine(),
                selfPid = 500,
                arch = Arch.AMD64,
                allowMmapExec = false,
                isSubstrateVm = { false },
            )
        }

        resetState()
        val noTsyncEngine = preExecEngine()
        noTsyncEngine.onSyscall = { nr, _, _, _, _, _, _ ->
            if (nr == Arch.AMD64.seccompSyscallNumber.toLong()) {
                LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        assertThrows(IllegalStateException::class.java) {
            PortalWorkerContainment.installSeccompOnlyVerified(
                native = noTsyncEngine,
                selfPid = 500,
                arch = Arch.AMD64,
            )
        }

        resetState()
        assertThrows(dev.mazewall.platform.engine.NativeSyscallException::class.java) {
            PortalWorkerContainment.installSeccompOnlyVerified(
                native = preExecEngine(tsyncResult = LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)),
                selfPid = 500,
                arch = Arch.AMD64,
            )
        }

        resetState()
        assertThrows(IllegalStateException::class.java) {
            PortalWorkerContainment.installSeccompOnlyVerified(
                native = preExecEngine(getDumpableResult = LinuxNative.SyscallResult.Success(1L)),
                selfPid = 500,
                arch = Arch.AMD64,
            )
        }
    }

    @Test
    fun `installSeccompOnlyOnDedicatedProcess rejects virtual threads, prior failures, and existing filters`() {
        var virtualThreadFailure: Throwable? = null
        val vt =
            Thread.ofVirtual().start {
                try {
                    PortalWorkerContainment.installSeccompOnlyOnDedicatedProcess()
                } catch (e: Throwable) {
                    virtualThreadFailure = e
                }
            }
        vt.join()
        assertTrue(
            virtualThreadFailure is IllegalStateException,
            "expected IllegalStateException on virtual thread, got $virtualThreadFailure",
        )

        resetState()
        val recordedFailure = IllegalStateException("prior install failed")
        ContainmentStateRegistry.processState =
            ContainerState(
                installationEvidence = InstallationEvidence(failure = recordedFailure),
            )
        val rethrown =
            assertThrows(IllegalStateException::class.java) {
                PortalWorkerContainment.installSeccompOnlyOnDedicatedProcess(logSeccompDenials = true)
            }
        assertEquals("prior install failed", rethrown.message)

        resetState()
        ContainmentStateRegistry.processState = ContainerState(filterDepth = 1)
        assertThrows(IllegalStateException::class.java) {
            PortalWorkerContainment.installSeccompOnlyOnDedicatedProcess()
        }
    }
}
