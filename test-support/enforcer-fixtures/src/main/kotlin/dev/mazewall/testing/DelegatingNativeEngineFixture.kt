package dev.mazewall.testing

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand

/**
 * Zero-reflection delegating [LinuxNative] fixture for Java and Kotlin tests that need
 * targeted hooks over the real native engine snapshot.
 */
object DelegatingNativeEngineFixture {
    private var installedReal: NativeEngine? = null
    private var baselineFdGenerations: Set<Long> = emptySet()

    @JvmStatic
    @Synchronized
    @OptIn(MazewallInternal::class)
    fun install(
        onBeforeClose: Runnable,
        onAfterClose: Runnable,
        onLandlockCreateRuleset: Runnable,
    ) {
        LinuxNative.resetToDefault()
        val real = LinuxNative.snapshot()
        installedReal = real
        baselineFdGenerations = FdEpoch.snapshotRealOwned().mapTo(HashSet()) { it.generation }
        val fileSystem =
            object : NativeFileSystem by real.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    onBeforeClose.run()
                    val result = real.fileSystem.close(fd)
                    onAfterClose.run()
                    return result
                }
            }
        val raw =
            object : RawSyscallOperations by real.raw {
                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = handleSyscall(nr) { real.raw.syscall(nr, a1, a2, a3, a4, a5, a6) }

                override fun syscall4(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = handleSyscall(nr) { real.raw.syscall4(nr, a1, a2, a3, a4) }

                private fun handleSyscall(
                    nr: Long,
                    delegate: () -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                        onLandlockCreateRuleset.run()
                    }
                    if (
                        nr == Arch.current(System.getProperty("os.arch")).seccompSyscallNumber.toLong() ||
                        nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR
                    ) {
                        return LinuxNative.SyscallResult.Success(0L)
                    }
                    return delegate()
                }
            }
        val process =
            object : NativeProcess by real.process {
                override fun prctl(command: PrctlCommand): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
            }
        val engine =
            object : NativeEngine by real {
                override val fileSystem: NativeFileSystem = fileSystem
                override val process: NativeProcess = process
                override val raw: RawSyscallOperations = raw
            }
        LinuxNative.setEngine(engine)
    }

    @JvmStatic
    fun installPlatformProvider(provider: PlatformProvider) {
        Platform.setProvider(provider)
    }

    /**
     * Reclaims real OS descriptors intentionally left open by tests that inject a fatal
     * `Error` during `close()` to verify fail-closed `Unknown` retirement (ADR-004).
     * Must only be called after the test's assertions and normal teardown have completed.
     */
    @JvmStatic
    @Synchronized
    @OptIn(MazewallInternal::class)
    fun cleanupFaultInjectedDescriptors() {
        val real = installedReal ?: return
        val leaked = FdEpoch.snapshotRealOwned().filter { it.generation !in baselineFdGenerations }
        for (entry in leaked) {
            if (!FdEpoch.retire(entry.fd, entry.generation)) continue
            val reclaimed = TestFileDescriptors.adopt(entry.fd, FileDescriptorRole.Generic)
            val _ = real.fileSystem.close(reclaimed)
            reclaimed.markClosed()
        }
    }

    @JvmStatic
    @Synchronized
    @OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
    fun resetAll() {
        installedReal = null
        baselineFdGenerations = emptySet()
        Platform.resetToDefault()
        LinuxNative.resetToDefault()
    }

    @JvmStatic
    fun linuxError(errno: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(errno, -1L)
}
