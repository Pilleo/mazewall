@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@NeedsFreshJvm
class TestProfilerBlindSpotKernelTest : BaseIntegrationTest() {
    @Test
    fun `detects file-backed mmap by default, exempts runtime mappings, and honors allowFileBackedMmap`() {
        runIsolated("mmapBlindSpotBody")
    }

    @Test
    fun `detects io_uring_setup by default and honors allowIoUring`() {
        runIsolated("ioUringBlindSpotBody")
    }

    @Test
    fun `assertIoBoundary and assertNonBlockingThreads have allowFileBackedMmap parity on monitored virtual and platform threads`() {
        runIsolated("mmapParityBody")
    }

    private fun runIsolated(methodName: String) {
        val args =
            if (System.getProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock") == "true") {
                listOf("-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true")
            } else {
                emptyList()
            }
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            IsolatedTestRunner::class.java.name,
            args,
            javaClass.name,
            methodName,
        )
    }

    fun mmapParityBody() {
        val tempFile = Files.createTempFile("mazewall-mmap-parity-", ".bin")
        try {
            Files.write(tempFile, ByteArray(4096) { 0x5A })
            FileChannel.open(tempFile, StandardOpenOption.READ).use { ch ->
                val mapOnce: () -> Unit = {
                    val buf = ch.map(FileChannel.MapMode.READ_ONLY, 0L, 4096L)
                    assertEquals(0x5A.toByte(), buf.get(0))
                }
                verifyIoBoundaryMmapParity(mapOnce)
                verifyNonBlockingVtMmapParity(mapOnce)
                verifyNonBlockingPlatformMmapParity(mapOnce)
            }
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(tempFile)
        }
    }

    private fun verifyIoBoundaryMmapParity(mapOnce: () -> Unit) {
        val ioDenied =
            IoBoundarySpec
                .builder()
                .scopeName("parity-io-denied")
                .orphanWindow(Duration.ZERO)
                .build()
        val ioErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(ioDenied) { mapOnce() }
            }
        assertTrue(ioErr.violations.any { it.rule == ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP }, ioErr.message)
        val ioAllowed =
            IoBoundarySpec
                .builder()
                .scopeName("parity-io-allowed")
                .diskPolicy(DiskPolicy.Unrestricted(allowFileBackedMmap = true))
                .orphanWindow(Duration.ZERO)
                .build()
        KernelHound.assertIoBoundary(ioAllowed) { mapOnce() }
    }

    private fun verifyNonBlockingVtMmapParity(mapOnce: () -> Unit) {
        val nbVtDenied =
            NonBlockingSpec
                .builder()
                .scopeName("parity-nb-vt-denied")
                .threadNamePattern(".*")
                .excludedThreadNamePattern("^$")
                .allowFileBackedMmap(false)
                .build()
        val nbVtErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertNonBlockingThreads(nbVtDenied) { runWrappedVirtual(mapOnce) }
            }
        assertTrue(nbVtErr.violations.any { it.rule == ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP }, nbVtErr.message)
        val nbVtAllowed =
            NonBlockingSpec
                .builder()
                .scopeName("parity-nb-vt-allowed")
                .threadNamePattern(".*")
                .excludedThreadNamePattern("^$")
                .allowFileBackedMmap(true)
                .build()
        KernelHound.assertNonBlockingThreads(nbVtAllowed) { runWrappedVirtual(mapOnce) }
    }

    private fun verifyNonBlockingPlatformMmapParity(mapOnce: () -> Unit) {
        val nbPlatDenied =
            NonBlockingSpec
                .builder()
                .scopeName("parity-nb-plat-denied")
                .threadNamePattern("mmap-parity-p")
                .excludedThreadNamePattern("^$")
                .includeUnboundMatchingThreads(true)
                .allowFileBackedMmap(false)
                .build()
        val nbPlatErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertNonBlockingThreads(nbPlatDenied) { runNamedPlatform(mapOnce) }
            }
        assertTrue(nbPlatErr.violations.any { it.rule == ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP }, nbPlatErr.message)
        val nbPlatAllowed =
            NonBlockingSpec
                .builder()
                .scopeName("parity-nb-plat-allowed")
                .threadNamePattern("mmap-parity-p")
                .excludedThreadNamePattern("^$")
                .includeUnboundMatchingThreads(true)
                .allowFileBackedMmap(true)
                .build()
        KernelHound.assertNonBlockingThreads(nbPlatAllowed) { runNamedPlatform(mapOnce) }
    }

    private fun runWrappedVirtual(task: () -> Unit) {
        val failure = AtomicReference<Throwable?>(null)
        val vt =
            Thread.ofVirtual().name("mmap-parity-vt").start(
                KernelHound.wrapRunnable {
                    try {
                        task()
                    } catch (t: Throwable) {
                        failure.set(t)
                    }
                },
            )
        vt.join(5_000L)
        failure.get()?.let { throw it }
    }

    private fun runNamedPlatform(task: () -> Unit) {
        val done = CountDownLatch(1)
        val failure = AtomicReference<Throwable?>(null)
        Thread.ofPlatform().name("mmap-parity-p").start {
            try {
                task()
            } catch (t: Throwable) {
                failure.set(t)
            } finally {
                done.countDown()
            }
        }
        assertTrue(done.await(5L, TimeUnit.SECONDS))
        failure.get()?.let { throw it }
    }

    fun mmapBlindSpotBody() {
        val tempFile = Files.createTempFile("mazewall-mmap-test-", ".bin")
        try {
            Files.write(tempFile, ByteArray(4096) { 0x42 })
            val defaultSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("mmap-default")
                    .orphanWindow(Duration.ZERO)
                    .build()
            val err =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(defaultSpec) {
                        FileChannel.open(tempFile, StandardOpenOption.READ).use { ch ->
                            ch.map(FileChannel.MapMode.READ_ONLY, 0L, 4096L)
                        }
                    }
                }
            assertTrue(
                err.violations.any { it.rule == ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP },
                "Expected UNOBSERVABLE_FILE_BACKED_MMAP, got: ${err.violations}",
            )
            val mmapViolation = err.violations.first { it.rule == ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP }
            assertTrue(mmapViolation.formatReport().contains("  Tooling: "))

            val allowedSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("mmap-allowed")
                    .diskPolicy(DiskPolicy.Unrestricted(allowFileBackedMmap = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            KernelHound.assertIoBoundary(allowedSpec) {
                FileChannel.open(tempFile, StandardOpenOption.READ).use { ch ->
                    val buf = ch.map(FileChannel.MapMode.READ_ONLY, 0L, 4096L)
                    assertEquals(0x42.toByte(), buf.get(0))
                }
            }

            // Executable file-backed mmap(PROT_READ|PROT_EXEC) outside java.home must NOT bypass UNOBSERVABLE_FILE_BACKED_MMAP
            val roAllowedDir = tempFile.parent
            val execMmapSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("mmap-exec-bypass-denied")
                    .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf(roAllowedDir.toRealPath().toString())))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val native = LinuxNative.snapshot()
            val mmapNr = Syscall.MMAP.numberFor(Arch.current()).toLong()
            val execErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(execMmapSpec) {
                        val openatNr = Syscall.OPENAT.numberFor(Arch.current()).toLong()
                        val fdInt =
                            dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                                val res =
                                    native.raw.syscall(
                                        openatNr,
                                        NativeArg.LongArg(NativeConstants.AT_FDCWD.toLong()),
                                        NativeArg.LongArg(arena.allocateFrom(tempFile.toString()).address()),
                                        NativeArg.LongArg(NativeConstants.O_RDONLY.toLong()),
                                        NativeArg.LongArg(0L),
                                    )
                                if (res is LinuxNative.SyscallResult.Success) res.value.toInt() else -1
                            }
                        if (fdInt >= 0) {
                            try {
                                native.raw.syscall(
                                    mmapNr,
                                    NativeArg.LongArg(0L),
                                    NativeArg.LongArg(4096L),
                                    NativeArg.LongArg((NativeConstants.PROT_READ or 0x4).toLong()),
                                    NativeArg.LongArg(2L),
                                    NativeArg.LongArg(fdInt.toLong()),
                                    NativeArg.LongArg(0L),
                                )
                            } finally {
                                native.raw.syscall(
                                    Syscall.CLOSE.numberFor(Arch.current()).toLong(),
                                    NativeArg.LongArg(fdInt.toLong()),
                                )
                            }
                        }
                    }
                }
            assertTrue(
                execErr.violations.any { it.rule == ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP },
                "Expected UNOBSERVABLE_FILE_BACKED_MMAP on PROT_READ|PROT_EXEC outside java.home, got: ${execErr.violations}",
            )
        } finally {
            Files.deleteIfExists(tempFile)
        }
    }

    fun ioUringBlindSpotBody() {
        val native = LinuxNative.snapshot()
        val ioUringSetupNr = Syscall.IO_URING_SETUP.numberFor(Arch.current()).toLong()
        val defaultSpec =
            IoBoundarySpec
                .builder()
                .scopeName("io-uring-default")
                .orphanWindow(Duration.ZERO)
                .build()
        if (isIoUringPreBlockedByOuterSeccomp(native, ioUringSetupNr)) {
            val res =
                KernelHound.assertIoBoundaryValue(defaultSpec) {
                    native.raw.syscall(ioUringSetupNr, NativeArg.LongArg(8L), NativeArg.NullArg)
                }
            assertTrue(
                res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EPERM,
                "Expected outer seccomp EPERM on io_uring_setup, got: $res",
            )
        } else {
            val err =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(defaultSpec) {
                        // Null params returns EFAULT cleanly without creating a ring FD; USER_NOTIF still fires on entry.
                        native.raw.syscall(ioUringSetupNr, NativeArg.LongArg(8L), NativeArg.NullArg)
                    }
                }
            assertTrue(
                err.violations.any { it.rule == ViolationRule.UNOBSERVABLE_IO_URING_BYPASS },
                "Expected UNOBSERVABLE_IO_URING_BYPASS, got: ${err.violations}",
            )

            val allowedSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("io-uring-allowed")
                    .allowIoUring(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            KernelHound.assertIoBoundary(allowedSpec) {
                native.raw.syscall(ioUringSetupNr, NativeArg.LongArg(8L), NativeArg.NullArg)
            }
        }
    }

    private fun isIoUringPreBlockedByOuterSeccomp(
        native: NativeEngine,
        ioUringSetupNr: Long,
    ): Boolean {
        val statusPath = Path.of("/proc/self/status")
        val inFilterMode =
            Files.isReadable(statusPath) &&
                Files.readString(statusPath).lineSequence().any {
                    it.startsWith("Seccomp:") && it.removePrefix("Seccomp:").trim() == "2"
                }
        val res = if (inFilterMode) native.raw.syscall(ioUringSetupNr, NativeArg.LongArg(8L), NativeArg.NullArg) else null
        return res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EPERM
    }
}
