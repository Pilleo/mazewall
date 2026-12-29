@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.IoBoundarySpec
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.TestProfiler
import io.mazewall.profiler.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Duration

@NeedsFreshJvm
class TestProfilerBlindSpotKernelTest : BaseIntegrationTest() {
    @Test
    fun `detects file-backed mmap by default, exempts runtime mappings, and honors allowFileBackedMmap`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "mmapBlindSpotBody")
    }

    @Test
    fun `detects io_uring_setup by default and honors allowIoUring`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "ioUringBlindSpotBody")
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
                    TestProfiler.assertIoBoundary(defaultSpec) {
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
                    .allowFileBackedMmap(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            TestProfiler.assertIoBoundary(allowedSpec) {
                FileChannel.open(tempFile, StandardOpenOption.READ).use { ch ->
                    val buf = ch.map(FileChannel.MapMode.READ_ONLY, 0L, 4096L)
                    assertEquals(0x42.toByte(), buf.get(0))
                }
            }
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
                TestProfiler.assertIoBoundaryValue(defaultSpec) {
                    native.raw.syscall(ioUringSetupNr, NativeArg.LongArg(8L), NativeArg.NullArg)
                }
            assertTrue(
                res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EPERM,
                "Expected outer seccomp EPERM on io_uring_setup, got: $res",
            )
        } else {
            val err =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(defaultSpec) {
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
            TestProfiler.assertIoBoundary(allowedSpec) {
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
