package dev.mazewall.portal.spi

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.portal.PortalGrantRoot
import dev.mazewall.portal.PortalGrantRootId
import dev.mazewall.portal.PortalGrantRoots
import dev.mazewall.portal.ProcessBroker
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

class OpenGrantedReadHardeningTest {
    private fun assumeLinux() {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
    }

    @Test
    fun `rootDir replaced with a symlink after PortalGrantRoots creation is rejected`(
        @TempDir temp: Path,
    ) {
        assumeLinux()
        val rootDir = Files.createDirectory(temp.resolve("grant-root"))
        val decoyDir = Files.createDirectory(temp.resolve("decoy-root"))
        Files.writeString(decoyDir.resolve("secret.txt"), "decoy")
        val rootId = PortalGrantRootId("docs")
        val roots = PortalGrantRoots.of(PortalGrantRoot(rootId, rootDir))

        Files.delete(rootDir)
        Files.createSymbolicLink(rootDir, decoyDir)

        ProcessBroker(grantRoots = roots).use { broker ->
            assertThrows(Exception::class.java) {
                broker.openReadOnly(rootId, "secret.txt").use { }
            }
        }
    }

    @Test
    fun `rootDir replaced with a different directory after PortalGrantRoots creation is rejected`(
        @TempDir temp: Path,
    ) {
        assumeLinux()
        val rootDir = Files.createDirectory(temp.resolve("grant-root"))
        val replacementDir = Files.createDirectory(temp.resolve("replacement-root"))
        Files.writeString(replacementDir.resolve("secret.txt"), "swapped")
        val rootId = PortalGrantRootId("docs")
        val roots = PortalGrantRoots.of(PortalGrantRoot(rootId, rootDir))

        Files.delete(rootDir)
        Files.move(replacementDir, rootDir)

        ProcessBroker(grantRoots = roots).use { broker ->
            assertThrows(IllegalStateException::class.java) {
                broker.openReadOnly(rootId, "secret.txt").use { }
            }
        }
    }

    @Test
    fun `openat2 uses full resolve mask and root open passes O_NOFOLLOW`(
        @TempDir root: Path,
    ) {
        assumeLinux()
        Files.writeString(root.resolve("input.txt"), "hello")

        var capturedRootFlags: Int? = null
        var capturedResolve: Long? = null
        val delegate = LinuxNative.snapshot()
        val recordingEngine =
            object : NativeEngine by delegate {
                override val fileSystem: NativeFileSystem =
                    object : NativeFileSystem by delegate.fileSystem {
                        override fun open(
                            path: ManagedSegment,
                            flags: OpenFlags,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = open(path, flags, 0)

                        override fun open(
                            path: ManagedSegment,
                            flags: OpenFlags,
                            mode: Int,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            capturedRootFlags = flags.value
                            return delegate.fileSystem.open(path, flags, mode)
                        }

                        override fun openat2(
                            dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            path: ManagedSegment,
                            how: ManagedSegment,
                            size: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            capturedResolve = how.readLong(Layouts.OPEN_HOW_RESOLVE_OFFSET)
                            return delegate.fileSystem.openat2(dirfd, path, how, size)
                        }
                    }
            }

        openGrantedRead(root, "input.txt", provenance = null, engine = recordingEngine).use { }

        val rootFlags = checkNotNull(capturedRootFlags) { "expected root open() call" }
        assertTrue((rootFlags and NativeConstants.O_NOFOLLOW) != 0, "root open flags missing O_NOFOLLOW: 0x${rootFlags.toString(16)}")
        assertTrue((rootFlags and NativeConstants.O_DIRECTORY) != 0, "root open flags missing O_DIRECTORY: 0x${rootFlags.toString(16)}")
        assertTrue((rootFlags and NativeConstants.O_CLOEXEC) != 0, "root open flags missing O_CLOEXEC: 0x${rootFlags.toString(16)}")

        val expectedResolve =
            NativeConstants.RESOLVE_BENEATH or
                NativeConstants.RESOLVE_NO_SYMLINKS or
                NativeConstants.RESOLVE_NO_MAGICLINKS or
                NativeConstants.RESOLVE_NO_XDEV
        assertEquals(expectedResolve, capturedResolve)
    }

    @Test
    fun `requireRegularFile validates granted fd via engine fstat rather than procfs`(
        @TempDir root: Path,
    ) {
        assumeLinux()
        Files.writeString(root.resolve("input.txt"), "hello")

        var grantedFd = -1
        var fstatOnGrantedCount = 0
        val delegate = LinuxNative.snapshot()
        val fstatCountingEngine =
            object : NativeEngine by delegate {
                override val fileSystem: NativeFileSystem =
                    object : NativeFileSystem by delegate.fileSystem {
                        override fun openat2(
                            dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            path: ManagedSegment,
                            how: ManagedSegment,
                            size: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                            delegate.fileSystem.openat2(dirfd, path, how, size).also { res ->
                                if (res is LinuxNative.SyscallResult.Success) {
                                    grantedFd = res.value.toInt()
                                }
                            }

                        override fun fstat(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            statBuf: ManagedSegment,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            val result = delegate.fileSystem.fstat(fd, statBuf)
                            if (fd.value == grantedFd && result is LinuxNative.SyscallResult.Success) {
                                fstatOnGrantedCount++
                            }
                            return result
                        }
                    }
            }

        openGrantedRead(root, "input.txt", provenance = null, engine = fstatCountingEngine).use { }
        assertTrue(fstatOnGrantedCount >= 1, "expected requireRegularFile to invoke engine.fileSystem.fstat(grantedFd)")

        val spoofedFifoEngine =
            object : NativeEngine by delegate {
                override val fileSystem: NativeFileSystem =
                    object : NativeFileSystem by delegate.fileSystem {
                        override fun openat2(
                            dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            path: ManagedSegment,
                            how: ManagedSegment,
                            size: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                            delegate.fileSystem.openat2(dirfd, path, how, size).also { res ->
                                if (res is LinuxNative.SyscallResult.Success) {
                                    grantedFd = res.value.toInt()
                                }
                            }

                        override fun fstat(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            statBuf: ManagedSegment,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            val result = delegate.fileSystem.fstat(fd, statBuf)
                            if (fd.value == grantedFd && result is LinuxNative.SyscallResult.Success) {
                                statBuf.writeInt(Layouts.STAT_MODE_OFFSET, 0x1000 or 0b110_100_100) // S_IFIFO
                            }
                            return result
                        }
                    }
            }

        assertThrows(IllegalArgumentException::class.java) {
            openGrantedRead(root, "input.txt", provenance = null, engine = spoofedFifoEngine).use { }
        }
    }

    @Test
    fun `duplicateUntil reopens an independent struct file so lseek does not move host offset`(
        @TempDir root: Path,
    ) {
        assumeLinux()
        Files.writeString(root.resolve("payload.txt"), "0123456789")
        openGrantedRead(root, "payload.txt").use { hostGrant ->
            hostGrant.duplicateUntil(Deadline.afterMillis(5_000)) { false }.use { workerCopy ->
                workerCopy.borrow { dupFd ->
                    val moved =
                        LinuxNative.raw
                            .syscall(
                                Arch.current()[Syscall.LSEEK].toLong(),
                                NativeArg.IntArg(dupFd.value),
                                NativeArg.LongArg(7L),
                                NativeArg.LongArg(0L),
                            ).getOrThrow("lseek duplicated grant")
                    assertEquals(7L, moved)
                }
                val hostBuf = ByteArray(4)
                assertEquals(4, hostGrant.read(hostBuf))
                assertEquals("0123", hostBuf.decodeToString())
            }
        }
    }
}
