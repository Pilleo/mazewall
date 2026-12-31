package dev.mazewall.portal

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.portal.internal.PortalScratchDirectory
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class PortalScratchDirectoryNoExecTest {
    @Test
    fun `allows scratch directory when requireNoExecMount is true and fstatvfs reports ST_NOEXEC`(
        @TempDir tempDir: Path,
    ) {
        val parent = privateParent(tempDir)
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-noexec-ok-", "portal.sock")
        val observedOpenFlags = AtomicInteger(-1)
        val fstatvfsCalled = AtomicBoolean(false)
        val closedFd = AtomicBoolean(false)
        val engine =
            MockNativeEngine().apply {
                fileSystem.onOpen = { _, flags, _ ->
                    observedOpenFlags.set(flags.value)
                    LinuxNative.SyscallResult.Success(42L)
                }
                fileSystem.onFstatvfs = { fd, buf ->
                    assertEquals(42, fd.value)
                    fstatvfsCalled.set(true)
                    buf.writeLong(Layouts.STATVFS_FLAG_OFFSET, NativeConstants.ST_NOEXEC or NativeConstants.ST_NODEV)
                    LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onClose = { fd ->
                    assertEquals(42, fd.value)
                    closedFd.set(true)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        var created: Path? = null
        try {
            created =
                PortalScratchDirectory.create(
                    policy = PortalScratchPolicy.EphemeralDir(parentDirectory = parent),
                    endpoint = endpoint,
                    requireNoExecMount = true,
                    native = engine,
                    onCreated = {},
                )
            assertTrue(Files.isDirectory(created))
            assertTrue(fstatvfsCalled.get(), "expected fstatvfs(3) to be called")
            assertTrue(closedFd.get(), "expected TOCTOU-free dir FD to be closed")
            val expectedFlags =
                NativeConstants.O_RDONLY or
                    NativeConstants.O_DIRECTORY or
                    NativeConstants.O_NOFOLLOW or
                    NativeConstants.O_CLOEXEC
            assertEquals(expectedFlags, observedOpenFlags.get())
        } finally {
            created?.let(PortalScratchDirectory::deleteNoFollow)
            endpoint.retire()
        }
    }

    @Test
    fun `fails closed and cleans up scratch dir when ST_NOEXEC bit is absent`(
        @TempDir tempDir: Path,
    ) {
        val parent = privateParent(tempDir)
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-noexec-deny-", "portal.sock")
        val closedFd = AtomicBoolean(false)
        val engine =
            MockNativeEngine().apply {
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(43L) }
                fileSystem.onFstatvfs = { _, buf ->
                    buf.writeLong(Layouts.STATVFS_FLAG_OFFSET, NativeConstants.ST_NODEV)
                    LinuxNative.SyscallResult.Success(0L)
                }
                fileSystem.onClose = {
                    closedFd.set(true)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        try {
            val failure =
                assertThrows(PortalIsolationException::class.java) {
                    PortalScratchDirectory.create(
                        policy = PortalScratchPolicy.EphemeralDir(parentDirectory = parent),
                        endpoint = endpoint,
                        requireNoExecMount = true,
                        native = engine,
                        onCreated = { error("onCreated must not run when ST_NOEXEC fails") },
                    )
                }
            val msg = failure.message.orEmpty()
            assertTrue("ST_NOEXEC" in msg && "noexec" in msg, msg)
            assertTrue("LANDLOCK_ACCESS_FS_EXECUTE" in msg, msg)
            assertTrue("PortalScratchPolicy.Disabled" in msg, msg)
            assertTrue("PortalNativeImageSpec" in msg, msg)
            assertTrue(closedFd.get(), "expected opened dir FD to be closed on rejection")
            assertTrue(Files.list(parent).use { it.toList().isEmpty() }, "expected scratch dir cleanup on rejection")
        } finally {
            endpoint.retire()
        }
    }

    @Test
    fun `fails closed and cleans up scratch dir when fstatvfs returns an error`(
        @TempDir tempDir: Path,
    ) {
        val parent = privateParent(tempDir)
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-noexec-err-", "portal.sock")
        val closedFd = AtomicBoolean(false)
        val engine =
            MockNativeEngine().apply {
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(44L) }
                fileSystem.onFstatvfs = { _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L) }
                fileSystem.onClose = {
                    closedFd.set(true)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        try {
            val failure =
                assertThrows(PortalIsolationException::class.java) {
                    PortalScratchDirectory.create(
                        policy = PortalScratchPolicy.EphemeralDir(parentDirectory = parent),
                        endpoint = endpoint,
                        requireNoExecMount = true,
                        native = engine,
                        onCreated = { error("onCreated must not run when fstatvfs errors") },
                    )
                }
            assertTrue(failure.message.orEmpty().contains("fstatvfs(3) failed"), failure.message)
            assertTrue(closedFd.get(), "expected opened dir FD to be closed after fstatvfs error")
            assertTrue(Files.list(parent).use { it.toList().isEmpty() }, "expected scratch dir cleanup on fstatvfs error")
        } finally {
            endpoint.retire()
        }
    }

    @Test
    fun `fails closed and cleans up scratch dir when open returns an error`(
        @TempDir tempDir: Path,
    ) {
        val parent = privateParent(tempDir)
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-noexec-open-", "portal.sock")
        val engine =
            MockNativeEngine().apply {
                fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L) }
            }
        try {
            val failure =
                assertThrows(PortalIsolationException::class.java) {
                    PortalScratchDirectory.create(
                        policy = PortalScratchPolicy.EphemeralDir(parentDirectory = parent),
                        endpoint = endpoint,
                        requireNoExecMount = true,
                        native = engine,
                        onCreated = { error("onCreated must not run when open errors") },
                    )
                }
            assertTrue(failure.message.orEmpty().contains("open(O_RDONLY|O_DIRECTORY|O_NOFOLLOW) failed"), failure.message)
            assertTrue(Files.list(parent).use { it.toList().isEmpty() }, "expected scratch dir cleanup on open error")
        } finally {
            endpoint.retire()
        }
    }

    @Test
    fun `skips fstatvfs check when requireNoExecMount is false`(
        @TempDir tempDir: Path,
    ) {
        val parent = privateParent(tempDir)
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-noexec-skip-", "portal.sock")
        val fstatvfsCalled = AtomicBoolean(false)
        val engine =
            MockNativeEngine().apply {
                fileSystem.onFstatvfs = { _, _ ->
                    fstatvfsCalled.set(true)
                    LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
                }
            }
        var created: Path? = null
        try {
            created =
                PortalScratchDirectory.create(
                    policy = PortalScratchPolicy.EphemeralDir(parentDirectory = parent),
                    endpoint = endpoint,
                    requireNoExecMount = false,
                    native = engine,
                    onCreated = {},
                )
            assertFalse(fstatvfsCalled.get(), "fstatvfs must not run when Path B nativeLibrary is inactive")
            assertTrue(Files.isDirectory(created))
        } finally {
            created?.let(PortalScratchDirectory::deleteNoFollow)
            endpoint.retire()
        }
    }

    private fun privateParent(tempDir: Path): Path =
        Files.createDirectory(
            tempDir.resolve("scratch-parent"),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
        )
}
