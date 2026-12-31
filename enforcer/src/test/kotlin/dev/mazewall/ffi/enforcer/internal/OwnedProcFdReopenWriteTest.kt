package dev.mazewall.ffi.enforcer.internal

import dev.mazewall.enforcer.internal.execution.LiveTaskAuthorizer
import dev.mazewall.enforcer.internal.supervisor.ParsedLiveOpen
import dev.mazewall.enforcer.internal.supervisor.SupervisorDescriptorResult
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.LiveBinding
import dev.mazewall.platform.engine.LiveMatchArguments
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest

internal class OwnedProcFdReopenWriteTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `openWrite creates regular file under root clears O_NONBLOCK and rejects invalid suffix or flags`() {
        val native = LinuxNative.snapshot()
        val rootDir = Files.createDirectory(directory.resolve("write-root"))
        val outsideFile = Files.writeString(directory.resolve("outside.txt"), "secret")
        Files.createSymbolicLink(rootDir.resolve("escape.txt"), outsideFile)

        val opener = OwnedProcFdReopen(native) { path -> Files.readAttributes(path, BasicFileAttributes::class.java) }
        val observations = HelperSecurityObservation()
        val rootFd = NativeArena.ofConfined().use { arena ->
            when (
                val res = native.fileSystem.open(
                    arena.allocateFrom(rootDir.toString()),
                    OpenFlags(NativeConstants.O_PATH or NativeConstants.O_DIRECTORY or NativeConstants.O_CLOEXEC),
                    0,
                )
            ) {
                is LinuxNative.SyscallResult.Success ->
                    res.getFdOrThrow("open write root", FileDescriptorRole.OPath)
                is LinuxNative.SyscallResult.Error ->
                    throw AssertionError("Failed to open write root: errno=${res.errno}")
            }
        }
        try {
            val createFlags = NativeConstants.O_WRONLY or NativeConstants.O_CREAT or NativeConstants.O_TRUNC or NativeConstants.O_CLOEXEC
            val opened = opener.openWrite(rootFd, "created.txt", createFlags, 0x1A4)
            assertTrue(opened is SupervisorDescriptorResult.Opened, "Expected Opened, got $opened")
            val owned = (opened as SupervisorDescriptorResult.Opened).descriptor
            try {
                val fl = native.raw.fcntl(owned.handle, NativeConstants.F_GETFL, 0L)
                assertTrue(fl is LinuxNative.SyscallResult.Success)
                assertEquals(0L, (fl as LinuxNative.SyscallResult.Success).value and NativeConstants.O_NONBLOCK)
                assertTrue(observations.observeWritable(owned.handle, native).isNotEmpty())
                assertThrows(IllegalArgumentException::class.java) {
                    observations.observeReadable(owned.handle, native)
                }
            } finally {
                owned.retire()
            }
            assertTrue(Files.exists(rootDir.resolve("created.txt")))

            val rdwrFlags = NativeConstants.O_RDWR or NativeConstants.O_CREAT or NativeConstants.O_CLOEXEC
            val rdwrOpened = opener.openWrite(rootFd, "rdwr.txt", rdwrFlags, 0x1A4)
            assertTrue(rdwrOpened is SupervisorDescriptorResult.Opened, "Expected Opened for O_RDWR, got $rdwrOpened")
            val rdwrOwned = (rdwrOpened as SupervisorDescriptorResult.Opened).descriptor
            try {
                assertTrue(observations.observeWritable(rdwrOwned.handle, native).isNotEmpty())
                assertThrows(IllegalArgumentException::class.java) {
                    observations.observeReadable(rdwrOwned.handle, native)
                }
            } finally {
                rdwrOwned.retire()
            }

            val symlinkResult = opener.openWrite(rootFd, "escape.txt", NativeConstants.O_WRONLY or NativeConstants.O_CLOEXEC, 0)
            assertTrue(symlinkResult is SupervisorDescriptorResult.Denied, "Expected Denied for symlink escape, got $symlinkResult")

            assertThrows(IllegalArgumentException::class.java) {
                opener.openWrite(rootFd, "../outside.txt", createFlags, 0x1A4)
            }
            assertThrows(IllegalArgumentException::class.java) {
                opener.openWrite(rootFd, "bad.txt", NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC, 0)
            }
        } finally {
            native.fileSystem.close(rootFd)
        }
    }

    @Test
    fun `LiveWriteOpenPolicy allows O_DSYNC and rejects O_DIRECTORY while LiveTaskAuthorizer builds PathDigest`() {
        val arch = Arch.current()
        assertTrue(LiveWriteOpenPolicy.allowedOptionalWriteFlags(arch) and NativeConstants.O_CREAT != 0)
        assertTrue(LiveWriteOpenPolicy.isAllowedWriteOpenFlags(NativeConstants.O_WRONLY or 0x1000, arch))
        assertTrue(LiveWriteOpenPolicy.isAllowedWriteOpenFlags(NativeConstants.O_WRONLY or 0x101000, arch))
        assertFalse(LiveWriteOpenPolicy.isAllowedWriteOpenFlags(NativeConstants.O_WRONLY or NativeConstants.O_PATH, arch))
        assertFalse(LiveWriteOpenPolicy.isAllowedWriteOpenFlags(NativeConstants.O_WRONLY or NativeConstants.openFlagsFor(arch).tmpfile, arch))
        assertFalse(LiveWriteOpenPolicy.isAllowedWriteOpenFlags(NativeConstants.O_WRONLY or NativeConstants.openFlagsFor(arch).directory, arch))
        val tidOne =
            dev.mazewall.platform.lifecycle
                .Tid(1)
        assertEquals(null, LiveTaskAuthorizer.readTraceePath(LinuxNative.snapshot(), tidOne, 0L))
        assertEquals(0L, LiveWriteOpenPolicy.effectiveOpenMode(NativeConstants.O_RDONLY, 0x1B6L, arch))
        assertEquals(0x1B6L, LiveWriteOpenPolicy.effectiveOpenMode(NativeConstants.O_WRONLY or NativeConstants.O_CREAT, 0x1B6L, arch))

        val path = "/tmp/example/out.txt"
        val expectedDigest = MessageDigest.getInstance("SHA-256").digest(path.toByteArray(Charsets.UTF_8))
        val route = ParsedLiveOpen(Syscall.OPENAT, 0x2000L, NativeConstants.O_WRONLY or NativeConstants.O_CREAT, 0x1A4)
        for (binding in listOf(LiveBinding.FisOpen0, LiveBinding.FosOpen0, LiveBinding.RafOpen0)) {
            val matchArgs = LiveTaskAuthorizer.matchArgumentsFor(binding, route, path) as LiveMatchArguments.PathDigest
            assertEquals(binding, matchArgs.binding)
            matchArgs.encodeDigest { _, _, _, flagsBits, modeBits, pathSha256 ->
                assertArrayEquals(expectedDigest, pathSha256)
                assertEquals(route.openFlags, flagsBits)
                assertEquals(route.openMode, modeBits)
            }
        }
    }
}
