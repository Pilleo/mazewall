package dev.mazewall.portal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.portal.internal.LocalPortalCgroupController
import dev.mazewall.portal.internal.PortalCgroupHandle
import dev.mazewall.portal.internal.PortalIsolatedLauncherInstallation
import dev.mazewall.portal.internal.PortalIsolatedLauncherLock
import dev.mazewall.portal.internal.PortalIsolatedLauncherSocket
import dev.mazewall.portal.internal.attachRequired
import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.IOException
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.channels.ServerSocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalIsolatedLauncherAndCgroupUnitTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `readRegistry validates path ownership and permissions`() {
        val uid = PosixPathTrust.currentUid()
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.readRegistry(Path.of("relative/path"), uid)
        }
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.readRegistry(tempDir.resolve("a/../b"), uid)
        }
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.readRegistry(tempDir, uid)
        }

        val target = tempDir.resolve("target")
        Files.writeString(target, "x")
        val link = tempDir.resolve("link")
        Files.createSymbolicLink(link, target)
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.readRegistry(link, uid)
        }

        val regFile = tempDir.resolve("registry")
        Files.writeString(regFile, "invalid")
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.readRegistry(regFile, uid + 1)
        }

        Files.setPosixFilePermissions(regFile, PosixFilePermissions.fromString("rw-rw----"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.readRegistry(regFile, uid)
        }

        Files.setPosixFilePermissions(regFile, PosixFilePermissions.fromString("rw----r-x"))
        if (uid != 0L) {
            assertFailsWith<IllegalArgumentException> {
                PortalIsolatedLauncherInstallation.load(regFile)
            }
        }
    }

    @Test
    fun `PortalIsolatedLauncherLock enforces exclusive ownership and permission checks`() {
        val uid = PosixPathTrust.currentUid()
        val socketPath = tempDir.resolve("launcher.sock")

        PortalIsolatedLauncherLock.acquire(socketPath, uid).retireAfter {
            assertFailsWith<IllegalStateException> {
                PortalIsolatedLauncherLock.acquire(socketPath, uid)
            }
        }
        // After close, lock can be re-acquired.
        PortalIsolatedLauncherLock.acquire(socketPath, uid).retire()

        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherLock.acquire(socketPath, uid + 1)
        }
        val lockFile = tempDir.resolve("launcher.sock.lock")
        Files.setPosixFilePermissions(lockFile, PosixFilePermissions.fromString("rw-rw----"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherLock.acquire(socketPath, uid)
        }
    }

    @Test
    fun `PortalIsolatedLauncherSocket reconcile handles absent symlink regular live wrong-mode and stale socket`() {
        val dir = Files.createTempDirectory("mw-sock-")
        val uid = PosixPathTrust.currentUid()
        val gid = PosixPathTrust.currentGid()
        try {
            val absent = dir.resolve("absent.sock")
            PortalIsolatedLauncherSocket.reconcile(absent, uid, gid)

            val regular = dir.resolve("reg.sock")
            Files.writeString(regular, "x")
            assertFailsWith<IllegalArgumentException> {
                PortalIsolatedLauncherSocket.reconcile(regular, uid, gid)
            }

            val link = dir.resolve("link.sock")
            Files.createSymbolicLink(link, regular)
            assertFailsWith<IllegalArgumentException> {
                PortalIsolatedLauncherSocket.reconcile(link, uid, gid)
            }

            val liveSocket = dir.resolve("live.sock")
            ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
                server.bind(UnixDomainSocketAddress.of(liveSocket))
                Files.setPosixFilePermissions(liveSocket, PosixFilePermissions.fromString("rw-rw----"))
                assertFailsWith<IllegalStateException> {
                    PortalIsolatedLauncherSocket.reconcile(liveSocket, uid, gid)
                }
            }
            // Now closed -> stale socket with mode 0660 is removed cleanly.
            assertTrue(Files.exists(liveSocket))
            PortalIsolatedLauncherSocket.reconcile(liveSocket, uid, gid)
            assertFalse(Files.exists(liveSocket))

            val wrongMode = dir.resolve("mode.sock")
            ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
                server.bind(UnixDomainSocketAddress.of(wrongMode))
                Files.setPosixFilePermissions(wrongMode, PosixFilePermissions.fromString("rw-------"))
            }
            assertFailsWith<IllegalArgumentException> {
                PortalIsolatedLauncherSocket.reconcile(wrongMode, uid, gid)
            }
        } finally {
            Files.walk(dir).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
        }
    }

    @Test
    fun `LocalPortalCgroupController createConfiguredDirectory rolls back and wraps IOException`() {
        val dir = tempDir.resolve("cg-rollback")
        val controller = LocalPortalCgroupController()

        assertFailsWith<PortalCgroupUnavailableException> {
            controller.createConfiguredDirectory(dir) {
                throw IOException("boom")
            }
        }
        assertFalse(Files.exists(dir), "rollback must remove created directory")

        val failingController = LocalPortalCgroupController(createGroupDirectory = { throw IOException("no permission") })
        assertFailsWith<PortalCgroupUnavailableException> {
            failingController.createConfiguredDirectory(tempDir.resolve("cg-fail")) {}
        }
    }

    @ParameterizedTest(name = "verifyTaskCount rejects invalid pids.current ({0})")
    @ValueSource(strings = ["missing", "not-a-number", "0", "5"])
    fun `LocalPortalCgroupController verifyTaskCount rejects invalid or over-limit counts`(raw: String) {
        val dir = tempDir.resolve("cg-tasks-$raw")
        Files.createDirectories(dir)
        if (raw != "missing") {
            Files.writeString(dir.resolve("pids.current"), "$raw\n")
        }
        val controller = LocalPortalCgroupController()
        assertFailsWith<PortalCgroupUnavailableException> {
            controller.verifyTaskCount(PortalCgroupHandle(dir), maxTasks = 3)
        }
    }

    @Test
    fun `LocalPortalCgroupController verifyTaskCount release sample and attachRequired`() {
        val dir = tempDir.resolve("cg-ok")
        Files.createDirectories(dir)
        Files.writeString(dir.resolve("pids.current"), "2\n")
        Files.writeString(dir.resolve("memory.current"), "1024\n")
        Files.writeString(dir.resolve("memory.events"), "low 0\nhigh 3\nmalformed\n")
        Files.writeString(dir.resolve("cpu.stat"), "usage_usec 4200\nuser_usec 100\n")

        val controller = LocalPortalCgroupController()
        val handle = PortalCgroupHandle(dir)
        controller.verifyTaskCount(handle, maxTasks = 3)

        val usage = controller.sample(handle)
        assertEquals(1024L, usage.memoryCurrentBytes)
        assertEquals(4200L, usage.cpuUsageMicros)
        assertEquals(0L, usage.memoryEvents["low"])
        assertEquals(3L, usage.memoryEvents["high"])

        // Sample gracefully handles absent files.
        val emptyDir = tempDir.resolve("cg-empty")
        Files.createDirectories(emptyDir)
        val emptyUsage = controller.sample(PortalCgroupHandle(emptyDir))
        assertNull(emptyUsage.memoryCurrentBytes)
        assertNull(emptyUsage.cpuUsageMicros)
        assertTrue(emptyUsage.memoryEvents.isEmpty())

        // Non-empty release fails closed.
        assertFailsWith<PortalCgroupUnavailableException> { controller.release(handle) }
        // Empty release deletes directory.
        controller.release(PortalCgroupHandle(emptyDir))
        assertFalse(Files.exists(emptyDir))

        // attachRequired returns null for null root and rejects non-cgroup2 root when required.
        val profile = PortalWorkerProfile(maxTasks = 4)
        assertNull(controller.attachRequired(null, 123L, profile))
        assertFailsWith<PortalCgroupUnavailableException> {
            controller.attachRequired(tempDir, 123L, profile)
        }
    }
}
