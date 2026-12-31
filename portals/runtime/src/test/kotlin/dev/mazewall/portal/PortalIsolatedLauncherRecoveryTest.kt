package dev.mazewall.portal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.PortalIsolatedLauncherLock
import dev.mazewall.portal.internal.PortalIsolatedLauncherSocket
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalIsolatedLauncherRecoveryTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `lifetime lock excludes another service and is recoverable after owner exit`() {
        val uid = identity("unix:uid")
        val socket = directory.resolve("launcher.sock")
        PortalIsolatedLauncherLock.acquire(socket, uid).retireAfter {
            assertFailsWith<IllegalStateException> { PortalIsolatedLauncherLock.acquire(socket, uid) }
        }
        PortalIsolatedLauncherLock.acquire(socket, uid).retire()
    }

    @Test
    fun `reconciliation refuses a live trusted socket and removes only a trusted stale socket`() {
        val uid = identity("unix:uid")
        val gid = identity("unix:gid")
        val socket = directory.resolve("launcher.sock")
        val server = RealSocketManager.createUnixServer(socket.toString())
        Files.setPosixFilePermissions(socket, PosixFilePermissions.fromString("rw-rw----"))
        assertFailsWith<IllegalStateException> {
            PortalIsolatedLauncherSocket.reconcile(socket, uid, gid)
        }
        assertTrue(Files.exists(socket))
        RealSocketManager.close(server)
        PortalIsolatedLauncherSocket.reconcile(socket, uid, gid)
        assertFalse(Files.exists(socket))

        Files.writeString(socket, "not a socket")
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherSocket.reconcile(socket, uid, gid)
        }
        assertTrue(Files.exists(socket))
    }

    private fun identity(attribute: String): Long = (Files.getAttribute(Path.of("/proc/self"), attribute) as Number).toLong()
}
