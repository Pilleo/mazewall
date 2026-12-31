package dev.mazewall.portal

import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.PortalIsolatedCredentialPool
import dev.mazewall.portal.internal.PortalIsolatedLauncherBackend
import dev.mazewall.portal.internal.PortalIsolatedLauncherLock
import dev.mazewall.portal.internal.PortalIsolatedLauncherRegistry
import dev.mazewall.portal.internal.PortalIsolatedLauncherService
import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalIsolatedLauncherServiceShutdownTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `clean close retires server socket and lock`() {
        val ownerUid = PosixPathTrust.currentUid()
        val socketPath = tempDir.resolve("launcher.sock")
        val lock = PortalIsolatedLauncherLock.acquire(socketPath, ownerUid)
        val server = RealSocketManager.createUnixServer(socketPath.toString())
        val service =
            PortalIsolatedLauncherService(
                registry = testRegistry(socketPath),
                server = server,
                credentialPool = PortalIsolatedCredentialPool(61_300, 71_300, 1) { _, _ -> true },
                backend = PortalIsolatedLauncherBackend { _, _, _, _, _ -> error("unused") },
                serviceLock = lock,
                shutdownTimeoutMillis = 200L,
                shutdownNowTimeoutMillis = 100L,
            )

        service.retire()

        assertFalse(server.isLiveForIo(), "server FD should be closed on clean shutdown")
        assertFalse(Files.exists(socketPath), "socket path should be unlinked on clean shutdown")
        PortalIsolatedLauncherLock.acquire(socketPath, ownerUid).retire()
    }

    @Test
    fun `close while accept loop is still active keeps server open and lock held`() {
        val ownerUid = PosixPathTrust.currentUid()
        val socketPath = tempDir.resolve("launcher-busy.sock")
        val lock = PortalIsolatedLauncherLock.acquire(socketPath, ownerUid)
        val server = RealSocketManager.createUnixServer(socketPath.toString())
        val service =
            PortalIsolatedLauncherService(
                registry = testRegistry(socketPath),
                server = server,
                credentialPool = PortalIsolatedCredentialPool(61_300, 71_300, 1) { _, _ -> true },
                backend = PortalIsolatedLauncherBackend { _, _, _, _, _ -> error("unused") },
                serviceLock = lock,
                shutdownTimeoutMillis = 50L,
                shutdownNowTimeoutMillis = 50L,
            )
        val release = CountDownLatch(1)
        val dummyThread =
            Thread.ofPlatform().start {
                try {
                    release.await(5, TimeUnit.SECONDS)
                } catch (_: InterruptedException) {
                    // Expected on shutdown attempt.
                }
            }
        service.markLoopStartedForTest(dummyThread)

        try {
            assertFailsWith<IllegalStateException> { service.retire() }
            assertTrue(server.isLiveForIo(), "server FD must remain open while accept loop has not exited")
            assertTrue(Files.exists(socketPath), "socket path must not be deleted while accept loop is active")
            assertFailsWith<IllegalStateException> {
                PortalIsolatedLauncherLock.acquire(socketPath, ownerUid)
            }
        } finally {
            release.countDown()
            dummyThread.join(1_000L)
            service.markLoopExitedForTest()
            service.retire()
        }
    }

    private fun testRegistry(socketPath: Path): PortalIsolatedLauncherRegistry {
        val digest = "d".repeat(64)
        val text =
            """
            format=1
            socket=$socketPath
            brokerUid=1000
            brokerGid=1000
            workerUidStart=61300
            workerGidStart=71300
            credentialCount=1
            java=/opt/jdk-25/bin/java
            unshare=/usr/bin/unshare
            setpriv=/usr/bin/setpriv
            cgroupRoot=/sys/fs/cgroup/mazewall-portal

            entry=portal-compute|$digest|digest
            classpath=/opt/mazewall/runtime.jar
            workerBundle=/opt/mazewall/digest-worker.zip
            maxHeapBytes=67108864
            memoryMaxBytes=none
            cpuQuotaMicros=none
            cpuPeriodMicros=none
            maxTasks=none
            maxOpenFiles=none
            startupTimeoutMs=5000

            """.trimIndent()
        return PortalIsolatedLauncherRegistry.decode(text.toByteArray())
    }
}
