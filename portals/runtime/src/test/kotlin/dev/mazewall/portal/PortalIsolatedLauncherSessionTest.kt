package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.PortalIsolatedCredentialPool
import dev.mazewall.portal.internal.PortalIsolatedLaunchRequest
import dev.mazewall.portal.internal.PortalIsolatedLauncherBackend
import dev.mazewall.portal.internal.PortalIsolatedLauncherClient
import dev.mazewall.portal.internal.PortalIsolatedLauncherEndpoint
import dev.mazewall.portal.internal.PortalIsolatedLauncherRegistry
import dev.mazewall.portal.internal.PortalIsolatedLauncherSession
import dev.mazewall.portal.internal.PortalIsolatedPreparedWorker
import dev.mazewall.portal.internal.PortalIsolatedWorkerCredentials
import dev.mazewall.portal.internal.isolatedLaunchContract
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalIsolatedLauncherSessionTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `authenticated broker receives one worker channel and disconnect retires before credential release`() {
        val uid = currentIdentity("unix:uid")
        val gid = currentIdentity("unix:gid")
        val registry = registry(uid, gid)
        val pool = PortalIsolatedCredentialPool(61_297, 71_297, 1) { _, _ -> true }
        val retired = AtomicBoolean()
        val selected = AtomicReference<PortalIsolatedWorkerCredentials>()
        val workerPeer = AtomicReference<PortalChannel>()
        val backend =
            PortalIsolatedLauncherBackend { _, request, credentials, launchId, _ ->
                selected.set(credentials)
                NativeArena.ofConfined().use { arena ->
                    val pair = arena.allocate(2L * Int.SIZE_BYTES)
                    val result = LinuxNative.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, pair)
                    result.getOrThrow("isolated session socketpair")
                    val delivered = result.getFdOrThrow("isolated delivered worker socket", FileDescriptorRole.UnixSocket)
                    val peer = result.getFdOrThrow("isolated worker peer", FileDescriptorRole.UnixSocket)
                    workerPeer.set(PortalChannel(peer))
                    PortalIsolatedPreparedWorker(
                        launchId = launchId,
                        brokerVisiblePid = ProcessHandle.current().pid(),
                        workerPid = 1,
                        generation = request.generation,
                        workerSocket = delivered,
                        retireAction = { retired.set(true) },
                    ).also {
                        assertEquals(request(registry).digest(), request.digest())
                        assertTrue(request.copy(startupTimeoutMs = request.startupTimeoutMs + 1).digest() != request.digest())
                    }
                }
            }
        val server = RealSocketManager.createUnixServer(registry.socketPath.toString())
        val failure = AtomicReference<Throwable>()
        val service =
            Thread.ofPlatform().start {
                try {
                    PortalIsolatedLauncherSession(registry, pool, backend).serve(RealSocketManager.accept(server))
                } catch (problem: Throwable) {
                    failure.set(problem)
                }
            }

        val request = request(registry)
        PortalIsolatedLauncherClient
            .acquire(PortalIsolatedLauncherEndpoint(registry.socketPath, uid, gid), request)
            .retireAfter { acquired ->
                assertEquals(1, acquired.receipt.workerPid)
                acquired.workerChannel().retireAfter { channel ->
                    val frame = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(1, 2, 3), 0)
                    channel.send(frame)
                    assertEquals(frame, workerPeer.get().receive(5_000).first)
                }
                assertFalse(retired.get())
            }

        service.join(5_000)
        assertFalse(service.isAlive)
        failure.get()?.let { throw AssertionError("isolated launcher session failed", it) }
        assertTrue(retired.get())
        assertEquals(PortalIsolatedWorkerCredentials(61_297, 71_297), selected.get())
        assertEquals(selected.get(), pool.acquire().retireAfter { it.credentials })
        workerPeer.get().retire()
        RealSocketManager.close(server)
    }

    @Test
    fun `wrong broker kernel identity rejects before launch and releases the credential`() {
        val uid = currentIdentity("unix:uid")
        val gid = currentIdentity("unix:gid")
        val registry = registry(uid + 1, gid)
        val pool = PortalIsolatedCredentialPool(61_297, 71_297, 1) { _, _ -> true }
        val invoked = AtomicBoolean()
        val backend =
            PortalIsolatedLauncherBackend { _, _, _, _, _ ->
                invoked.set(true)
                error("unauthorized broker reached backend")
            }
        val server = RealSocketManager.createUnixServer(registry.socketPath.toString())
        val service = Thread.ofPlatform().start {
            assertFails {
                PortalIsolatedLauncherSession(registry, pool, backend).serve(RealSocketManager.accept(server))
            }
        }
        val endpoint = PortalIsolatedLauncherEndpoint(registry.socketPath, uid, gid)
        assertFails { PortalIsolatedLauncherClient.acquire(endpoint, request(registry)) }
        service.join(5_000)
        assertFalse(service.isAlive)
        assertFalse(invoked.get())
        assertEquals(PortalIsolatedWorkerCredentials(61_297, 71_297), pool.acquire().retireAfter { it.credentials })
        RealSocketManager.close(server)
    }

    @Test
    fun `broker cannot widen the operator registered startup deadline`() {
        val uid = currentIdentity("unix:uid")
        val gid = currentIdentity("unix:gid")
        val registry = registry(uid, gid)
        val pool = PortalIsolatedCredentialPool(61_297, 71_297, 1) { _, _ -> true }
        val invoked = AtomicBoolean()
        val backend =
            PortalIsolatedLauncherBackend { _, _, _, _, _ ->
                invoked.set(true)
                error("oversized timeout reached backend")
            }
        val server = RealSocketManager.createUnixServer(registry.socketPath.toString())
        val service = Thread.ofPlatform().start {
            assertFails {
                PortalIsolatedLauncherSession(registry, pool, backend).serve(RealSocketManager.accept(server))
            }
        }

        val oversized = request(registry).copy(startupTimeoutMs = 30_001)
        assertFails {
            PortalIsolatedLauncherClient.acquire(
                PortalIsolatedLauncherEndpoint(registry.socketPath, uid, gid),
                oversized,
            )
        }

        service.join(5_000)
        assertFalse(service.isAlive)
        assertFalse(invoked.get())
        RealSocketManager.close(server)
    }

    @Test
    fun `backend prepare failure still releases acquired credential lease`() {
        val uid = currentIdentity("unix:uid")
        val gid = currentIdentity("unix:gid")
        val registry = registry(uid, gid)
        val pool = PortalIsolatedCredentialPool(61_297, 71_297, 1) { _, _ -> true }
        val backend =
            PortalIsolatedLauncherBackend { _, _, _, _, _ ->
                error("backend launch boom")
            }
        val server = RealSocketManager.createUnixServer(registry.socketPath.toString())
        val service = Thread.ofPlatform().start {
            assertFails {
                PortalIsolatedLauncherSession(registry, pool, backend).serve(RealSocketManager.accept(server))
            }
        }
        assertFails {
            PortalIsolatedLauncherClient.acquire(PortalIsolatedLauncherEndpoint(registry.socketPath, uid, gid), request(registry))
        }
        service.join(5_000)
        assertFalse(service.isAlive)
        assertEquals(PortalIsolatedWorkerCredentials(61_297, 71_297), pool.acquire().retireAfter { it.credentials })
        RealSocketManager.close(server)
    }

    @Test
    fun `worker retire failure retains credential lease and propagates failure`() {
        val uid = currentIdentity("unix:uid")
        val gid = currentIdentity("unix:gid")
        val registry = registry(uid, gid)
        val pool = PortalIsolatedCredentialPool(61_297, 71_297, 1) { _, _ -> true }
        val workerPeer = AtomicReference<PortalChannel>()
        val backend =
            PortalIsolatedLauncherBackend { _, request, _, launchId, _ ->
                NativeArena.ofConfined().use { arena ->
                    val pair = arena.allocate(2L * Int.SIZE_BYTES)
                    val result = LinuxNative.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, pair)
                    result.getOrThrow("isolated session socketpair")
                    val delivered = result.getFdOrThrow("isolated delivered worker socket", FileDescriptorRole.UnixSocket)
                    val peer = result.getFdOrThrow("isolated worker peer", FileDescriptorRole.UnixSocket)
                    workerPeer.set(PortalChannel(peer))
                    PortalIsolatedPreparedWorker(
                        launchId = launchId,
                        brokerVisiblePid = ProcessHandle.current().pid(),
                        workerPid = 1,
                        generation = request.generation,
                        workerSocket = delivered,
                        retireAction = { error("worker retire boom") },
                    )
                }
            }
        val server = RealSocketManager.createUnixServer(registry.socketPath.toString())
        val failure = AtomicReference<Throwable>()
        val service = Thread.ofPlatform().start {
            try {
                PortalIsolatedLauncherSession(registry, pool, backend).serve(RealSocketManager.accept(server))
            } catch (problem: Throwable) {
                failure.set(problem)
            }
        }
        PortalIsolatedLauncherClient
            .acquire(PortalIsolatedLauncherEndpoint(registry.socketPath, uid, gid), request(registry))
            .retire()
        service.join(5_000)
        assertFalse(service.isAlive)
        assertTrue(failure.get() is IllegalStateException)
        assertFails { pool.acquire() }
        workerPeer.get().retire()
        RealSocketManager.close(server)
    }

    private fun registry(
        brokerUid: Long,
        brokerGid: Long,
    ): PortalIsolatedLauncherRegistry {
        val digest = "d".repeat(64)
        val socket = directory.resolve("launcher-$brokerUid.sock")
        val text =
            """
            format=1
            socket=$socket
            brokerUid=$brokerUid
            brokerGid=$brokerGid
            workerUidStart=61297
            workerGidStart=71297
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
            startupTimeoutMs=30000

            """.trimIndent()
        return PortalIsolatedLauncherRegistry.decode(text.toByteArray())
    }

    private fun request(registry: PortalIsolatedLauncherRegistry): PortalIsolatedLaunchRequest {
        val entry = registry.requireEntry("portal-compute", "d".repeat(64), "digest")
        return PortalIsolatedLaunchRequest(
            profile = entry.profile,
            workerArtifact = entry.workerArtifact,
            isolationGroup = entry.isolationGroup,
            session = "1".repeat(32),
            startupTimeoutMs = 5_000,
            launchContract = isolatedLaunchContract().identity,
            resourceContract = entry.resourceContract.identity,
            generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64)),
        )
    }

    private fun currentIdentity(attribute: String): Long = (Files.getAttribute(Path.of("/proc/self"), attribute) as Number).toLong()
}
