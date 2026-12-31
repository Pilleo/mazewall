package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.PortalIsolatedLaunchReceipt
import dev.mazewall.portal.internal.PortalIsolatedLaunchRequest
import dev.mazewall.portal.internal.PortalIsolatedLauncherClient
import dev.mazewall.portal.internal.PortalIsolatedLauncherEndpoint
import dev.mazewall.portal.internal.PortalIsolatedResourceContract
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalIsolatedLauncherClientTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `authenticated service returns one request-bound worker channel`() {
        val socketPath = directory.resolve("launcher.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        val peer = CompletableFuture<PortalChannel>()
        val request =
            PortalIsolatedLaunchRequest(
                profile = "portal-compute",
                workerArtifact = "digest-worker",
                isolationGroup = "digest",
                session = "1".repeat(32),
                startupTimeoutMs = 5_000,
                launchContract = "2".repeat(64),
                resourceContract = PortalIsolatedResourceContract.from(PortalWorkerProfile()).identity,
                generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64)),
            )
        val service =
            Thread.ofPlatform().start {
                val controlSocket = RealSocketManager.accept(server)
                PortalChannel(controlSocket).retireAfter { control ->
                    val frame = control.receive(5_000).first
                    assertEquals(PortalIsolatedLaunchRequest.METHOD, frame.method)
                    assertEquals(request, PortalIsolatedLaunchRequest.decode(frame.payload.copyToByteArray()))
                    NativeArena.ofConfined().use { arena ->
                        val pair = arena.allocate(2L * Int.SIZE_BYTES)
                        val pairResult =
                            LinuxNative.networking.socketpair(
                                1,
                                1 or NativeConstants.SOCK_CLOEXEC,
                                0,
                                pair,
                            )
                        pairResult.getOrThrow("socketpair")
                        val worker = pairResult.getFdOrThrow("worker socket", FileDescriptorRole.UnixSocket)
                        val workerPeer = pairResult.getFdOrThrow("worker peer", FileDescriptorRole.UnixSocket)
                        val receipt =
                            PortalIsolatedLaunchReceipt(
                                UUID.fromString("12345678-1234-1234-1234-123456789abc"),
                                ProcessHandle.current().pid(),
                                1,
                                request.generation,
                                request.digest(),
                            )
                        control.send(
                            PortalFrame(
                                PortalKind.Response,
                                0,
                                PortalIsolatedLaunchReceipt.METHOD,
                                receipt.encode(),
                                0,
                            ),
                        )
                        check(RealSocketManager.sendDescriptor(controlSocket, worker))
                        RealSocketManager.close(worker)
                        peer.complete(PortalChannel(workerPeer))
                    }
                }
            }
        val uid = (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toLong()
        val gid = (Files.getAttribute(Path.of("/proc/self"), "unix:gid") as Number).toLong()
        PortalIsolatedLauncherClient
            .acquire(PortalIsolatedLauncherEndpoint(Path.of(socketPath), uid, gid), request)
            .retireAfter { acquired ->
                assertEquals(1, acquired.receipt.workerPid)
                acquired.workerChannel().retireAfter { worker ->
                    val frame = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(1, 2, 3), 0)
                    worker.send(frame)
                    val servicePeer = peer.get(5, TimeUnit.SECONDS)
                    servicePeer.retireAfter {
                        assertEquals(frame, it.receive(5_000).first)
                    }
                }
            }
        service.join(5_000)
        check(!service.isAlive)
        RealSocketManager.close(server)
    }

    @Test
    fun `response and descriptor delivery share the caller startup deadline`() {
        val socketPath = directory.resolve("slow-launcher.sock").toString()
        val server = RealSocketManager.createUnixServer(socketPath)
        val request =
            PortalIsolatedLaunchRequest(
                profile = "portal-compute",
                workerArtifact = "digest-worker",
                isolationGroup = "digest",
                session = "1".repeat(32),
                startupTimeoutMs = 500,
                launchContract = "2".repeat(64),
                resourceContract = PortalIsolatedResourceContract.from(PortalWorkerProfile()).identity,
                generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64)),
            )
        val release = CountDownLatch(1)
        val service = Thread.ofPlatform().start {
            PortalChannel(RealSocketManager.accept(server)).retireAfter { control ->
                control.receive(5_000)
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val uid = (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toLong()
        val gid = (Files.getAttribute(Path.of("/proc/self"), "unix:gid") as Number).toLong()

        try {
            assertFailsWith<PortalReadTimeoutException> {
                PortalIsolatedLauncherClient.acquire(
                    PortalIsolatedLauncherEndpoint(Path.of(socketPath), uid, gid),
                    request,
                )
            }
        } finally {
            release.countDown()
        }

        service.join(5_000)
        check(!service.isAlive)
        RealSocketManager.close(server)
    }
}
