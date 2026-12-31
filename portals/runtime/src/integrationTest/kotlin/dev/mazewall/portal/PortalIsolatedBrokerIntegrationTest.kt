package dev.mazewall.portal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.PortalIsolatedLaunchReceipt
import dev.mazewall.portal.internal.PortalIsolatedLaunchRequest
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalIsolatedBrokerIntegrationTest {
    @Test
    fun `isolated service channel binds real worker readiness and reaps on broker close`(
        @TempDir directory: Path,
    ) {
        // A private cgroup namespace reports its root as 0::/; the broker rejects that membership.
        assumeTrue(nestedCgroupMembership(), "PREREQUISITE: isolated worker readiness requires non-root cgroup v2 membership")
        val fixture = validatedReplyBrokerFixture(directory)
        val launcherSocket = directory.resolve("isolated-launcher.sock")
        val uid = (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toLong()
        val gid = (Files.getAttribute(Path.of("/proc/self"), "unix:gid") as Number).toLong()
        val profile = PortalLaunchProfile.isolated(launcherSocket, uid, gid)
        val service =
            IsolatedServiceFixture(
                launcherSocket,
                fixture.brokerClasspath,
                profile.contract().argument(),
                fixture.workerLaunch.artifact.path,
            )
        service.start()
        try {
            ProcessBroker(
                workerClasspath = fixture.brokerClasspath,
                workerProfile = PortalWorkerProfile(),
                workerLaunch = fixture.workerLaunch,
                launchProfile = profile,
            ).use { broker ->
                broker.start()
                assertEquals(
                    "isolated",
                    broker.call(PortalMethod.Echo, "isolated".toByteArray(), emptyList()).toString(Charsets.UTF_8),
                )
                assertEquals(service.workerPid, broker.workerPids.single())
            }
        } finally {
            service.awaitRetirement()
        }
        assertFalse(ProcessHandle.of(service.workerPid).map(ProcessHandle::isAlive).orElse(false))
    }

    private fun nestedCgroupMembership(): Boolean = Files.readString(Path.of("/proc/self/cgroup")).lineSequence().any { it.startsWith("0::/") && it != "0::/" }

    private class IsolatedServiceFixture(
        private val socketPath: Path,
        private val workerClasspath: String,
        private val launchArgument: String,
        private val workerBundle: Path,
    ) {
        @Volatile
        var workerPid: Long = -1
            private set
        private val server = RealSocketManager.createUnixServer(socketPath.toString())
        private val thread = Thread.ofPlatform().unstarted(::serve)
        private var failure: Throwable? = null

        fun start() = thread.start()

        fun awaitRetirement() {
            thread.join(10_000)
            assertFalse(thread.isAlive, "isolated service did not finish")
            failure?.let { throw AssertionError("isolated service failed", it) }
        }

        // The fixture thread must report every launch/cleanup failure to the test owner.
        private fun serve() {
            var child: Process? = null
            var endpoint: PrivateUnixEndpoint? = null
            var workerServer: dev.mazewall.platform.fd.FileDescriptor<
                dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket,
                dev.mazewall.platform.fd.FdState.Open,
                dev.mazewall.platform.fd.FdOwnership.Owned,
            >? = null
            try {
                val controlSocket = RealSocketManager.accept(server)
                PortalChannel(controlSocket).retireAfter { control ->
                    val requestFrame = control.receive(5_000).first
                    assertEquals(PortalIsolatedLaunchRequest.METHOD, requestFrame.method)
                    val request = PortalIsolatedLaunchRequest.decode(requestFrame.payload.copyToByteArray())
                    endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mazewall-isolated-test-", "worker.sock")
                    workerServer = RealSocketManager.createUnixServer(checkNotNull(endpoint).path)
                    val launchId = UUID.randomUUID()
                    child =
                        JvmChildProcess.start(
                            RealProcessLauncher,
                            JvmChildSpec(
                                mainClass = "dev.mazewall.portal.worker.PortalWorkerMain",
                                mainArgs =
                                    listOf(
                                        checkNotNull(endpoint).path,
                                        "--require-cgroup",
                                        "--parent-session",
                                        request.session,
                                        "--parent-timeout-ms",
                                        "5000",
                                        "--launch-contract",
                                        launchArgument,
                                        "--worker-generation",
                                        "${request.generation.inputs}:${request.generation.manifests}:${request.generation.runtime}",
                                        "--worker-group",
                                        request.isolationGroup,
                                        "--worker-bundle",
                                        workerBundle.toString(),
                                        "--isolated-launch-id",
                                        launchId.toString(),
                                    ),
                                maxHeap = "64m",
                                javaAgents = JavaAgentSelection.None,
                                classpath = workerClasspath,
                            ),
                            preparation = JvmLaunchPreparation { it.environment().clear() },
                        )
                    workerPid = checkNotNull(child).pid()
                    val worker = RealSocketManager.accept(checkNotNull(workerServer))
                    val receipt =
                        PortalIsolatedLaunchReceipt(
                            launchId,
                            workerPid,
                            workerPid,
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
                    assertTrue(RealSocketManager.sendDescriptor(controlSocket, worker))
                    RealSocketManager.close(worker)
                    try {
                        control.receive(10_000)
                        error("broker service channel remained open without a command")
                    } catch (_: PortalPeerClosedException) {
                        // Closing the authenticated control channel transfers retirement to service.
                    }
                }
            } catch (problem: Throwable) {
                failure = problem
            } finally {
                child?.let {
                    if (it.isAlive) it.destroyForcibly()
                    it.waitFor(5, TimeUnit.SECONDS)
                }
                workerServer?.let(RealSocketManager::close)
                endpoint?.retire()
                RealSocketManager.close(server)
            }
        }
    }
}
