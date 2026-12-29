package io.mazewall.portal.worker

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.spi.JdkUnixDomainPortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalLaunchContract
import io.mazewall.portal.spi.PortalParentAuthorization
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalPeerClosedException
import io.mazewall.portal.spi.PortalReadTimeoutException
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.spi.PortalWorkerReady
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.encodeOutboundBlob
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.nio.file.Path
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.stream.Stream

@OptIn(MazewallExperimental::class)
internal class PortalWorkerDevTransportAndContainmentTest {
    private fun defaultLaunchContract(): PortalLaunchContract {
        val raw = "format=${PortalLaunchContract.VERSION}\npreparation=inherited\nstdio=jdk-pipes\nfds=no-startup-transfer\n"
        val arg = Base64.getUrlEncoder().withoutPadding().encodeToString(raw.toByteArray(Charsets.US_ASCII))
        return PortalLaunchContract.fromArgument(arg)
    }

    @Test
    fun `JdkUnixStartupChannel, authorizeWithOptions(devUncontained), and JdkUnixWorkerTransport serve RPCs`(
        @TempDir tempDir: Path,
    ) {
        val socketPath = tempDir.resolve("dev-worker.sock")
        val session = "0123456789abcdef0123456789abcdef"
        val childPid = ProcessHandle.current().pid()
        val launchContract = defaultLaunchContract()
        val generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
        val expectedPayload = "dev-inline-blob-bytes".encodeToByteArray()

        JdkUnixDomainPortalChannel.openServer(socketPath).use { server ->
            val workerDone = CompletableFuture<Unit>()
            val workerThread =
                Thread.ofPlatform().name("test-dev-worker").start {
                    try {
                        JdkUnixDomainPortalChannel.connect(socketPath).use { client ->
                            val startupChannel = JdkUnixStartupChannel(client)
                            val startup =
                                PortalWorkerStartupAuth.authorizeWithOptions(
                                    session = session,
                                    parent =
                                        PortalWorkerStartupAuth.ParentLaunchOptions(
                                            timeoutMs = 5_000L,
                                            launchContractArg = launchContract.argument(),
                                            requireCgroup = false,
                                            isolatedLaunchId = null,
                                            expectedGeneration = null,
                                        ),
                                    channel = startupChannel,
                                    maxOpenFiles = null,
                                    preExecLandlock = false,
                                    inheritedFd = null,
                                    hooks = PortalWorkerMain.StartupHooks(publishPending = {}, currentPid = { childPid }),
                                    resolveGeneration = { generation },
                                    devUncontained = true,
                                )
                            startupChannel.checkStartupDescriptors(launchContract)
                            startupChannel.sendControl(
                                startup.toReady(PortalWorkerReady.BASELINE_DEV_UNCONTAINED).frame(),
                                startup.deadline,
                            )
                            val transport = JdkUnixWorkerTransport(client, idleTimeoutMs = 40L)
                            assertFalse(transport.supportsFdTransfer())
                            assertEquals(startup.maxResponseBytes, transport.maxSendPayloadBytes())
                            val dispatcher =
                                PortalWorkerDispatcher { method, payload, _ ->
                                    when (method) {
                                        PortalMethod.Echo -> payload
                                        is PortalMethod.Generated -> encodeOutboundBlob(null, PortalBlob.fromBytes(expectedPayload))
                                        else -> error("unexpected method $method")
                                    }
                                }
                            PortalWorkerDriver(transport, dispatcher).run()
                        }
                        workerDone.complete(Unit)
                    } catch (failure: Throwable) {
                        workerDone.completeExceptionally(failure)
                    }
                }

            try {
                server.accept().use { brokerChannel ->
                    val deadline = Deadline.afterMillis(5_000L)
                    val auth =
                        PortalParentAuthorization(
                            session = session,
                            childPid = childPid,
                            launch = launchContract.identity,
                            resources = "none",
                            maxRequestBytes = 65_536,
                            maxResponseBytes = 65_536,
                            maxCapabilities = 0,
                        )
                    brokerChannel.sendControl(auth.frame(), deadline)
                    val ackFrame = brokerChannel.receiveControl(deadline)
                    PortalParentAuthorization.acceptAcknowledgement(
                        frame = ackFrame,
                        expectedSession = session,
                        actualPid = childPid,
                        expectedLaunch = launchContract.identity,
                        expectedResources = "none",
                        expectedMaxRequestBytes = 65_536,
                        expectedMaxResponseBytes = 65_536,
                        expectedMaxCapabilities = 0,
                    )

                    val readyFrame = brokerChannel.receiveControl(deadline)
                    PortalWorkerReady.accept(
                        frame = readyFrame,
                        expected =
                            PortalWorkerReady(
                                session = session,
                                childPid = childPid,
                                generation = generation,
                                launch = launchContract.identity,
                                resources = "none",
                                policyBaseline = PortalWorkerReady.BASELINE_DEV_UNCONTAINED,
                            ),
                    )

                    val echoBytes = "hello-dev".encodeToByteArray()
                    brokerChannel.send(
                        PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload.wrapOwned(echoBytes), 0),
                        deadline,
                    )
                    val echoReply = brokerChannel.receive(deadline)
                    assertEquals(PortalKind.Response, echoReply.kind)
                    assertArrayEquals(echoBytes, echoReply.payload.unsafeBytes())

                    brokerChannel.send(
                        PortalFrame(PortalKind.Request, 2, PortalMethod.Generated(100), PortalPayload.wrapOwned(ByteArray(0)), 0),
                        deadline,
                    )
                    val blobReply = brokerChannel.receive(deadline)
                    assertEquals(PortalKind.Response, blobReply.kind)
                    assertEquals(0, blobReply.fdCount)
                    assertArrayEquals(expectedPayload, blobReply.payload.unsafeBytes())
                }
                workerDone.get(5, TimeUnit.SECONDS)
            } finally {
                workerThread.join(5_000L)
            }
        }
    }

    @Test
    fun `JdkUnixWorkerTransport supports multiplexed dispatch with inline outbound blob`(
        @TempDir tempDir: Path,
    ) {
        val socketPath = tempDir.resolve("dev-mux.sock")
        JdkUnixDomainPortalChannel.openServer(socketPath).use { server ->
            val workerDone = CompletableFuture<Unit>()
            val workerThread =
                Thread.ofPlatform().name("test-dev-mux-worker").start {
                    try {
                        JdkUnixDomainPortalChannel.connect(socketPath).use { client ->
                            val transport = JdkUnixWorkerTransport(client, idleTimeoutMs = 40L)
                            val dispatcher =
                                PortalWorkerDispatcher { _, payload, _ ->
                                    encodeOutboundBlob(null, PortalBlob.fromBytes(payload))
                                }
                            PortalWorkerDriver(transport, dispatcher, maxConcurrency = 2).run()
                        }
                        workerDone.complete(Unit)
                    } catch (failure: Throwable) {
                        workerDone.completeExceptionally(failure)
                    }
                }
            try {
                server.accept().use { brokerChannel ->
                    val deadline = Deadline.afterMillis(5_000L)
                    val payload1 = "mux-1".encodeToByteArray()
                    val payload2 = "mux-2".encodeToByteArray()
                    brokerChannel.send(
                        PortalFrame(PortalKind.Request, 10, PortalMethod.Generated(101), PortalPayload.wrapOwned(payload1), 0),
                        deadline,
                    )
                    brokerChannel.send(
                        PortalFrame(PortalKind.Request, 11, PortalMethod.Generated(101), PortalPayload.wrapOwned(payload2), 0),
                        deadline,
                    )
                    val replies =
                        listOf(brokerChannel.receive(deadline), brokerChannel.receive(deadline))
                            .associate { it.requestId to it.payload.unsafeBytes() }
                    assertArrayEquals(payload1, replies[10])
                    assertArrayEquals(payload2, replies[11])
                }
                workerDone.get(5, TimeUnit.SECONDS)
            } finally {
                workerThread.join(5_000L)
            }
        }
    }

    @Test
    fun `authorizeWithOptions rejects cgroup or maxOpenFiles when devUncontained is true`(
        @TempDir tempDir: Path,
    ) {
        val socketPath = tempDir.resolve("dev-reject.sock")
        val session = "0123456789abcdef0123456789abcdef"
        val launchContract = defaultLaunchContract()
        val generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
        JdkUnixDomainPortalChannel.openServer(socketPath).use { server ->
            val brokerThread =
                Thread.ofPlatform().name("test-dev-reject-broker").start {
                    server.accept().use { brokerChannel ->
                        val deadline = Deadline.afterMillis(5_000L)
                        val auth = PortalParentAuthorization(session, ProcessHandle.current().pid(), launchContract.identity, "none")
                        brokerChannel.sendControl(auth.frame(), deadline)
                    }
                }
            try {
                JdkUnixDomainPortalChannel.connect(socketPath).use { client ->
                    assertThrows(IllegalArgumentException::class.java) {
                        PortalWorkerStartupAuth.authorizeWithOptions(
                            session = session,
                            parent =
                                PortalWorkerStartupAuth.ParentLaunchOptions(
                                    timeoutMs = 5_000L,
                                    launchContractArg = launchContract.argument(),
                                    requireCgroup = true,
                                    isolatedLaunchId = null,
                                    expectedGeneration = null,
                                ),
                            channel = JdkUnixStartupChannel(client),
                            maxOpenFiles = null,
                            preExecLandlock = false,
                            inheritedFd = null,
                            hooks = PortalWorkerMain.StartupHooks(publishPending = {}),
                            resolveGeneration = { generation },
                            devUncontained = true,
                        )
                    }
                }
            } finally {
                brokerThread.join(5_000L)
            }
        }
    }

    @Test
    fun `receiveWorkerFrame maps idle, peer closed, suppressed peer closed, and IOException`() {
        assertEquals(PortalWorkerReceive.Idle, receiveWorkerFrame { throw PortalReadTimeoutException() })
        assertEquals(PortalWorkerReceive.PeerClosed, receiveWorkerFrame { throw PortalPeerClosedException() })

        val suppressedPeerClosed = PortalPeerClosedException().apply { addSuppressed(IOException("close fail")) }
        val suppressedOutcome = receiveWorkerFrame { throw suppressedPeerClosed }
        assertInstanceOf(PortalWorkerReceive.Failure::class.java, suppressedOutcome)

        val ioOutcome = receiveWorkerFrame { throw IOException("socket reset") }
        assertInstanceOf(PortalWorkerReceive.Failure::class.java, ioOutcome)
    }

    @Test
    fun `parseWorkerLaunchPlan parses valid dev-uncontained-socket and seccomp-only plans`() {
        val devDecision =
            PortalWorkerLaunchArgs.parseWorkerLaunchPlan(
                arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/tmp/dev.sock"),
            )
        val devPlan = assertInstanceOf(PortalWorkerMain.WorkerLaunchDecision.Ready::class.java, devDecision).plan
        assertEquals("/tmp/dev.sock", devPlan.socketPath)
        assertEquals(Path.of("/tmp/dev.sock"), devPlan.devUncontainedSocket)
        assertFalse(devPlan.seccompOnly)
        assertNull(devPlan.devReattachSocket)

        val seccompDecision =
            PortalWorkerLaunchArgs.parseWorkerLaunchPlan(
                arrayOf("/tmp/seccomp.sock", PortalWorkerArgs.SECCOMP_ONLY),
            )
        val seccompPlan = assertInstanceOf(PortalWorkerMain.WorkerLaunchDecision.Ready::class.java, seccompDecision).plan
        assertEquals("/tmp/seccomp.sock", seccompPlan.socketPath)
        assertTrue(seccompPlan.seccompOnly)
        assertNull(seccompPlan.devUncontainedSocket)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidContainmentFlagCombinations")
    fun `parseWorkerLaunchPlan rejects incompatible containment flag combinations`(
        @Suppress("UNUSED_PARAMETER") label: String,
        args: Array<String>,
    ) {
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerLaunchArgs.parseWorkerLaunchPlan(args)
        }
    }

    companion object {
        private val SAMPLE_UUID = UUID.fromString("12345678-1234-5678-9abc-def012345678")

        @JvmStatic
        fun invalidContainmentFlagCombinations(): Stream<Arguments> =
            Stream.of(
                Arguments.of("dev-missing-value", arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET)),
                Arguments.of("dev-flag-value", arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "--other")),
                Arguments.of(
                    "dev-duplicate",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/b"),
                ),
                Arguments.of(
                    "dev-with-pre-exec",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.PRE_EXEC_LANDLOCK),
                ),
                Arguments.of(
                    "dev-with-seccomp-only",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.SECCOMP_ONLY),
                ),
                Arguments.of(
                    "dev-with-inherited-fd",
                    arrayOf("inherited-fd:3", PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", "--inherited-fd", "3"),
                ),
                Arguments.of(
                    "dev-with-isolated-launch-id",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.ISOLATED_LAUNCH_ID, SAMPLE_UUID.toString()),
                ),
                Arguments.of(
                    "dev-with-require-cgroup",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.REQUIRE_CGROUP),
                ),
                Arguments.of(
                    "dev-with-max-open-files",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.WORKER_MAX_OPEN_FILES, "64"),
                ),
                Arguments.of(
                    "dev-with-audit-canary",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.AUDIT_CANARY, "/tmp/canary"),
                ),
                Arguments.of(
                    "dev-with-log-seccomp-denials",
                    arrayOf(PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/a", PortalWorkerArgs.LOG_SECCOMP_DENIALS),
                ),
                Arguments.of(
                    "seccomp-only-with-pre-exec",
                    arrayOf("/sock", PortalWorkerArgs.SECCOMP_ONLY, PortalWorkerArgs.PRE_EXEC_LANDLOCK),
                ),
                Arguments.of(
                    "seccomp-only-with-inherited-fd",
                    arrayOf("inherited-fd:3", PortalWorkerArgs.SECCOMP_ONLY, "--inherited-fd", "3"),
                ),
                Arguments.of(
                    "seccomp-only-with-isolated-launch-id",
                    arrayOf("/sock", PortalWorkerArgs.SECCOMP_ONLY, PortalWorkerArgs.ISOLATED_LAUNCH_ID, SAMPLE_UUID.toString()),
                ),
                Arguments.of(
                    "seccomp-only-with-audit-canary",
                    arrayOf("/sock", PortalWorkerArgs.SECCOMP_ONLY, PortalWorkerArgs.AUDIT_CANARY, "/tmp/canary"),
                ),
                Arguments.of(
                    "reattach-with-seccomp-only",
                    arrayOf(PortalWorkerArgs.DEV_REATTACH_SOCKET, "/a", PortalWorkerArgs.SECCOMP_ONLY),
                ),
                Arguments.of(
                    "reattach-with-dev-uncontained",
                    arrayOf(PortalWorkerArgs.DEV_REATTACH_SOCKET, "/a", PortalWorkerArgs.DEV_UNCONTAINED_SOCKET, "/b"),
                ),
                Arguments.of(
                    "reattach-with-pre-exec",
                    arrayOf(PortalWorkerArgs.DEV_REATTACH_SOCKET, "/a", PortalWorkerArgs.PRE_EXEC_LANDLOCK),
                ),
                Arguments.of(
                    "reattach-with-parent-session",
                    arrayOf(PortalWorkerArgs.DEV_REATTACH_SOCKET, "/a", PortalWorkerArgs.PARENT_SESSION, "s1"),
                ),
                Arguments.of(
                    "reattach-with-inherited-fd",
                    arrayOf("inherited-fd:3", PortalWorkerArgs.DEV_REATTACH_SOCKET, "/a", "--inherited-fd", "3"),
                ),
                Arguments.of(
                    "reattach-with-isolated-launch-id",
                    arrayOf(PortalWorkerArgs.DEV_REATTACH_SOCKET, "/a", PortalWorkerArgs.ISOLATED_LAUNCH_ID, SAMPLE_UUID.toString()),
                ),
            )
    }
}
