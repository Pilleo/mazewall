package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.PortalCallAdmission
import dev.mazewall.portal.internal.PortalRequestByteBudget
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.ReplyBudgetProfile
import jdk.jfr.Recording
import jdk.jfr.consumer.RecordingFile
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalConcurrencyAndLoomPinningTest {
    @Test
    fun `four concurrent calls on default 8 MiB maxResponseBytes succeed without exhausting reply budget`() {
        val limits = PortalRuntimeLimits(workers = 4, maxAdmissions = 4, maxResponseBytes = PortalCodec.MAX_PAYLOAD_BYTES)
        val replyGroup = PortalReplyBudget().group()
        val admission = PortalCallAdmission(limits, replyGroup)
        val allEntered = CountDownLatch(4)
        val release = CountDownLatch(1)
        val completed = AtomicInteger()

        Executors.newVirtualThreadPerTaskExecutor().use { executor ->
            val futures =
                (0 until 4).map { index ->
                    executor.submit {
                        val deadline = Deadline.afterMillis(5_000L)
                        admission.withReplyLease(profile = ReplyBudgetProfile.STRUCTURED, deadline = deadline) { lease ->
                            lease.acquire(payloadBytes = 128)
                            allEntered.countDown()
                            check(release.await(5, TimeUnit.SECONDS)) { "barrier timed out for call $index" }
                            lease.runWithMeter {
                                assertTrue(PortalReplyBudget.current() != null)
                            }
                            completed.incrementAndGet()
                        }
                    }
                }
            try {
                assertTrue(allEntered.await(5, TimeUnit.SECONDS), "all 4 calls must enter concurrently on default 256 MiB group budget")
            } finally {
                release.countDown()
            }
            futures.forEach { it.get(5, TimeUnit.SECONDS) }
        }
        assertEquals(4, completed.get())
    }

    @Test
    fun `reply budget waits on condition up to deadline and uses frame-sized raw vs decoded accounting`() {
        val rawBudget = PortalReplyBudget(groupLimit = 100L, runtimeLimit = 100L).group()
        val entered = CountDownLatch(1)
        val waited = CountDownLatch(1)
        val release = CountDownLatch(1)
        Executors.newVirtualThreadPerTaskExecutor().use { executor ->
            val first =
                executor.submit {
                    rawBudget.withReservation(maxResponseBytes = 80, profile = ReplyBudgetProfile.RAW, deadline = Deadline.afterMillis(5_000L)) {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                    }
                }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val second =
                executor.submit<String> {
                    waited.countDown()
                    rawBudget.withReservation(maxResponseBytes = 80, profile = ReplyBudgetProfile.RAW, deadline = Deadline.afterMillis(5_000L)) {
                        "acquired-after-release"
                    }
                }
            assertTrue(waited.await(5, TimeUnit.SECONDS))
            pauseMillis(60L)
            release.countDown()
            first.get(5, TimeUnit.SECONDS)
            assertEquals("acquired-after-release", second.get(5, TimeUnit.SECONDS))
        }

        // Decoded formula: 4 * 100 + (8 * 100 + 256 KiB) = 263_344 bytes.
        val decodedExact = 4L * 100L + (8L * 100L + 256L * 1024L)
        val exactBudget = PortalReplyBudget(groupLimit = decodedExact, runtimeLimit = decodedExact).group()
        exactBudget.withReservation(maxResponseBytes = 100, profile = ReplyBudgetProfile.STRUCTURED) {
            assertTrue(PortalReplyBudget.current() != null)
        }
        val tooSmall = PortalReplyBudget(groupLimit = decodedExact - 1L, runtimeLimit = decodedExact).group()
        assertFailsWith<PortalCallException> {
            tooSmall.withReservation(maxResponseBytes = 100, profile = ReplyBudgetProfile.STRUCTURED, deadline = Deadline.afterMillis(50L)) {
                error("must reject oversized decoded reply")
            }
        }
    }

    @Test
    fun `sequential runWithMeter calls on the same ReplyLease share one cumulative Meter allowance`() {
        val group = PortalReplyBudget(groupLimit = 1024L, runtimeLimit = 1024L).group()
        val lease = group.newLease(profile = ReplyBudgetProfile.RAW, deadline = Deadline.afterMillis(5_000L))
        try {
            lease.acquire(payloadBytes = 100)
            val firstMeter =
                lease.runWithMeter {
                    val meter = checkNotNull(PortalReplyBudget.current())
                    assertTrue(meter.tryCharge(bytes = 60L, work = 60L))
                    meter
                }
            lease.runWithMeter {
                val meter = checkNotNull(PortalReplyBudget.current())
                assertTrue(meter === firstMeter, "decodeReply and finish must share the same Meter instance")
                assertTrue(meter.tryCharge(bytes = 40L, work = 40L))
                assertEquals(false, meter.tryCharge(bytes = 1L, work = 1L))
            }
        } finally {
            lease.retire()
        }
    }

    @Test
    fun `request byte budget reserves incrementally instead of pre-reserving 4x maxRequestBytes`() {
        val group = PortalRequestByteBudget(PortalSubmissionLimits(maxRetainedRequestBytes = 8 * 1024, maxRuntimeRequestBytes = 8 * 1024)).group()
        val reservations =
            (0 until 4).map {
                val lease = group.reserve(0L)
                val writer =
                    PortalRequestWriter(maxBytes = PortalCodec.MAX_PAYLOAD_BYTES).withCapacityReservation { targetCapacity ->
                        lease.expandTo(4L * targetCapacity.toLong())
                    }
                writer.int(it)
                val payload = writer.toByteArray()
                lease.shrinkTo(4L * payload.size.toLong())
                lease
            }
        assertEquals(4, reservations.size)
        reservations.forEach { it.retire() }
    }

    @Test
    fun `32 concurrent virtual-thread RPCs emit zero VirtualThreadPinned events in PortalIo`() {
        val jfrFile = Files.createTempFile("portal-loom-pin-", ".jfr")
        val payload = ByteArray(1024) { (it and 0x7f).toByte() }
        // Warm up concurrent virtual-thread RPCs, ConcurrentHashMap$CounterCell under contention,
        // and TimeoutException.<clinit> inside a discarded recording so cold VM class loading
        // (incl. JFR ThrowableTracer, TimeoutException, and CounterCell) is excluded before 0ms capture.
        assertTrue(TimeoutException("warmup").message != null)
        Recording().use { warmup ->
            warmup.enable("jdk.VirtualThreadPinned").withThreshold(Duration.ofMillis(0))
            warmup.start()
            val scratchMap = java.util.concurrent.ConcurrentHashMap<Int, Int>()
            Executors.newVirtualThreadPerTaskExecutor().use { warmupExec ->
                val tasks =
                    (0 until 8).map { worker ->
                        warmupExec.submit {
                            repeat(64) { step -> scratchMap[worker * 64 + step] = step }
                            if (worker < 4) runEchoRoundTrip(worker, payload)
                        }
                    }
                tasks.forEach { it.get(15, TimeUnit.SECONDS) }
            }
            warmup.stop()
        }
        val pairs = (0 until 32).map { createSocketPair() }
        val closed = AtomicBoolean(false)
        try {
            Recording().use { recording ->
                recording.enable("jdk.VirtualThreadPinned").withThreshold(Duration.ofMillis(0))
                recording.start()
                Executors.newVirtualThreadPerTaskExecutor().use { executor ->
                    val futures =
                        pairs.mapIndexed { index, (clientFd, serverFd) ->
                            val clientChannel = PortalChannel(clientFd, RealSocketManager)
                            val serverChannel = PortalChannel(serverFd, RealSocketManager)
                            executor.submit {
                                clientChannel.retireAfter { client ->
                                    serverChannel.retireAfter { server ->
                                        val serverTask =
                                            executor.submit {
                                                // Force EAGAIN readiness waits on the client virtual thread.
                                                pauseMillis(30L)
                                                val (req, _) = server.receive(Deadline.afterMillis(5_000L))
                                                pauseMillis(30L)
                                                server.send(
                                                    PortalFrame(PortalKind.Response, req.requestId, req.method, req.payload, 0),
                                                    Deadline.afterMillis(5_000L),
                                                )
                                            }
                                        val frame = PortalFrame(PortalKind.Request, index + 1, PortalMethod.Echo, payload, 0)
                                        client.send(frame, Deadline.afterMillis(5_000L))
                                        val reply = client.receiveReply(Deadline.afterMillis(5_000L))
                                        assertEquals(index + 1, reply.requestId)
                                        assertTrue(reply.payload.copyToByteArray().contentEquals(payload))
                                        serverTask.get(5, TimeUnit.SECONDS)
                                    }
                                }
                            }
                        }
                    futures.forEach { it.get(15, TimeUnit.SECONDS) }
                }
                recording.stop()
                recording.dump(jfrFile)
            }
            val portalIoPins =
                RecordingFile.readAllEvents(jfrFile).filter { event ->
                    event.eventType.name == "jdk.VirtualThreadPinned" &&
                        event.stackTrace?.frames?.any { frame ->
                            frame.method?.type?.name == "dev.mazewall.portal.spi.PortalIo"
                        } == true
                }
            assertTrue(
                portalIoPins.isEmpty(),
                "Expected 0 jdk.VirtualThreadPinned events in PortalIo, observed ${portalIoPins.size}: $portalIoPins",
            )
            closed.set(true)
        } finally {
            if (!closed.get()) {
                pairs.forEach { (clientFd, serverFd) ->
                    if (clientFd.isLiveForIo()) RealSocketManager.close(clientFd)
                    if (serverFd.isLiveForIo()) RealSocketManager.close(serverFd)
                }
            }
            Files.deleteIfExists(jfrFile)
        }
    }

    private fun runEchoRoundTrip(
        requestId: Int,
        payload: ByteArray,
    ) {
        val (clientFd, serverFd) = createSocketPair()
        PortalChannel(clientFd, RealSocketManager).retireAfter { client ->
            PortalChannel(serverFd, RealSocketManager).retireAfter { server ->
                Executors.newVirtualThreadPerTaskExecutor().use { executor ->
                    val serverTask =
                        executor.submit {
                            // Exceed the 50ms poll slice during warmup so TimeoutException is initialized before 0ms JFR capture.
                            pauseMillis(70L)
                            val (req, _) = server.receive(Deadline.afterMillis(5_000L))
                            pauseMillis(70L)
                            server.send(
                                PortalFrame(PortalKind.Response, req.requestId, req.method, req.payload, 0),
                                Deadline.afterMillis(5_000L),
                            )
                        }
                    client.send(PortalFrame(PortalKind.Request, requestId, PortalMethod.Echo, payload, 0), Deadline.afterMillis(5_000L))
                    val reply = client.receiveReply(Deadline.afterMillis(5_000L))
                    assertEquals(requestId, reply.requestId)
                    assertTrue(reply.payload.copyToByteArray().contentEquals(payload))
                    serverTask.get(5, TimeUnit.SECONDS)
                }
            }
        }
    }

    @Test
    fun `PortalRuntimeOptions composes restartBudget submissionLimits and capacityBudget simultaneously`() {
        val manifest =
            PortalServiceManifest(
                serviceId = PortalServiceId("svc"),
                contractName = SampleContract::class.java.name,
                implementationName = "fixture.SampleContractImpl",
                dispatcherName = "fixture.SampleContractPortalDispatcher",
                schemaId = "schema",
                isolationGroup = "grp",
                instanceMode = PortalInstanceMode.STATELESS,
                policyProfile = "restricted",
                workerArtifact = "worker",
            )
        val config =
            PortalRuntimeConfig(
                manifests = listOf(manifest),
                workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
                limits = PortalRuntimeLimits(workers = 2),
            )
        val options =
            PortalRuntimeOptions(
                restartBudget = PortalRestartBudget(maxRestarts = 2, window = Duration.ofMinutes(1)),
                submissionLimits = PortalSubmissionLimits(maxRetainedRequestBytes = 1024L, maxRuntimeRequestBytes = 2048L),
                capacityBudget = PortalCapacityBudget(maxWorkerProcesses = 2),
                replyGroupBytes = 64L * 1024L * 1024L,
                replyRuntimeBytes = 128L * 1024L * 1024L,
            )
        val sink = PortalWorkerLogSink { _ -> }
        val builtOptions =
            PortalRuntimeOptions
                .builder()
                .restartBudget(options.restartBudget)
                .submissionLimits(options.submissionLimits)
                .capacityBudget(options.capacityBudget)
                .replyGroupBytes(options.replyGroupBytes)
                .replyRuntimeBytes(options.replyRuntimeBytes)
                .logSink(sink)
                .build()
        assertEquals(options.copy(logSink = sink), builtOptions)
        val requiredOnlyConfig = PortalRuntimeConfig(manifests = listOf(manifest), requiredLaunchProfiles = setOf("restricted"))
        assertEquals(emptyMap<String, PortalLaunchProfile>(), requiredOnlyConfig.launchProfiles)
        assertEquals(setOf("restricted"), requiredOnlyConfig.requiredLaunchProfiles)
        PortalRuntime.open(config, options).use { runtime ->
            assertEquals(1, runtime.health().size)
        }

        val tooSmallCapacity = options.copy(capacityBudget = PortalCapacityBudget(maxWorkerProcesses = 1))
        assertFailsWith<IllegalArgumentException> {
            PortalRuntime.open(config, tooSmallCapacity).close()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRuntimeOptions(replyGroupBytes = 0L)
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRuntimeOptions(replyRuntimeBytes = -1L)
        }
    }

    private fun pauseMillis(millis: Long) {
        assertEquals(false, CountDownLatch(1).await(millis, TimeUnit.MILLISECONDS))
    }

    private interface SampleContract

    private fun createSocketPair(): Pair<
        FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    > =
        NativeArena.ofConfined().use { arena ->
            val pair = arena.allocate(8)
            LinuxNative.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, pair).getOrThrow("socketpair")
            TestFileDescriptors.adopt(pair.readInt(0), FileDescriptorRole.UnixSocket) to
                TestFileDescriptors.adopt(pair.readInt(4), FileDescriptorRole.UnixSocket)
        }
}
