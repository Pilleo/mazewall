@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.BrokerCallContext
import dev.mazewall.portal.internal.DirectWorkerResources
import dev.mazewall.portal.internal.MultiplexedPool
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalWorkerLaunchHandle
import dev.mazewall.portal.internal.PortalWorkerOutput
import dev.mazewall.portal.internal.RecycleReason
import dev.mazewall.portal.internal.ResolvedCallbackBounds
import dev.mazewall.portal.internal.WorkerSlot
import dev.mazewall.portal.internal.callAdmittedWithDispatch
import dev.mazewall.portal.internal.callMultiplexedFlow
import dev.mazewall.portal.internal.markSlotProtocolViolation
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.wire.PortalCallbackDispatcher
import dev.mazewall.portal.wire.PortalCallbackOutcome
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.typedcallbacks.AssetResolver
import test.typedcallbacks.DocumentWorkerContract
import test.typedcallbacks.KeyDeniedException
import test.typedcallbacks.SigningMonitor
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import java.util.HexFormat
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine

/**
 * End-to-end Linux kernel (`LinuxKernelStrict` Landlock + `TSYNC` Seccomp), multiplexed
 * (`maxConcurrencyPerWorker = 4`), hostile-wire, and `CrossPlatformDevOnly` integration suite
 * for Portals v5 typed `@PortalCallback`.
 */
@Execution(ExecutionMode.SAME_THREAD)
internal class PortalsTypedCallbackIntegrationTest {
    private val isLinux: Boolean = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `LinuxKernelStrict worker uses allowlisted SAM and multi-method callbacks with secret isolation and declared errors`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val ungrantedSecret = Files.writeString(tempDir.resolve("host-secret.txt"), "top-secret")
        val contractJar = TypedCallbackTestFixtures.packageContractsJar(tempDir)
        val implJar = TypedCallbackTestFixtures.compileDocumentWorkerImplJar(tempDir, contractJar)
        val progress = CopyOnWriteArrayList<Int>()
        val sawContext = CopyOnWriteArrayList<Pair<Boolean, Int>>()
        val assets = mapOf("doc-1" to "hello-doc".toByteArray(StandardCharsets.UTF_8))

        isolateDocWorker(contractJar, implJar).use { portal ->
            val pid1 = portal.warmUp().workerPids.single()
            assertFalse(PortalCallbackContext.isInsideWorkerCallback())
            assertEquals(0, PortalCallbackContext.currentCallbackDepth())

            val resolver =
                AssetResolver { id ->
                    sawContext += PortalCallbackContext.isInsideWorkerCallback() to PortalCallbackContext.currentCallbackDepth()
                    assets[id] ?: error("unknown asset $id")
                }
            val monitor =
                object : SigningMonitor {
                    override fun isKeyAllowed(keyId: String): Boolean = keyId == "prod-key"

                    override fun signDigest(
                        keyId: String,
                        sha256: ByteArray,
                    ): ByteArray {
                        if (keyId != "prod-key") {
                            throw KeyDeniedException("key '$keyId' denied\r\nforged-line")
                        }
                        return "HMAC:${HexFormat.of().formatHex(sha256).take(12)}".toByteArray(StandardCharsets.UTF_8)
                    }

                    override fun onProgress(percent: Int) {
                        progress += percent
                    }
                }

            val allowed = portal.service.renderAndSign("doc-1", "prod-key", ungrantedSecret.toString(), resolver, monitor)
            assertTrue(allowed.startsWith("FS_DENIED,NET_DENIED|signed:HMAC:"), "unexpected result: $allowed")
            assertEquals(listOf(50, 100), progress.toList())
            assertEquals(listOf(true to 1), sawContext.toList())
            assertFalse(PortalCallbackContext.isInsideWorkerCallback())

            // Declared KeyDeniedException crosses to worker with control chars stripped; worker catches cleanly & stays alive!
            val denied = portal.service.renderAndSign("doc-1", "bad-key", ungrantedSecret.toString(), resolver, monitor)
            assertEquals("FS_DENIED,NET_DENIED|denied:key 'bad-key' deniedforged-line", denied)
            assertEquals(pid1, portal.health().workerPids.single())

            // Escaped/cached callback proxy invoked on later call fails inside worker with IllegalStateException
            assertEquals("hello-doc", portal.service.escapeCallback("capture") { "hello-doc".toByteArray(StandardCharsets.UTF_8) })
            val escaped = portal.service.escapeCallback("replay") { ByteArray(0) }
            assertTrue(escaped.startsWith("blocked:"), "expected escaped proxy rejection, got $escaped")
            assertEquals(pid1, portal.health().workerPids.single())
        }
    }

    @Test
    fun `enforces dual-consent maxCallbackDepth matrix and acyclic guard across sync and suspend fun`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val contractJar = TypedCallbackTestFixtures.packageContractsJar(tempDir)
        val implJar = TypedCallbackTestFixtures.compileDocumentWorkerImplJar(tempDir, contractJar)

        // Default maxCallbackDepth = 1 denies same-portal (sync & suspend) AND cross-portal calls
        isolateDocWorker(contractJar, implJar, callbackLimits = PortalCallbackLimits.defaults()).use { portalA1 ->
            isolateDocWorker(contractJar, implJar, callbackLimits = PortalCallbackLimits.builder().maxCallbackDepth(2).build()).use { portalB2 ->
                val sameSync = AtomicReference<PortalCallException?>()
                val sameSuspend = AtomicReference<PortalCallException?>()
                val crossDenied = AtomicReference<PortalCallException?>()
                val res =
                    portalA1.service.escapeCallback("capture") {
                        sameSync.set(assertThrows(PortalCallException::class.java) { portalA1.service.ping("self") })
                        sameSuspend.set(
                            assertThrows(PortalCallException::class.java) {
                                runSuspendBlocking { portalA1.service.suspendPing("self-suspend") }
                            },
                        )
                        crossDenied.set(assertThrows(PortalCallException::class.java) { portalB2.service.ping("cross") })
                        "guarded".toByteArray(StandardCharsets.UTF_8)
                    }
                assertEquals("guarded", res)
                assertEquals(PortalInvocationEvidence.NOT_STARTED, sameSync.get()?.evidence)
                assertEquals(PortalInvocationEvidence.NOT_STARTED, sameSuspend.get()?.evidence)
                assertEquals(PortalInvocationEvidence.NOT_STARTED, crossDenied.get()?.evidence)
            }
        }

        // Dual consent maxCallbackDepth = 2: A(2)->B(1) denied; A(2)->B(2) succeeds (sync & suspend); A(2)->B(2)->A(2) & ->C(2) denied
        val depth2 = PortalCallbackLimits.builder().maxCallbackDepth(2).build()
        isolateDocWorker(contractJar, implJar, callbackLimits = depth2).use { portalA ->
            isolateDocWorker(contractJar, implJar, callbackLimits = PortalCallbackLimits.defaults()).use { portalB1 ->
                isolateDocWorker(contractJar, implJar, callbackLimits = depth2).use { portalB2 ->
                    isolateDocWorker(contractJar, implJar, callbackLimits = depth2).use { portalC2 ->
                        val b1Denied = AtomicReference<PortalCallException?>()
                        val cycleDenied = AtomicReference<PortalCallException?>()
                        val depth2Denied = AtomicReference<PortalCallException?>()
                        val innerDepth = AtomicInteger(0)

                        val out =
                            runSuspendBlocking {
                                portalA.service.suspendAsk("outer") {
                                    assertEquals(1, PortalCallbackContext.currentCallbackDepth())
                                    b1Denied.set(assertThrows(PortalCallException::class.java) { portalB1.service.ping("no") })
                                    runSuspendBlocking {
                                        portalB2.service.suspendAsk("inner") {
                                            innerDepth.set(PortalCallbackContext.currentCallbackDepth())
                                            cycleDenied.set(assertThrows(PortalCallException::class.java) { portalA.service.ping("cycle") })
                                            depth2Denied.set(assertThrows(PortalCallException::class.java) { portalC2.service.ping("too-deep") })
                                            "ok-depth2"
                                        }
                                    }
                                }
                            }
                        assertEquals("suspend-ask:suspend-ask:ok-depth2", out)
                        assertEquals(2, innerDepth.get())
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, b1Denied.get()?.evidence)
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, cycleDenied.get()?.evidence)
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, depth2Denied.get()?.evidence)
                    }
                }
            }
        }
    }

    @Test
    fun `enforces per-hop reply budget, HOST_ABORT redaction and worker survival, outbound blob cleanup, and protocol violation quarantine`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val contractJar = TypedCallbackTestFixtures.packageContractsJar(tempDir)
        val implJar = TypedCallbackTestFixtures.compileDocumentWorkerImplJar(tempDir, contractJar)

        // 1. Per-hop PortalReplyBudget retirement: 64 hops within a tight 512 KiB budget succeed!
        val tightOpts = PortalRuntimeOptions(replyGroupBytes = 512L * 1024L, replyRuntimeBytes = 512L * 1024L)
        isolateDocWorker(contractJar, implJar, options = tightOpts).use { portal ->
            val total = portal.service.multiHop(64, 256) { byteArrayOf(1, 2, 3, 4) }
            assertEquals(64 * 4, total)
        }

        // 2. HOST_ABORT redaction + honest worker survival + response overflow + outbound PortalBlob masterFd cleanup + PortalProtocolViolation.report
        val smallRespLimits = PortalCallbackLimits.builder().maxCallbackResponseBytes(64).build()
        isolateDocWorker(contractJar, implJar, callbackLimits = smallRespLimits).use { portal ->
            val pidBefore = portal.warmUp().workerPids.single()

            // Undeclared host exception with sentinel secret: guest catches Throwable, yet host rethrows original exception & worker survives!
            val hostErr =
                assertThrows(IllegalStateException::class.java) {
                    portal.service.swallowHostAbort { throw IllegalStateException("SECRET_DB_PASSWORD_XYZ") }
                }
            assertEquals("SECRET_DB_PASSWORD_XYZ", hostErr.message)
            assertEquals(pidBefore, portal.health().workerPids.single())
            assertEquals("pong:alive", portal.service.ping("alive"))

            // Host response exceeding maxCallbackResponseBytes -> 0-byte HOST_ABORT, worker survives with same PID!
            assertThrows(PortalCallException::class.java) {
                portal.service.swallowHostAbort { ByteArray(1024) }
            }
            assertEquals(pidBefore, portal.health().workerPids.single())

            // Outbound PortalBlob + HOST_ABORT closes masterFd cleanly with zero FD leak & worker survives!
            val fdsBefore = countSelfFds()
            val blobAbort =
                assertThrows(IllegalStateException::class.java) {
                    portal.service.produceBlobWithCallback("abort-blob") { throw IllegalStateException("blob-abort") }.close()
                }
            assertEquals("blob-abort", blobAbort.message)
            assertEquals(pidBefore, portal.health().workerPids.single())
            assertTrue(countSelfFds() <= fdsBefore + 2, "outbound memfd leaked across HOST_ABORT (before=$fdsBefore after=${countSelfFds()})")

            // PortalProtocolViolation.report(...) inside callback (both return & throw) immediately kills worker BEFORE release!
            val deathReasons = CopyOnWriteArrayList<SlotRetirementReason>()
            portal.registerDeathListener { deathReasons.add(it.reason) }.use {
                assertThrows(PortalMalformedPayloadException::class.java) {
                    portal.service.swallowHostAbort {
                        PortalProtocolViolation.report("callback detected worker lie")
                        byteArrayOf(1)
                    }
                }
                awaitCondition(Duration.ofSeconds(10), "replacement worker ready after callback return report") {
                    portal.health().workerPids.let { it.size == 1 && it.single() != pidBefore }
                }
                val pidAfterReturnReport = portal.health().workerPids.single()
                assertNotEquals(pidBefore, pidAfterReturnReport)

                val thrownViolation =
                    assertThrows(PortalMalformedPayloadException::class.java) {
                        portal.service.swallowHostAbort {
                            PortalProtocolViolation.report("callback detected lie then threw")
                            throw IllegalArgumentException("secondary host error")
                        }
                    }
                assertTrue(thrownViolation.cause is IllegalArgumentException)
                awaitCondition(Duration.ofSeconds(10), "replacement worker ready after callback throw report") {
                    portal.health().workerPids.let { it.size == 1 && it.single() != pidAfterReturnReport }
                }
                val pidAfterThrowReport = portal.health().workerPids.single()
                assertNotEquals(pidAfterReturnReport, pidAfterThrowReport)
            }
            assertTrue(deathReasons.count { it == SlotRetirementReason.PROTOCOL_VIOLATION } >= 2, "deathReasons=$deathReasons")
            assertEquals(2L, portal.health().protocolViolationCount, "exact +1 protocolViolationCount per violation (no double counting)")
        }

        // 3. PortalCallbackLimits.disabled() rejects callback attempts fail-closed
        isolateDocWorker(contractJar, implJar, callbackLimits = PortalCallbackLimits.disabled()).use { portal ->
            assertThrows(PortalCallException::class.java) {
                portal.service.swallowHostAbort { byteArrayOf(1) }
            }
        }
    }

    @Test
    fun `inherits outer monotonic deadline across depth-2 calls and times out slow callbacks`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val contractJar = TypedCallbackTestFixtures.packageContractsJar(tempDir)
        val implJar = TypedCallbackTestFixtures.compileDocumentWorkerImplJar(tempDir, contractJar)
        val depth2 = PortalCallbackLimits.builder().maxCallbackDepth(2).build()

        isolateDocWorker(contractJar, implJar, callTimeout = Duration.ofMillis(700L), callbackLimits = depth2).use { portalA ->
            isolateDocWorker(contractJar, implJar, callTimeout = Duration.ofSeconds(30L), callbackLimits = depth2).use { portalB ->
                portalA.warmUp()
                portalB.warmUp()
                val startNs = System.nanoTime()
                val innerTimeout = AtomicReference<PortalTimeoutException?>()
                assertThrows(PortalTimeoutException::class.java) {
                    portalA.service.escapeCallback("capture") {
                        CountDownLatch(1).await(300L, TimeUnit.MILLISECONDS)
                        try {
                            portalB.service.sleepMs(2_000L).toByteArray(StandardCharsets.UTF_8)
                        } catch (timeout: PortalTimeoutException) {
                            innerTimeout.set(timeout)
                            throw timeout
                        }
                    }
                }
                val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs)
                assertTrue(elapsedMs < 3_000L, "outer 700ms deadline was reset by 30s inner portal (took ${elapsedMs}ms)")
                assertTrue(innerTimeout.get() != null, "expected nested portal B to inherit clamped outer deadline")
            }
        }

        // Slow callback exceeding outer deadline fails with PortalTimeoutException(UNKNOWN_COMPLETION)
        isolateDocWorker(contractJar, implJar, callTimeout = Duration.ofMillis(250L)).use { portal ->
            portal.warmUp()
            val timeout =
                assertThrows(PortalTimeoutException::class.java) {
                    portal.service.escapeCallback("capture") {
                        CountDownLatch(1).await(400L, TimeUnit.MILLISECONDS)
                        byteArrayOf(1)
                    }
                }
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, timeout.evidence)
        }
    }

    @Test
    fun `multiplexed maxConcurrencyPerWorker 4 and CrossPlatformDevOnly correlate concurrent multi-hop callbacks cleanly`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val contractJar = TypedCallbackTestFixtures.packageContractsJar(tempDir)
        val implJar = TypedCallbackTestFixtures.compileDocumentWorkerImplJar(tempDir, contractJar)

        for (policy in listOf(PortalContainmentPolicy.LinuxKernelStrict, PortalContainmentPolicy.CrossPlatformDevOnly)) {
            val limits =
                PortalRuntimeLimits
                    .builder()
                    .workers(1)
                    .maxAdmissions(16)
                    .callTimeout(Duration.ofSeconds(15L))
                    .build()
            val workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 4)
            isolateDocWorker(contractJar, implJar, limitsOverride = limits, workerProfile = workerProfile, policy = policy).use { portal ->
                val pidBefore = portal.warmUp().workerPids.single()
                val pool = Executors.newFixedThreadPool(8)
                try {
                    val tasks =
                        (0 until 8).map { i ->
                            Callable {
                                if (i == 3) {
                                    val err =
                                        assertThrows(IllegalStateException::class.java) {
                                            portal.service.swallowHostAbort { throw IllegalStateException("mux-abort-$i") }
                                        }
                                    assertEquals("mux-abort-$i", err.message)
                                    "aborted-$i"
                                } else {
                                    val count =
                                        portal.service.multiHop(3, 16) { arg ->
                                            if (i == 1) CountDownLatch(1).await(80L, TimeUnit.MILLISECONDS)
                                            "ok-$i-$arg".toByteArray(StandardCharsets.UTF_8)
                                        }
                                    assertTrue(count > 0)
                                    "ok-$i"
                                }
                            }
                        }
                    val results = pool.invokeAll(tasks).map { it.get(15, TimeUnit.SECONDS) }
                    assertEquals(8, results.size)
                    assertEquals("aborted-3", results[3])
                    assertEquals(pidBefore, portal.health().workerPids.single(), "multiplexed worker must survive for $policy")
                } finally {
                    pool.shutdownNow()
                }
            }
        }
    }

    @Test
    fun `hostile socket worker violating callback protocol triggers PROTOCOL_VIOLATION in both sequential and multiplexed modes`() {
        assumeTrue(isLinux)

        // 1. Unexpected CallbackYield on non-callback sequential call -> PROTOCOL_VIOLATION + PortalMalformedPayloadException
        withHostileSocketSlot { slot, peer, context, recycled ->
            val responder =
                Thread.ofVirtual().start {
                    val (req, _) = peer.receive(Deadline.afterMillis(5_000L))
                    peer.send(PortalFrame(PortalKind.CallbackYield, req.requestId, req.method, PortalPayload.wrapOwned(byteArrayOf(1)), 0), Deadline.afterMillis(5_000L))
                }
            assertThrows(PortalMalformedPayloadException::class.java) {
                callAdmittedWithDispatch(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = byteArrayOf(1),
                    fds = emptyList(),
                    decodeReply = { bytes -> bytes.size },
                    deadline = Deadline.afterMillis(5_000L),
                    replyLease = null,
                    callbackSpec = null,
                )
            }
            responder.join(5_000L)
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
            assertEquals(1, recycled.size)
        }

        // 2. Unexpected CallbackYield on non-callback multiplexed call -> PROTOCOL_VIOLATION + PortalMalformedPayloadException
        withHostileMultiplexedSlot { slot, peer, muxPool, context, recycled ->
            val responder =
                Thread.ofVirtual().start {
                    val (req, _) = peer.receive(Deadline.afterMillis(5_000L))
                    peer.send(PortalFrame(PortalKind.CallbackYield, req.requestId, req.method, PortalPayload.wrapOwned(byteArrayOf(1)), 0), Deadline.afterMillis(5_000L))
                }
            assertThrows(PortalMalformedPayloadException::class.java) {
                callMultiplexedFlow(
                    context = context,
                    muxPool = muxPool,
                    method = PortalMethod.Echo,
                    payload = byteArrayOf(1),
                    fds = emptyList(),
                    decodeReply = { _, bytes -> bytes.size },
                    deadline = Deadline.afterMillis(5_000L),
                    replyLease = null,
                    callbackSpec = null,
                )
            }
            responder.join(5_000L)
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
            assertEquals(1, recycled.size)
        }

        // 3. Forged Response after HOST_ABORT on multiplexed call -> PROTOCOL_VIOLATION + suppressed host exception!
        withHostileMultiplexedSlot { slot, peer, muxPool, context, recycled ->
            val hostSecret = IllegalStateException("MUX_HOST_SECRET")
            val responder =
                Thread.ofVirtual().start {
                    val (req, _) = peer.receive(Deadline.afterMillis(5_000L))
                    val yield1 = PortalRequestWriter().apply { varint(1) }.toByteArray()
                    peer.send(PortalFrame(PortalKind.CallbackYield, req.requestId, req.method, PortalPayload.wrapOwned(yield1), 0), Deadline.afterMillis(5_000L))
                    val (abortReply, _) = peer.receive(Deadline.afterMillis(5_000L))
                    assertEquals(PortalKind.CallbackReply, abortReply.kind)
                    // Hostile worker ignores HOST_ABORT and forges a Response!
                    peer.send(PortalFrame(PortalKind.Response, req.requestId, req.method, PortalPayload.wrapOwned("forged".toByteArray()), 0), Deadline.afterMillis(5_000L))
                }
            val ex =
                assertThrows(PortalMalformedPayloadException::class.java) {
                    callMultiplexedFlow(
                        context = context,
                        muxPool = muxPool,
                        method = PortalMethod.Echo,
                        payload = byteArrayOf(1),
                        fds = emptyList(),
                        decodeReply = { _, bytes -> String(bytes) },
                        deadline = Deadline.afterMillis(5_000L),
                        replyLease = null,
                        callbackSpec =
                            PortalCallbackSpec(
                                PortalCallbackDispatcher { reader, _ ->
                                    reader.requireExhausted()
                                    val thunk: () -> PortalCallbackOutcome = { throw hostSecret }
                                    thunk
                                },
                            ),
                    )
                }
            responder.join(5_000L)
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
            assertEquals(1, ex.suppressed.size, "host abort exception must be attached exactly once")
            assertTrue(ex.suppressed.single() === hostSecret, "original host exception must be suppressed on forgery")
            assertEquals(1, recycled.size)
        }

        // 4. Oversized CallbackYield > maxCallbackRequestBytes rejected pre-read -> EXACTLY 1 PROTOCOL_VIOLATION
        val preReadViolationCount = AtomicInteger(0)
        withHostileSocketSlot(
            callbackBounds = ResolvedCallbackBounds(maxCallbackRequestBytes = 16),
            onViolation = { preReadViolationCount.incrementAndGet() },
        ) { slot, peer, context, _ ->
            val callbackCalled = AtomicBoolean(false)
            val responder =
                Thread.ofVirtual().start {
                    val (req, _) = peer.receive(Deadline.afterMillis(5_000L))
                    peer.send(PortalFrame(PortalKind.CallbackYield, req.requestId, req.method, PortalPayload.wrapOwned(ByteArray(128)), 0), Deadline.afterMillis(5_000L))
                }
            assertThrows(PortalMalformedPayloadException::class.java) {
                callAdmittedWithDispatch(
                    context = context,
                    method = PortalMethod.Echo,
                    payload = byteArrayOf(1),
                    fds = emptyList(),
                    decodeReply = { bytes -> bytes.size },
                    deadline = Deadline.afterMillis(5_000L),
                    replyLease = null,
                    callbackSpec =
                        PortalCallbackSpec(
                            PortalCallbackDispatcher { _, _ ->
                                val thunk: () -> PortalCallbackOutcome = {
                                    callbackCalled.set(true)
                                    PortalCallbackOutcome.Ok(ByteArray(0))
                                }
                                thunk
                            },
                        ),
                )
            }
            responder.join(5_000L)
            assertFalse(callbackCalled.get())
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
            assertEquals(1, preReadViolationCount.get(), "pre-read callback header violation must be reported exactly once")
        }
    }

    private fun isolateDocWorker(
        contractJar: Path,
        implJar: Path,
        callTimeout: Duration = Duration.ofSeconds(15L),
        callbackLimits: PortalCallbackLimits = PortalCallbackLimits.defaults(),
        options: PortalRuntimeOptions = PortalRuntimeOptions(),
        limitsOverride: PortalRuntimeLimits? = null,
        workerProfile: PortalWorkerProfile = PortalWorkerProfile(),
        policy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    ): IsolatedPortal<DocumentWorkerContract> =
        Portals.isolate(
            contract = DocumentWorkerContract::class.java,
            implementationClassName = TypedCallbackTestFixtures.DOCUMENT_WORKER_IMPL,
            config =
                PortalIsolateConfig(
                    workerClasspath = TypedCallbackTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar),
                    limits =
                        limitsOverride
                            ?: PortalRuntimeLimits
                                .builder()
                                .workers(1)
                                .maxAdmissions(8)
                                .callTimeout(callTimeout)
                                .callbackLimits(callbackLimits)
                                .build(),
                    workerProfile = workerProfile,
                    options = options,
                    containmentPolicy = policy,
                ),
        )

    private fun countSelfFds(): Int = Files.list(Path.of("/proc/self/fd")).use { it.count().toInt() }

    private fun <T> runSuspendBlocking(block: suspend () -> T): T {
        val future = CompletableFuture<T>()
        block.startCoroutine(
            object : Continuation<T> {
                override val context = EmptyCoroutineContext

                override fun resumeWith(result: Result<T>) {
                    result.fold(future::complete, future::completeExceptionally)
                }
            },
        )
        return try {
            future.get(15, TimeUnit.SECONDS)
        } catch (wrapped: ExecutionException) {
            throw (wrapped.cause ?: wrapped)
        }
    }

    private fun withHostileSocketSlot(
        callbackBounds: ResolvedCallbackBounds = ResolvedCallbackBounds(),
        onViolation: () -> Unit = {},
        block: (WorkerSlot, PortalChannel, BrokerCallContext, CopyOnWriteArrayList<Pair<WorkerSlot, RecycleReason>>) -> Unit,
    ) {
        val (slot, peer) = createSocketSlotPair()
        val recycled = CopyOnWriteArrayList<Pair<WorkerSlot, RecycleReason>>()
        ProcessBroker().use { broker ->
            val context =
                BrokerCallContext(
                    broker = broker,
                    policy = PortalBrokerPolicy(),
                    nextId = AtomicInteger(1),
                    checkoutWorker = { slot },
                    returnToPoolOrDestroy = {},
                    scheduleRecycle = { s, r -> recycled.add(s to r) },
                    destroySlotNow = { s ->
                        recycled.add(s to RecycleReason.WORKER_FAILURE)
                        true
                    },
                    captureCrashReportNow = {},
                    recordTiming = {},
                    onProtocolViolation = { s, reason ->
                        onViolation()
                        markSlotProtocolViolation(s, reason)
                    },
                    callbackBounds = callbackBounds,
                )
            try {
                block(slot, peer, context, recycled)
            } finally {
                peer.retire()
                retireSlot(slot)
            }
        }
    }

    private fun withHostileMultiplexedSlot(block: (WorkerSlot, PortalChannel, MultiplexedPool, BrokerCallContext, CopyOnWriteArrayList<Pair<WorkerSlot, RecycleReason>>) -> Unit) {
        val (slot, peer) = createSocketSlotPair()
        val idle = ArrayBlockingQueue<WorkerSlot>(2)
        val tracked = Collections.newSetFromMap(ConcurrentHashMap<WorkerSlot, Boolean>())
        val recycled = CopyOnWriteArrayList<Pair<WorkerSlot, RecycleReason>>()
        idle.add(slot)
        tracked.add(slot)
        ProcessBroker().use { broker ->
            val muxPool =
                MultiplexedPool(
                    maxConcurrencyPerWorker = 2,
                    idle = idle,
                    trackedSlots = tracked,
                    rejectFailedAdmission = {},
                    isPoolDepletedInCooldown = { false },
                    scheduleRecycle = { s, r -> recycled.add(s to r) },
                    captureCrashReportNow = {},
                    onProtocolViolation = ::markSlotProtocolViolation,
                )
            muxPool.register(slot)
            val context =
                BrokerCallContext(
                    broker = broker,
                    policy = PortalBrokerPolicy(),
                    nextId = AtomicInteger(1),
                    checkoutWorker = { error("unused") },
                    returnToPoolOrDestroy = {},
                    scheduleRecycle = { s, r -> recycled.add(s to r) },
                    destroySlotNow = { true },
                    captureCrashReportNow = {},
                    recordTiming = {},
                    multiplexedPool = muxPool,
                    onProtocolViolation = ::markSlotProtocolViolation,
                )
            try {
                block(slot, peer, muxPool, context, recycled)
            } finally {
                muxPool.stopAll()
                peer.retire()
                retireSlot(slot)
            }
        }
    }

    private fun createSocketSlotPair(): Pair<WorkerSlot, PortalChannel> {
        val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-cb-int-", "portal.sock")
        val server = RealSocketManager.createUnixServer(endpoint.path)
        val client = RealSocketManager.connect(endpoint.path)
        val accepted = RealSocketManager.accept(server)
        val channel = PortalChannel(accepted, RealSocketManager)
        val peer = PortalChannel(client, RealSocketManager)
        val pump = PortalWorkerOutput(InputStream.nullInputStream())
        val handle =
            object : PortalWorkerLaunchHandle {
                override val brokerPid: Long = 7001L
                override val workerPid: Long = 7001L
                override val isolatedIdentity = null
                override val isAlive: Boolean = true
                override val output: InputStream = InputStream.nullInputStream()

                override fun exitCodeOrNull(): Int? = null

                override fun terminate(deadline: Deadline?) {}

                override fun awaitExit(
                    timeout: Long,
                    unit: TimeUnit,
                ): Boolean = true
            }
        val slot = WorkerSlot(handle, channel, server, pump, DirectWorkerResources(endpoint, null, null))
        return slot to peer
    }

    private fun retireSlot(slot: WorkerSlot) {
        slot.channel.retire()
        slot.retirement.retireServer(
            dev.mazewall.platform.fd
                .ResourceRetirement(),
            "test server",
            RealSocketManager,
            finalizeAbsent = true,
        )
        slot.pump.thread.join(1_000L)
        slot.direct?.endpoint?.retire()
    }
}
