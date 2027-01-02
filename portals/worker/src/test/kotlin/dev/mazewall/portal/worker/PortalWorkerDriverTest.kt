package dev.mazewall.portal.worker

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalIncompleteFrameException
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.io.UncheckedIOException
import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class PortalWorkerDriverTest {
    @Test
    fun `same fatal failure from transport and close keeps original identity`() {
        val fatal = AssertionError("shared transport failure")
        val driver = PortalWorkerDriver(object : PortalWorkerTransport {
            override fun receive(): PortalWorkerReceive = throw fatal

            override fun send(frame: PortalFrame) = Unit

            override fun retire(): Unit = throw fatal
        }) { _, _, _ -> ByteArray(0) }
        assertSame(fatal, assertThrows(AssertionError::class.java) { driver.run() })
        assertTrue(fatal.suppressed.isEmpty())
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    @Test
    fun `fatal receive failure transitions worker to stopped before propagation`() {
        val fatal = AssertionError("transport invariant failed")
        val driver = PortalWorkerDriver(
            transport = object : PortalWorkerTransport {
                override fun receive(): PortalWorkerReceive = throw fatal

                override fun send(frame: PortalFrame) = Unit

                override fun retire() = Unit
            },
            dispatcher = PortalWorkerDispatcher { _, _, _ -> ByteArray(0) },
        )

        assertThrows(AssertionError::class.java) { driver.run() }
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    @Test
    fun `capability and transport cleanup failures are suppressed on reflected fatal error`(
        @TempDir directory: Path,
    ) {
        Files.writeString(directory.resolve("grant"), "x")
        val capability = openCapability(directory.resolve("grant"))
        val capabilityFd = capability.borrow { it.value }
        val fatal = AssertionError("fatal guest")
        val capabilityCleanup = AssertionError("fatal capability cleanup")
        val transportCleanup = IOException("transport cleanup")
        val runtime = LinuxNative.snapshot()
        LinuxNative.setEngine(object : NativeEngine by runtime {
            override val fileSystem = object : NativeFileSystem by runtime.fileSystem {
                override fun close(
                    fd: dev.mazewall.platform.fd.FileDescriptor<*, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (fd.value == capabilityFd) throw capabilityCleanup
                    return runtime.fileSystem.close(fd)
                }
            }
        })
        val transport = FakeTransport(
            listOf(PortalWorkerReceive.Frame(request(), listOf(capability))),
            closeFailure = transportCleanup,
        )
        val driver = PortalWorkerDriver(transport) { _, _, _ -> throw InvocationTargetException(fatal) }
        try {
            assertSame(fatal, assertThrows(AssertionError::class.java) { driver.run() })
            assertEquals(0, transport.sendAttempts)
            assertEquals(listOf(capabilityCleanup, transportCleanup), fatal.suppressed.toList())
            assertEquals(PortalWorkerState.Stopped, driver.state)
        } finally {
            LinuxNative.resetToDefault()
            capability.close()
        }
    }

    @Test
    fun `reflective fatal error preserves identity sends nothing and retires transport`() {
        val fatal = AssertionError("fatal guest failure")
        val closeFailure = IOException("transport close failed")
        val transport = FakeTransport(listOf(PortalWorkerReceive.Frame(request())), closeFailure = closeFailure)
        val driver = PortalWorkerDriver(transport) { _, _, _ ->
            throw InvocationTargetException(fatal)
        }

        assertSame(fatal, assertThrows(AssertionError::class.java) { driver.run() })
        assertEquals(0, transport.sendAttempts)
        assertEquals(PortalWorkerState.Stopped, driver.state)
        assertTrue(transport.closed)
        assertTrue(fatal.suppressed.contains(closeFailure), "terminal cleanup failure must not replace fatal identity")
    }

    @Test
    fun `failed response write is terminal and never appends an error frame`() {
        val transport = FakeTransport(
            listOf(PortalWorkerReceive.Frame(request())),
            sendFailure = IOException("partial write"),
        )
        val driver = PortalWorkerDriver(transport) { _, _, _ -> byteArrayOf(1) }

        assertThrows(IOException::class.java) { driver.run() }

        assertEquals(1, transport.sendAttempts)
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("fatalEscalationCases")
    fun `fatal transport errors prioritize first fatal throwable and suppress secondary`(
        label: String,
        sendFailure: Throwable,
        closeFailure: Throwable,
        expectSendPrimary: Boolean,
    ) {
        val transport = FakeTransport(
            listOf(PortalWorkerReceive.Frame(request())),
            sendFailure = sendFailure,
            closeFailure = closeFailure,
        )
        val driver = PortalWorkerDriver(transport) { _, _, _ -> byteArrayOf(1) }

        val thrown = assertThrows(AssertionError::class.java) { driver.run() }
        val expectedPrimary = if (expectSendPrimary) sendFailure else closeFailure
        val expectedSuppressed = if (expectSendPrimary) closeFailure else sendFailure

        assertSame(expectedPrimary, thrown, label)
        assertEquals(listOf(expectedSuppressed), thrown.suppressed.toList(), label)
        assertEquals(1, transport.sendAttempts, label)
        assertEquals(1, transport.closeAttempts, label)
        assertEquals(PortalWorkerState.Stopped, driver.state, label)
    }

    @Test
    fun `idle timeout continues but partial frame timeout terminates`() {
        val transport = FakeTransport(
            listOf(PortalWorkerReceive.Idle, PortalWorkerReceive.Failure(PortalIncompleteFrameException())),
        )
        val driver = PortalWorkerDriver(transport) { _, _, _ -> ByteArray(0) }

        assertThrows(PortalIncompleteFrameException::class.java) { driver.run() }

        assertEquals(PortalWorkerState.Stopped, driver.state)
        assertEquals(2, transport.receiveAttempts)
    }

    @Test
    fun `reflective guest failure is unwrapped at the single dispatch boundary`() {
        val transport = FakeTransport(listOf(PortalWorkerReceive.Frame(request()), PortalWorkerReceive.PeerClosed))
        val driver = PortalWorkerDriver(transport) { _, _, _ ->
            throw InvocationTargetException(IllegalArgumentException("guest boom"))
        }

        driver.run()

        assertEquals(1, transport.sent.size)
        assertEquals(PortalKind.Error, transport.sent.single().kind)
        val decoded =
            PortalRemoteFailureCodec.decode(
                transport.sent
                    .single()
                    .payload
                    .copyToByteArray(),
            )
        assertEquals(IllegalArgumentException::class.java.name, decoded.type)
        assertEquals("guest boom", decoded.message)
        assertTrue(decoded.stackSummary.isNotEmpty(), "expected sanitized stack frames")
        assertTrue(decoded.stackSummary.size <= PortalRemoteFailureCodec.MAX_STACK_FRAMES)
    }

    @Test
    fun `malformed generated request ends worker without business error reply and retires capabilities once`(
        @TempDir directory: Path,
    ) {
        Files.writeString(directory.resolve("grant"), "x")
        val capability = openCapability(directory.resolve("grant"))
        val malformed = PortalMalformedPayloadException("trailing payload bytes", "fixture.Service.op")
        val transport = FakeTransport(listOf(PortalWorkerReceive.Frame(request(listOf(capability)), listOf(capability))))
        val driver = PortalWorkerDriver(transport) { _, _, _ ->
            throw InvocationTargetException(malformed)
        }

        val thrown = assertThrows(PortalMalformedPayloadException::class.java) { driver.run() }

        assertSame(malformed, thrown)
        assertEquals(0, transport.sendAttempts)
        assertEquals(PortalWorkerState.Stopped, driver.state)
        assertTrue(transport.closed)
        assertThrows(IllegalStateException::class.java) { capability.borrow { it.value } }
    }

    @Test
    fun `bounded reply encoding failure produces error frame and keeps worker alive for next request`() {
        val transport =
            FakeTransport(
                listOf(
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload(ByteArray(0)), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 2, PortalMethod.Echo, PortalPayload(ByteArray(0)), 0)),
                    PortalWorkerReceive.PeerClosed,
                ),
            )
        var calls = 0
        val driver =
            PortalWorkerDriver(transport) { _, _, _ ->
                calls++
                if (calls == 1) {
                    val writer = PortalRequestWriter(maxBytes = 16)
                    writer.string("this reply exceeds 16 bytes")
                    writer.toByteArray()
                } else {
                    byteArrayOf(42)
                }
            }

        driver.run()

        assertEquals(2, calls)
        assertEquals(2, transport.sent.size)
        assertEquals(PortalKind.Error, transport.sent[0].kind)
        val remote = PortalRemoteFailureCodec.decode(transport.sent[0].payload.copyToByteArray())
        assertEquals(PortalCallException::class.java.name, remote.type)
        assertTrue(remote.message.contains("exceed"), remote.message)
        assertEquals(PortalKind.Response, transport.sent[1].kind)
        assertArrayEquals(byteArrayOf(42), transport.sent[1].payload.copyToByteArray())
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    @Test
    fun `maxConcurrency rejects values below one and parseMaxConcurrency accepts valid args`() {
        val transport = FakeTransport(emptyList())
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerDriver(transport, { _, _, _ -> ByteArray(0) }, maxConcurrency = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerDriver(transport, { _, _, _ -> ByteArray(0) }, maxConcurrency = -2)
        }
        assertEquals(1, PortalWorkerMain.parseMaxConcurrency(arrayOf("/tmp/portal.sock")))
        assertEquals(8, PortalWorkerMain.parseMaxConcurrency(arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_MAX_CONCURRENCY, "8")))
    }

    @ParameterizedTest(name = "invalid parseMaxConcurrency: {0}")
    @MethodSource("invalidMaxConcurrencyArgs")
    fun `parseMaxConcurrency rejects invalid flag arguments`(
        label: String,
        args: Array<String>,
    ) {
        assertThrows(IllegalArgumentException::class.java, { PortalWorkerMain.parseMaxConcurrency(args) }, label)
    }

    @Test
    fun `multiplexed driver dispatches four concurrent requests with idle tick and synchronized sends`() {
        val frames =
            listOf(PortalWorkerReceive.Idle) +
                (1..4).map { id ->
                    PortalWorkerReceive.Frame(
                        PortalFrame(PortalKind.Request, id, PortalMethod.Echo, PortalPayload(byteArrayOf(id.toByte())), 0),
                    )
                } +
                PortalWorkerReceive.Frame(
                    PortalFrame(PortalKind.Request, 5, PortalMethod.Echo, PortalPayload(byteArrayOf(5)), 0),
                ) +
                PortalWorkerReceive.PeerClosed
        val transport = ConcurrentFakeTransport(frames)
        val firstFourEntered = CountDownLatch(4)
        val concurrentSending = AtomicInteger(0)
        val maxConcurrentSends = AtomicInteger(0)
        transport.onSend = {
            val active = concurrentSending.incrementAndGet()
            maxConcurrentSends.accumulateAndGet(active, ::maxOf)
            try {
                assertFalse(CountDownLatch(1).await(5, TimeUnit.MILLISECONDS))
            } finally {
                concurrentSending.decrementAndGet()
            }
        }
        val driver =
            PortalWorkerDriver(
                transport = transport,
                dispatcher = { _, payload, _ ->
                    if (payload[0].toInt() <= 4) {
                        firstFourEntered.countDown()
                        check(firstFourEntered.await(5, TimeUnit.SECONDS))
                    }
                    payload
                },
                maxConcurrency = 4,
            )

        driver.run()

        assertEquals(PortalWorkerState.Stopped, driver.state)
        assertEquals(1, maxConcurrentSends.get())
        assertEquals((1..5).toSet(), transport.sent.map(PortalFrame::requestId).toSet())
        assertTrue(transport.sent.all { it.kind == PortalKind.Response && it.fdCount == 0 })
        assertEquals(transport.sent.map { it.requestId.toByte() }.toSet(), transport.sent.map { it.payload.copyToByteArray().single() }.toSet())
    }

    @Test
    fun `multiplexed driver encodes business exception as Error frame and preserves sibling`() {
        val transport =
            ConcurrentFakeTransport(
                listOf(
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload(byteArrayOf(1)), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 2, PortalMethod.Echo, PortalPayload(byteArrayOf(2)), 0)),
                    PortalWorkerReceive.PeerClosed,
                ),
            )
        val driver =
            PortalWorkerDriver(
                transport = transport,
                dispatcher = { _, payload, _ ->
                    if (payload[0].toInt() == 1) throw IllegalArgumentException("mux boom")
                    payload
                },
                maxConcurrency = 2,
            )

        driver.run()

        val byId = transport.sent.associateBy(PortalFrame::requestId)
        assertEquals(2, byId.size)
        assertEquals(PortalKind.Error, byId.getValue(1).kind)
        assertEquals(0, byId.getValue(1).fdCount)
        assertEquals("mux boom", PortalRemoteFailureCodec.decode(byId.getValue(1).payload.copyToByteArray()).message)
        assertEquals(PortalKind.Response, byId.getValue(2).kind)
        assertArrayEquals(byteArrayOf(2), byId.getValue(2).payload.copyToByteArray())
    }

    @Test
    fun `multiplexed driver closes capabilities and stops on non-request frame`(
        @TempDir directory: Path,
    ) {
        Files.writeString(directory.resolve("grant"), "x")
        val capability = openCapability(directory.resolve("grant"))
        val transport =
            ConcurrentFakeTransport(
                listOf(
                    PortalWorkerReceive.Frame(
                        PortalFrame(PortalKind.Response, 9, PortalMethod.Echo, PortalPayload(ByteArray(0)), 0),
                        listOf(capability),
                    ),
                ),
            )
        val driver = PortalWorkerDriver(transport, { _, _, _ -> ByteArray(0) }, maxConcurrency = 2)

        driver.run()

        assertEquals(PortalWorkerState.Stopped, driver.state)
        assertEquals(0, transport.sent.size)
        assertTrue(transport.retired.get())
        assertThrows(IllegalStateException::class.java) { capability.borrow { it.value } }
    }

    @ParameterizedTest(name = "multiplexed escalates {0}")
    @MethodSource("multiplexedEscalationFailures")
    fun `multiplexed driver escalates fatal error and malformed request while closing capabilities`(
        label: String,
        failure: Throwable,
        @TempDir directory: Path,
    ) {
        Files.writeString(directory.resolve("grant"), "x")
        val cap = openCapability(directory.resolve("grant"))
        val transport =
            ConcurrentFakeTransport(
                listOf(PortalWorkerReceive.Frame(request(listOf(cap)), listOf(cap))),
            )
        val driver = PortalWorkerDriver(transport, { _, _, _ -> throw failure }, maxConcurrency = 2)
        assertSame(failure, assertThrows(failure::class.java, { driver.run() }, label))
        assertEquals(0, transport.sent.size, label)
        assertEquals(PortalWorkerState.Stopped, driver.state, label)
        assertThrows(IllegalStateException::class.java, { cap.borrow { it.value } }, label)
    }

    @Test
    fun `multiplexed driver propagates receive and send transport failures`() {
        val receiveFailure = IOException("mux read broken")
        val failingReceive = ConcurrentFakeTransport(listOf(PortalWorkerReceive.Failure(receiveFailure)))
        val receiveDriver = PortalWorkerDriver(failingReceive, { _, _, _ -> ByteArray(0) }, maxConcurrency = 2)
        assertSame(receiveFailure, assertThrows(IOException::class.java) { receiveDriver.run() })
        assertEquals(PortalWorkerState.Stopped, receiveDriver.state)

        val sendFailure = IOException("mux write broken")
        val failingSend =
            ConcurrentFakeTransport(
                listOf(PortalWorkerReceive.Frame(request()), PortalWorkerReceive.PeerClosed),
                sendFailure = sendFailure,
            )
        val sendDriver = PortalWorkerDriver(failingSend, { _, _, _ -> byteArrayOf(1) }, maxConcurrency = 2)
        assertSame(sendFailure, assertThrows(IOException::class.java) { sendDriver.run() })
        assertEquals(PortalWorkerState.Stopped, sendDriver.state)
        assertTrue(failingSend.retired.get())
    }

    @Test
    fun `multiplexed driver fails worker closed when reply frame construction throws`() {
        val transport = ConcurrentFakeTransport(listOf(PortalWorkerReceive.Frame(request()), PortalWorkerReceive.PeerClosed))
        val driver = PortalWorkerDriver(transport, { _, _, _ -> ByteArray(PortalFrame.MAX_PAYLOAD + 1) }, maxConcurrency = 2)

        assertThrows(IllegalArgumentException::class.java) { driver.run() }

        assertEquals(0, transport.sent.size)
        assertTrue(transport.retired.get())
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    @OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
    @Test
    fun `driver closes auxiliary PortalBlob scope before closing adopted capabilities on sequential and multiplexed dispatch`() {
        val events = CopyOnWriteArrayList<String>()
        val blob1 =
            dev.mazewall.portal.PortalBlob
                .fromBytes(byteArrayOf(1, 2, 3))
        val blob2 =
            dev.mazewall.portal.PortalBlob
                .fromBytes(byteArrayOf(4, 5, 6))
        val capPath1 = Files.createTempFile("worker-aux-1-", ".txt")
        val capPath2 = Files.createTempFile("worker-aux-2-", ".txt")
        try {
            val cap1 = openCapability(capPath1)
            val seqTransport = FakeTransport(listOf(PortalWorkerReceive.Frame(request(listOf(cap1)), listOf(cap1)), PortalWorkerReceive.PeerClosed))
            val seqDriver =
                PortalWorkerDriver(seqTransport) { _, _, _ ->
                    assertTrue(
                        dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
                            .registerIfScoped(blob1),
                    )
                    events += "dispatch-seq"
                    "ok".encodeToByteArray()
                }
            seqDriver.run()
            assertEquals(1, seqTransport.sent.size)
            assertThrows(IllegalStateException::class.java) { blob1.asReadOnlyByteBuffer() }
            assertThrows(IllegalStateException::class.java) { cap1.sizeBytes() }

            val cap2 = openCapability(capPath2)
            val muxTransport = ConcurrentFakeTransport(listOf(PortalWorkerReceive.Frame(request(listOf(cap2)), listOf(cap2)), PortalWorkerReceive.PeerClosed))
            val muxDriver =
                PortalWorkerDriver(
                    muxTransport,
                    { _, _, _ ->
                        assertTrue(
                            dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
                                .registerIfScoped(blob2),
                        )
                        events += "dispatch-mux"
                        throw IllegalStateException("boom")
                    },
                    maxConcurrency = 2,
                )
            muxDriver.run()
            assertEquals(1, muxTransport.sent.size)
            assertEquals(PortalKind.Error, muxTransport.sent.single().kind)
            assertThrows(IllegalStateException::class.java) { blob2.asReadOnlyByteBuffer() }
            assertThrows(IllegalStateException::class.java) { cap2.sizeBytes() }
            assertEquals(listOf("dispatch-seq", "dispatch-mux"), events.toList())
        } finally {
            Files.deleteIfExists(capPath1)
            Files.deleteIfExists(capPath2)
        }
    }

    @Test
    fun `error frames shed trailing stackSummary frames to fit sendPayloadLimit`() {
        val transport =
            FakeTransport(
                receives = listOf(PortalWorkerReceive.Frame(request()), PortalWorkerReceive.PeerClosed),
                sendPayloadLimit = 512,
            )
        val driver =
            PortalWorkerDriver(
                transport = transport,
                dispatcher = { _, _, _ ->
                    val ex = IllegalStateException("fixture rejection")
                    ex.stackTrace =
                        Array(16) { idx ->
                            StackTraceElement(
                                "dev.mazewall.example.VeryLongClassNameForStackFrameTruncationTest$idx",
                                "veryLongMethodName$idx",
                                "VeryLongFileName$idx.kt",
                                idx + 1,
                            )
                        }
                    throw ex
                },
            )
        driver.run()
        assertEquals(1, transport.sent.size)
        val frame = transport.sent.single()
        assertEquals(PortalKind.Error, frame.kind)
        val bytes = frame.payload.copyToByteArray()
        assertTrue(bytes.size <= 512, "error payload exceeded 512 bytes: ${bytes.size}")
        val decoded = dev.mazewall.portal.spi.PortalRemoteFailureCodec
            .decode(bytes)
        assertEquals("java.lang.IllegalStateException", decoded.type)
        assertEquals("fixture rejection", decoded.message)
        assertTrue(decoded.stackSummary.size < 16, "expected trailing frames to be shed")
    }

    @Test
    fun `error frames truncate multi-byte messages cleanly when frames alone are insufficient`() {
        val transport =
            FakeTransport(
                receives = listOf(PortalWorkerReceive.Frame(request()), PortalWorkerReceive.PeerClosed),
                sendPayloadLimit = 96,
            )
        val driver =
            PortalWorkerDriver(
                transport = transport,
                dispatcher = { _, _, _ ->
                    throw IllegalStateException("😀".repeat(60))
                },
            )
        driver.run()
        val bytes = transport.sent
            .single()
            .payload
            .copyToByteArray()
        assertTrue(bytes.size <= 96, "error payload exceeded 96 bytes: ${bytes.size}")
        val decoded = dev.mazewall.portal.spi.PortalRemoteFailureCodec
            .decode(bytes)
        assertTrue(decoded.stackSummary.isEmpty())
        assertTrue(decoded.message.length < 120, "expected message to be truncated")
        assertTrue(
            decoded.message.isEmpty() || !Character.isHighSurrogate(decoded.message.last()),
            "expected no dangling high surrogate",
        )
    }

    @ParameterizedTest(name = "containment init error marshals as Error frame: {0}")
    @MethodSource("containmentInitErrorCases")
    fun `containment ExceptionInInitializerError and follow-up NoClassDefFoundError marshal as Error frame and keep worker alive`(
        label: String,
        failure: Throwable,
    ) {
        val transport =
            FakeTransport(
                listOf(
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload(ByteArray(0)), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 2, PortalMethod.Echo, PortalPayload(ByteArray(0)), 0)),
                    PortalWorkerReceive.PeerClosed,
                ),
            )
        var calls = 0
        val driver =
            PortalWorkerDriver(transport) { _, _, _ ->
                calls++
                if (calls == 1) throw InvocationTargetException(failure)
                byteArrayOf(7)
            }
        driver.run()
        assertEquals(2, calls, "worker must survive $label and serve next request")
        assertEquals(2, transport.sent.size)
        assertEquals(PortalKind.Error, transport.sent[0].kind)
        val decoded = PortalRemoteFailureCodec.decode(transport.sent[0].payload.copyToByteArray())
        assertEquals(failure::class.java.name, decoded.type)
        assertTrue(decoded.message.isNotBlank(), "expected non-blank remote message for $label")
        assertEquals(PortalKind.Response, transport.sent[1].kind)
        assertArrayEquals(byteArrayOf(7), transport.sent[1].payload.copyToByteArray())
    }

    @ParameterizedTest(name = "fatal VM/init error propagates: {0}")
    @MethodSource("genuineFatalErrorCases")
    fun `genuine VM errors and non-containment init errors still propagate fatally`(
        label: String,
        fatal: Error,
    ) {
        val transport = FakeTransport(listOf(PortalWorkerReceive.Frame(request()), PortalWorkerReceive.PeerClosed))
        val driver = PortalWorkerDriver(transport) { _, _, _ -> throw InvocationTargetException(fatal) }
        val thrown = assertThrows(Error::class.java) { driver.run() }
        assertSame(fatal, thrown, "genuine fatal error must propagate unchanged: $label")
        assertEquals(0, transport.sendAttempts, "must not send error frame for fatal $label")
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    companion object {
        @JvmStatic
        fun fatalEscalationCases(): List<Arguments> =
            listOf(
                Arguments.of(
                    "fatal reply failure remains primary and suppresses transport cleanup",
                    AssertionError("fatal reply write"),
                    IOException("transport cleanup"),
                    true,
                ),
                Arguments.of(
                    "fatal transport close outranks ordinary reply failure",
                    IOException("partial reply write"),
                    AssertionError("transport close invariant failed"),
                    false,
                ),
                Arguments.of(
                    "first fatal transport failure outranks a distinct fatal close failure",
                    AssertionError("reply write invariant failed"),
                    AssertionError("transport close invariant failed"),
                    true,
                ),
            )

        @JvmStatic
        fun invalidMaxConcurrencyArgs(): List<Arguments> =
            listOf(
                Arguments.of("missing value", arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_MAX_CONCURRENCY)),
                Arguments.of("zero", arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_MAX_CONCURRENCY, "0")),
                Arguments.of("negative", arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_MAX_CONCURRENCY, "-1")),
                Arguments.of("leading zero", arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_MAX_CONCURRENCY, "08")),
                Arguments.of("non-numeric", arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_MAX_CONCURRENCY, "abc")),
                Arguments.of(
                    "duplicate flag",
                    arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_MAX_CONCURRENCY, "2", PortalWorkerArgs.WORKER_MAX_CONCURRENCY, "4"),
                ),
            )

        @JvmStatic
        fun multiplexedEscalationFailures(): List<Arguments> =
            listOf(
                Arguments.of("AssertionError", AssertionError("mux fatal")),
                Arguments.of("PortalMalformedPayloadException", PortalMalformedPayloadException("bad mux input")),
            )

        @JvmStatic
        fun containmentInitErrorCases(): List<Arguments> {
            val recordedInitError =
                ExceptionInInitializerError(IOException("Operation not permitted")).apply {
                    stackTrace = arrayOf(StackTraceElement("com.example.FakeContainmentNet", "<clinit>", "FakeContainmentNet.java", 12))
                }
            val cachedHotspotFollowUp =
                NoClassDefFoundError("Could not initialize class com.example.FakeContainmentNet").apply {
                    initCause(ExceptionInInitializerError("Exception java.lang.ExceptionInInitializerError [in thread \"main\"]"))
                }
            return listOf(
                Arguments.of("recordedInitError", recordedInitError),
                Arguments.of("cachedHotspotFollowUp", cachedHotspotFollowUp),
                Arguments.of("UncheckedIOException EPERM", ExceptionInInitializerError(UncheckedIOException(IOException("socket EPERM")))),
                Arguments.of("SecurityException seccomp denied", ExceptionInInitializerError(SecurityException("seccomp denied"))),
                Arguments.of(
                    "sun.nio.ch.Net EPERM",
                    NoClassDefFoundError("Could not initialize class sun.nio.ch.Net").apply {
                        initCause(ExceptionInInitializerError(IOException("Operation not permitted")))
                    },
                ),
            )
        }

        @JvmStatic
        fun genuineFatalErrorCases(): List<Arguments> =
            listOf(
                Arguments.of("OutOfMemoryError", OutOfMemoryError("oom")),
                Arguments.of("StackOverflowError", StackOverflowError("stack")),
                Arguments.of("AssertionError", AssertionError("bug")),
                Arguments.of("bare ExceptionInInitializerError", ExceptionInInitializerError()),
                Arguments.of("IllegalStateException in clinit", ExceptionInInitializerError(IllegalStateException("bad static init"))),
                Arguments.of("OOM in clinit", ExceptionInInitializerError(OutOfMemoryError("oom in clinit"))),
                Arguments.of("MissingClass", NoClassDefFoundError("com/example/MissingClass")),
                Arguments.of("UnrecordedFatalInit", NoClassDefFoundError("Could not initialize class com.example.UnrecordedFatalInit")),
            )
    }

    private fun request(capabilities: List<Capability.ReadFd> = emptyList()) = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, PortalPayload(ByteArray(0)), capabilities.size)

    private fun openCapability(path: Path): Capability.ReadFd =
        NativeArena.ofConfined().use { arena ->
            val raw = LinuxNative.fileSystem
                .open(
                    arena.allocateFrom(path.toAbsolutePath().toString()),
                    OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC),
                ).getOrThrow("open worker test capability")
            Capability.readFd(TestFileDescriptors.adopt(raw.toInt(), FileDescriptorRole.Granted))
        }

    private class FakeTransport(
        receives: List<PortalWorkerReceive>,
        private val sendFailure: Throwable? = null,
        private val closeFailure: Throwable? = null,
        private val sendPayloadLimit: Int = PortalFrame.MAX_PAYLOAD,
    ) : PortalWorkerTransport {
        private val remaining = ArrayDeque(receives)
        val sent = mutableListOf<PortalFrame>()
        var sendAttempts = 0
        var receiveAttempts = 0
        var closeAttempts = 0
        val closed: Boolean get() = closeAttempts > 0

        override fun receive(): PortalWorkerReceive {
            receiveAttempts++
            return remaining.removeFirstOrNull() ?: PortalWorkerReceive.PeerClosed
        }

        override fun send(frame: PortalFrame) {
            sendAttempts++
            sendFailure?.let { throw it }
            sent += frame
        }

        override fun maxSendPayloadBytes(): Int = sendPayloadLimit

        override fun retire() {
            closeAttempts++
            closeFailure?.let { throw it }
        }
    }

    private class ConcurrentFakeTransport(
        receives: List<PortalWorkerReceive>,
        private val sendFailure: Throwable? = null,
    ) : PortalWorkerTransport {
        private val remaining = LinkedBlockingQueue(receives)
        val sent = CopyOnWriteArrayList<PortalFrame>()
        val retired = AtomicBoolean(false)
        var onSend: () -> Unit = {}

        override fun receive(): PortalWorkerReceive = if (retired.get()) PortalWorkerReceive.PeerClosed else remaining.poll() ?: PortalWorkerReceive.PeerClosed

        override fun send(frame: PortalFrame) {
            onSend()
            sendFailure?.let { throw it }
            sent.add(frame)
        }

        override fun retire() {
            retired.set(true)
        }
    }
}
