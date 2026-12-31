@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.worker

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalCallbackAbortedException
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class PortalWorkerCallbackTest {
    private fun callbackDispatcher(
        supports: Boolean = true,
        block: (PortalMethod, ByteArray, List<Capability.ReadFd>, PortalWorkerCallbackSink?) -> ByteArray,
    ): PortalWorkerDispatcher =
        object : PortalWorkerDispatcher {
            override fun supportsCallbacks(method: PortalMethod): Boolean = supports

            override fun dispatch(
                method: PortalMethod,
                payload: ByteArray,
                capabilities: List<Capability.ReadFd>,
            ): ByteArray = block(method, payload, capabilities, null)

            override fun dispatchWithCallbacks(
                method: PortalMethod,
                payload: ByteArray,
                capabilities: List<Capability.ReadFd>,
                callbackSink: PortalWorkerCallbackSink?,
            ): ByteArray = block(method, payload, capabilities, callbackSink)
        }

    private fun okStringReply(
        seq: Int,
        value: String,
    ): ByteArray {
        val body = PortalRequestWriter().apply { string(value) }.toByteArray()
        return PortalCallbackWire.encodeOkReply(seq, body, PortalCallbackLimits.DEFAULT_MAX_CALLBACK_RESPONSE_BYTES)
    }

    private fun invokeStringCallback(
        sink: PortalWorkerCallbackSink,
        arg: String,
        declared: Array<Class<out Throwable>>? = null,
    ): String {
        val writer = sink.newRequestWriter(slotIndex = 0, methodIndex = 0)
        writer.string(arg)
        val reader = sink.invoke(writer, declared)
        return reader.string().also { reader.requireExhausted() }
    }

    @Test
    fun `worker machine handles callback yield and reply transitions exhaustively`() {
        val request = PortalFrame(PortalKind.Request, 5, PortalMethod.Echo, byteArrayOf(1), 0)
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerState.Dispatching(request, callbackHops = -1) }
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerState.AwaitingCallbackReply(request, callbackHops = -1) }
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerEvent.CallbackRequested(PortalPayload(ByteArray(0)), maxCallbackHops = -1) }

        val yieldBad = PortalFrame(PortalKind.CallbackYield, 5, PortalMethod.Echo, ByteArray(0), 0)
        val replyBad = PortalFrame(PortalKind.CallbackReply, 5, PortalMethod.Echo, ByteArray(0), 0)
        assertInstanceOf(PortalWorkerTransition.ProtocolViolation::class.java, PortalWorkerMachine.evaluate(PortalWorkerState.AwaitingRequest, PortalWorkerEvent.FrameReceived(yieldBad)))
        assertInstanceOf(PortalWorkerTransition.ProtocolViolation::class.java, PortalWorkerMachine.evaluate(PortalWorkerState.AwaitingRequest, PortalWorkerEvent.FrameReceived(replyBad)))
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(PortalWorkerState.AwaitingRequest, PortalWorkerEvent.CallbackRequested(PortalPayload(ByteArray(0)))),
        )
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(PortalWorkerState.AwaitingRequest, PortalWorkerEvent.CallbackReplyReceived(replyBad)),
        )

        val dispatching = PortalWorkerState.Dispatching(request, callbackHops = 0)
        assertInstanceOf(PortalWorkerTransition.ProtocolViolation::class.java, PortalWorkerMachine.evaluate(dispatching, PortalWorkerEvent.CallbackReplyReceived(replyBad)))

        val sendYield =
            assertInstanceOf(
                PortalWorkerTransition.Send::class.java,
                PortalWorkerMachine.evaluate(dispatching, PortalWorkerEvent.CallbackRequested(PortalPayload(byteArrayOf(7)), maxCallbackHops = 1)),
            )
        assertEquals(PortalKind.CallbackYield, sendYield.frame.kind)
        assertEquals(0, sendYield.frame.fdCount)
        val awaiting = assertInstanceOf(PortalWorkerState.AwaitingCallbackReply::class.java, sendYield.state)
        assertEquals(1, awaiting.callbackHops)

        assertEquals(awaiting, PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.IdleTick).state)
        assertInstanceOf(PortalWorkerTransition.Close::class.java, PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.PeerClosed))
        assertInstanceOf(PortalWorkerTransition.Close::class.java, PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.FatalFailure))
        assertInstanceOf(PortalWorkerTransition.Close::class.java, PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.FatalDispatchFailed))
        assertInstanceOf(PortalWorkerTransition.ProtocolViolation::class.java, PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.FrameReceived(request)))
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.CallbackRequested(PortalPayload(ByteArray(0)))),
        )
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.CallbackReplyReceived(PortalFrame(PortalKind.CallbackReply, 9, PortalMethod.Echo, ByteArray(0), 0))),
        )
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.CallbackReplyReceived(PortalFrame(PortalKind.CallbackReply, 5, PortalMethod.Checksum, ByteArray(0), 0))),
        )
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.CallbackReplyReceived(PortalFrame(PortalKind.Response, 5, PortalMethod.Echo, ByteArray(0), 0))),
        )

        val resumed = assertInstanceOf(PortalWorkerState.Dispatching::class.java, PortalWorkerMachine.evaluate(awaiting, PortalWorkerEvent.CallbackReplyReceived(replyBad)).state)
        assertEquals(1, resumed.callbackHops)
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(resumed, PortalWorkerEvent.CallbackRequested(PortalPayload(ByteArray(0)), maxCallbackHops = 1)),
        )

        val sending = PortalWorkerState.SendingReply(request, PortalFrame(PortalKind.Response, 5, PortalMethod.Echo, ByteArray(0), 0))
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(sending, PortalWorkerEvent.CallbackRequested(PortalPayload(ByteArray(0)))),
        )
        assertInstanceOf(
            PortalWorkerTransition.ProtocolViolation::class.java,
            PortalWorkerMachine.evaluate(sending, PortalWorkerEvent.CallbackReplyReceived(replyBad)),
        )
        assertInstanceOf(
            PortalWorkerTransition.PostTerminalObservation::class.java,
            PortalWorkerMachine.evaluate(PortalWorkerState.Stopped, PortalWorkerEvent.CallbackReplyReceived(replyBad)),
        )
    }

    @Test
    fun `sequential driver round-trips multi-hop callbacks, declared errors, HOST_ABORT, and invalidates escaped sink`() {
        val req1 = PortalFrame(PortalKind.Request, 12, PortalMethod.Echo, "multi".toByteArray(StandardCharsets.UTF_8), 0)
        val req2 = PortalFrame(PortalKind.Request, 13, PortalMethod.Echo, "abort".toByteArray(StandardCharsets.UTF_8), 0)
        val req3 = PortalFrame(PortalKind.Request, 14, PortalMethod.Echo, "escape".toByteArray(StandardCharsets.UTF_8), 0)
        val escapedSink = AtomicReference<PortalWorkerCallbackSink?>()
        val transport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(req1),
                    PortalWorkerReceive.Idle,
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.CallbackReply, 12, PortalMethod.Echo, okStringReply(1, "r1"), 0)),
                    PortalWorkerReceive.Frame(
                        PortalFrame(
                            PortalKind.CallbackReply,
                            12,
                            PortalMethod.Echo,
                            PortalCallbackWire.encodeDeclaredErrorReply(2, 0, "denied-key", 1024),
                            0,
                        ),
                    ),
                    PortalWorkerReceive.Frame(req2),
                    PortalWorkerReceive.Frame(
                        PortalFrame(PortalKind.CallbackReply, 13, PortalMethod.Echo, PortalCallbackWire.encodeHostAbortReply(1), 0),
                    ),
                    PortalWorkerReceive.Frame(req3),
                    PortalWorkerReceive.PeerClosed,
                ),
            )
        val driver =
            PortalWorkerDriver(
                transport = transport,
                dispatcher =
                    callbackDispatcher { _, payload, _, sink ->
                        val cmd = String(payload, StandardCharsets.UTF_8)
                        val activeSink = requireNotNull(sink)
                        when (cmd) {
                            "multi" -> {
                                escapedSink.set(activeSink)
                                val a = invokeStringCallback(activeSink, "q1")
                                val err =
                                    assertThrows(IOException::class.java) {
                                        invokeStringCallback(activeSink, "q2", arrayOf(IOException::class.java))
                                    }
                                "$a|${err.message}".toByteArray(StandardCharsets.UTF_8)
                            }
                            "abort" -> {
                                // Guest maliciously catches Throwable after HOST_ABORT; driver MUST still emit HOST_ABORT ack!
                                try {
                                    invokeStringCallback(activeSink, "trigger-abort")
                                } catch (e: Throwable) {
                                    assertInstanceOf(PortalCallbackAbortedException::class.java, e)
                                }
                                "forged-success".toByteArray(StandardCharsets.UTF_8)
                            }
                            "escape" -> {
                                val escaped = assertThrows(IllegalStateException::class.java) {
                                    escapedSink.get()!!.newRequestWriter(0, 0)
                                }
                                assertTrue(escaped.message.orEmpty().contains("closed"))
                                "escaped-blocked".toByteArray(StandardCharsets.UTF_8)
                            }
                            else -> error("unexpected cmd $cmd")
                        }
                    },
            )

        driver.run()

        // req1: 2 CallbackYield + Response; req2: 1 CallbackYield + HOST_ABORT Error ack; req3: Response
        assertEquals(6, transport.sent.size)
        assertEquals(PortalKind.CallbackYield, transport.sent[0].kind)
        assertEquals(PortalKind.CallbackYield, transport.sent[1].kind)
        assertEquals(PortalKind.Response, transport.sent[2].kind)
        assertArrayEquals("r1|denied-key".toByteArray(StandardCharsets.UTF_8), transport.sent[2].payload.copyToByteArray())
        assertEquals(PortalKind.CallbackYield, transport.sent[3].kind)
        assertEquals(PortalKind.Error, transport.sent[4].kind)
        val ack = PortalRemoteFailureCodec.decode(transport.sent[4].payload.copyToByteArray())
        assertEquals(PortalCallbackWire.HOST_ABORT_ACK_TYPE, ack.type)
        assertEquals(PortalKind.Response, transport.sent[5].kind)
        assertArrayEquals("escaped-blocked".toByteArray(StandardCharsets.UTF_8), transport.sent[5].payload.copyToByteArray())
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    @Test
    fun `driver fails closed on hop exhaustion, seq mismatch, send failure, peer close, unexpected FD, and bad reply`(
        @TempDir directory: Path,
    ) {
        val request = PortalFrame(PortalKind.Request, 3, PortalMethod.Echo, ByteArray(0), 0)
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerDriver(QueueTransport(emptyList()), callbackDispatcher { _, _, _, _ -> ByteArray(0) }, maxConcurrency = 1, maxCallbackHops = -1)
        }

        val hopTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request)))
        val hopDriver =
            PortalWorkerDriver(
                transport = hopTransport,
                dispatcher =
                    callbackDispatcher { _, _, _, sink ->
                        try {
                            invokeStringCallback(requireNotNull(sink), "over-quota")
                        } catch (_: Throwable) {
                            // Guest attempts to swallow hop exhaustion; driver must still fail closed.
                        }
                        "swallowed".toByteArray(StandardCharsets.UTF_8)
                    },
                maxConcurrency = 1,
                maxCallbackHops = 0,
            )
        assertThrows(PortalCallException::class.java) { hopDriver.run() }
        assertTrue(hopTransport.sent.isEmpty())
        assertEquals(PortalWorkerState.Stopped, hopDriver.state)

        val seqMismatchTransport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(request),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.CallbackReply, 3, PortalMethod.Echo, okStringReply(99, "wrong-seq"), 0)),
                ),
            )
        val seqMismatchDriver =
            PortalWorkerDriver(
                seqMismatchTransport,
                callbackDispatcher { _, _, _, sink -> invokeStringCallback(requireNotNull(sink), "x").toByteArray() },
            )
        assertThrows(PortalCallException::class.java) { seqMismatchDriver.run() }
        assertEquals(PortalWorkerState.Stopped, seqMismatchDriver.state)

        val sendBoom = IOException("send failed")
        val sendTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request)), sendFailure = sendBoom)
        val sendDriver =
            PortalWorkerDriver(
                sendTransport,
                callbackDispatcher { _, _, _, sink -> invokeStringCallback(requireNotNull(sink), "x").toByteArray() },
            )
        assertSame(sendBoom, assertThrows(IOException::class.java) { sendDriver.run() })
        assertEquals(PortalWorkerState.Stopped, sendDriver.state)

        val closedTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request), PortalWorkerReceive.PeerClosed))
        val closedDriver =
            PortalWorkerDriver(
                closedTransport,
                callbackDispatcher { _, _, _, sink -> invokeStringCallback(requireNotNull(sink), "x").toByteArray() },
            )
        assertThrows(PortalPeerClosedException::class.java) { closedDriver.run() }
        assertEquals(PortalWorkerState.Stopped, closedDriver.state)

        val readBoom = IOException("read failed")
        val failTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request), PortalWorkerReceive.Failure(readBoom)))
        val failDriver =
            PortalWorkerDriver(
                failTransport,
                callbackDispatcher { _, _, _, sink -> invokeStringCallback(requireNotNull(sink), "x").toByteArray() },
            )
        assertSame(readBoom, assertThrows(IOException::class.java) { failDriver.run() })
        assertEquals(PortalWorkerState.Stopped, failDriver.state)

        val file = Files.writeString(directory.resolve("bad-fd.txt"), "x")
        val cap = openCapability(file)
        val fdTransport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(request),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.CallbackReply, 3, PortalMethod.Echo, okStringReply(1, "x"), 0), listOf(cap)),
                ),
            )
        val fdDriver =
            PortalWorkerDriver(
                fdTransport,
                callbackDispatcher { _, _, _, sink ->
                    try {
                        invokeStringCallback(requireNotNull(sink), "x")
                    } catch (_: Throwable) {
                        // Guest cannot suppress worker protocol failure.
                    }
                    ByteArray(0)
                },
            )
        assertThrows(PortalCallException::class.java) { fdDriver.run() }
        assertThrows(IllegalStateException::class.java) { cap.borrow { it.value } }
        assertEquals(PortalWorkerState.Stopped, fdDriver.state)

        val badReplyTransport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(request),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Response, 3, PortalMethod.Echo, ByteArray(0), 0)),
                ),
            )
        val badReplyDriver =
            PortalWorkerDriver(
                badReplyTransport,
                callbackDispatcher { _, _, _, sink -> invokeStringCallback(requireNotNull(sink), "x").toByteArray() },
            )
        assertThrows(PortalCallException::class.java) { badReplyDriver.run() }
        assertEquals(PortalWorkerState.Stopped, badReplyDriver.state)
    }

    @Test
    fun `multiplexed driver routes CallbackReply concurrently, passes null sink to non-callback methods, and rejects queue overflow`(
        @TempDir directory: Path,
    ) {
        // Non-callback method receives callbackSink == null
        val seenSink = AtomicReference<PortalWorkerCallbackSink?>(object : PortalWorkerCallbackSink {
            override fun newRequestWriter(
                slotIndex: Int,
                methodIndex: Int,
            ) = PortalRequestWriter()

            override fun invoke(
                writer: PortalRequestWriter,
                declaredExceptions: Array<Class<out Throwable>>?,
            ) = error("unused")
        })
        val nonCbTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(0), 0)), PortalWorkerReceive.PeerClosed))
        val nonCbDriver =
            PortalWorkerDriver(
                transport = nonCbTransport,
                dispatcher =
                    callbackDispatcher(supports = false) { _, _, _, sink ->
                        seenSink.set(sink)
                        byteArrayOf(9)
                    },
                maxConcurrency = 2,
            )
        nonCbDriver.run()
        assertNull(seenSink.get())
        assertEquals(1, nonCbTransport.sent.size)

        // Concurrent multiplexed callbacks correlated by requestId (zero reader deadlock)
        val incoming = LinkedBlockingQueue<PortalWorkerReceive>()
        val muxTransport =
            object : PortalWorkerTransport {
                val sent = CopyOnWriteArrayList<PortalFrame>()

                override fun receive(): PortalWorkerReceive = incoming.take()

                override fun send(frame: PortalFrame) {
                    sent.add(frame)
                    if (frame.kind == PortalKind.CallbackYield) {
                        val reply = PortalFrame(PortalKind.CallbackReply, frame.requestId, frame.method, okStringReply(1, "cb-${frame.requestId}"), 0)
                        incoming.put(PortalWorkerReceive.Frame(reply))
                    } else if (sent.count { it.kind == PortalKind.Response } == 2) {
                        incoming.put(PortalWorkerReceive.PeerClosed)
                    }
                }

                override fun retire() = Unit
            }
        incoming.put(PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 101, PortalMethod.Echo, ByteArray(0), 0)))
        incoming.put(PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 102, PortalMethod.Echo, ByteArray(0), 0)))
        val muxDriver =
            PortalWorkerDriver(
                transport = muxTransport,
                dispatcher =
                    callbackDispatcher(supports = true) { _, _, _, sink ->
                        invokeStringCallback(requireNotNull(sink), "hi").toByteArray(StandardCharsets.UTF_8)
                    },
                maxConcurrency = 2,
            )
        muxDriver.run()
        val responses = muxTransport.sent.filter { it.kind == PortalKind.Response }.associate { it.requestId to String(it.payload.copyToByteArray(), StandardCharsets.UTF_8) }
        assertEquals(mapOf(101 to "cb-101", 102 to "cb-102"), responses)

        // C-2: Bounded on-demand platform-thread queue overflow fails closed and closes capabilities on rejected frame
        val blockLatch = CountDownLatch(1)
        val overflowFile = Files.writeString(directory.resolve("overflow.txt"), "z")
        val overflowCap = openCapability(overflowFile)
        val overflowIncoming =
            LinkedBlockingQueue<PortalWorkerReceive>(
                listOf(
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(0), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 2, PortalMethod.Echo, ByteArray(0), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 3, PortalMethod.Echo, ByteArray(0), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 4, PortalMethod.Echo, ByteArray(0), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 5, PortalMethod.Echo, ByteArray(0), 0), listOf(overflowCap)),
                ),
            )
        val overflowTransport =
            object : PortalWorkerTransport {
                override fun receive(): PortalWorkerReceive = overflowIncoming.poll(5, TimeUnit.SECONDS) ?: PortalWorkerReceive.PeerClosed

                override fun send(frame: PortalFrame) = Unit

                override fun retire() = blockLatch.countDown()
            }
        val overflowDriver =
            PortalWorkerDriver(
                transport = overflowTransport,
                dispatcher =
                    callbackDispatcher(supports = false) { _, _, _, _ ->
                        blockLatch.await(5, TimeUnit.SECONDS)
                        ByteArray(0)
                    },
                maxConcurrency = 2,
            )
        val overflowError = assertThrows(PortalCallException::class.java) { overflowDriver.run() }
        assertTrue(overflowError.message.orEmpty().contains("overflow"))
        assertThrows(IllegalStateException::class.java) { overflowCap.borrow { it.value } }
        assertEquals(PortalWorkerState.Stopped, overflowDriver.state)
    }

    @Test
    fun `PortalWorkerCallbackSession fails closed on oversized replies, unknown status, bad declared ordinals, trailing HOST_ABORT bytes, and active close race`() {
        val fatalSeen = CopyOnWriteArrayList<Throwable>()

        // 1. Oversized reply (> maxCallbackResponseBytes) is fatal
        val oversizedReplySession =
            PortalWorkerCallbackSession(
                maxCallbackHops = 2,
                maxCallbackRequestBytes = 64,
                maxCallbackResponseBytes = 4,
                exchangeWire = { ByteArray(8) },
                onFatal = fatalSeen::add,
            )
        val w1 = oversizedReplySession.newRequestWriter(0, 0)
        assertThrows(PortalCallException::class.java) { oversizedReplySession.invoke(w1, null) }
        assertTrue(oversizedReplySession.fatalFailure != null)
        // Subsequent newRequestWriter and invoke rethrow recorded fatal failure
        assertThrows(PortalCallException::class.java) { oversizedReplySession.newRequestWriter(0, 0) }
        assertThrows(PortalCallException::class.java) { oversizedReplySession.invoke(PortalRequestWriter(64), null) }

        // 2. Truncated reply header and unknown status byte are fatal
        val truncatedSession =
            PortalWorkerCallbackSession(2, 64, 64, exchangeWire = { ByteArray(0) }, onFatal = fatalSeen::add)
        assertThrows(Exception::class.java) { truncatedSession.invoke(truncatedSession.newRequestWriter(0, 0), null) }
        assertTrue(truncatedSession.fatalFailure != null)

        val unknownStatusSession =
            PortalWorkerCallbackSession(2, 64, 64, exchangeWire = { byteArrayOf(1, 99) }, onFatal = fatalSeen::add)
        assertThrows(PortalCallException::class.java) { unknownStatusSession.invoke(unknownStatusSession.newRequestWriter(0, 0), null) }
        assertTrue(unknownStatusSession.fatalFailure != null)

        // 3. DECLARED_ERROR malformed payload and out-of-range ordinal are fatal
        val malformedDeclared =
            PortalWorkerCallbackSession(2, 64, 64, exchangeWire = { byteArrayOf(1, PortalCallbackWire.STATUS_DECLARED_ERROR) }, onFatal = fatalSeen::add)
        assertThrows(Exception::class.java) {
            malformedDeclared.invoke(malformedDeclared.newRequestWriter(0, 0), arrayOf(IllegalArgumentException::class.java))
        }
        assertTrue(malformedDeclared.fatalFailure != null)

        val badOrdinal =
            PortalWorkerCallbackSession(
                maxCallbackHops = 2,
                maxCallbackRequestBytes = 64,
                maxCallbackResponseBytes = 256,
                exchangeWire = { PortalCallbackWire.encodeDeclaredErrorReply(1, 5, "boom", 256) },
                onFatal = fatalSeen::add,
            )
        assertThrows(PortalCallException::class.java) {
            badOrdinal.invoke(badOrdinal.newRequestWriter(0, 0), arrayOf(IllegalArgumentException::class.java))
        }
        assertTrue(badOrdinal.fatalFailure != null)

        // 4. HOST_ABORT with trailing garbage byte is fatal
        val trailingAbort =
            PortalWorkerCallbackSession(
                maxCallbackHops = 2,
                maxCallbackRequestBytes = 64,
                maxCallbackResponseBytes = 64,
                exchangeWire = { byteArrayOf(1, PortalCallbackWire.STATUS_HOST_ABORT, 0x7f) },
                onFatal = fatalSeen::add,
            )
        assertThrows(Exception::class.java) { trailingAbort.invoke(trailingAbort.newRequestWriter(0, 0), null) }
        assertTrue(trailingAbort.fatalFailure != null)

        // 5. Clean HOST_ABORT rejects subsequent newRequestWriter and invoke with PortalCallbackAbortedException
        val cleanAbort =
            PortalWorkerCallbackSession(
                maxCallbackHops = 2,
                maxCallbackRequestBytes = 64,
                maxCallbackResponseBytes = 64,
                exchangeWire = { PortalCallbackWire.encodeHostAbortReply(1) },
                onFatal = fatalSeen::add,
            )
        val wClean = cleanAbort.newRequestWriter(0, 0)
        assertThrows(PortalCallbackAbortedException::class.java) { cleanAbort.invoke(wClean, null) }
        assertTrue(cleanAbort.isHostAborted)
        assertThrows(PortalCallbackAbortedException::class.java) { cleanAbort.newRequestWriter(0, 0) }
        assertThrows(PortalCallbackAbortedException::class.java) { cleanAbort.invoke(PortalRequestWriter(64), null) }

        // 6. Oversized request payload exceeds maxCallbackRequestBytes cleanly
        val tightReq = PortalWorkerCallbackSession(2, 4, 64, exchangeWire = { ByteArray(0) }, onFatal = fatalSeen::add)
        val hugeWriter = PortalRequestWriter(maxBytes = 32)
        hugeWriter.string("0123456789")
        assertThrows(PortalCallException::class.java) { tightReq.invoke(hugeWriter, null) }

        // 7. Closed session rejects invoke() and closeIfIdle() detects active mid-callback race
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val racingSession =
            PortalWorkerCallbackSession(
                maxCallbackHops = 2,
                maxCallbackRequestBytes = 64,
                maxCallbackResponseBytes = 64,
                exchangeWire = {
                    entered.countDown()
                    release.await(5, TimeUnit.SECONDS)
                    PortalCallbackWire.encodeOkReply(1, ByteArray(0), 64)
                },
                onFatal = fatalSeen::add,
            )
        val worker =
            Thread.ofPlatform().daemon(true).start {
                runCatching { racingSession.invoke(racingSession.newRequestWriter(0, 0), null) }
            }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val closeRace = racingSession.closeIfIdle()
        release.countDown()
        worker.join(5_000L)
        assertTrue(closeRace is PortalCallException && closeRace.message.orEmpty().contains("still active"))
        assertTrue(fatalSeen.isNotEmpty())

        // 8. onFatal is NEVER invoked while holding stateLock (verified by cross-thread read of fatalFailure inside onFatal)
        val lockFreeVerified = AtomicBoolean(false)
        lateinit var lockOrderSession: PortalWorkerCallbackSession
        lockOrderSession =
            PortalWorkerCallbackSession(
                maxCallbackHops = 1,
                maxCallbackRequestBytes = 64,
                maxCallbackResponseBytes = 64,
                exchangeWire = { PortalCallbackWire.encodeOkReply(1, ByteArray(0), 64) },
                onFatal = {
                    val probeDone = CountDownLatch(1)
                    val probeSeen = AtomicBoolean(false)
                    Thread.ofPlatform().daemon(true).start {
                        probeSeen.set(lockOrderSession.fatalFailure != null)
                        probeDone.countDown()
                    }
                    lockFreeVerified.set(probeDone.await(2, TimeUnit.SECONDS) && probeSeen.get())
                },
            )
        lockOrderSession.invoke(lockOrderSession.newRequestWriter(0, 0), null)
        assertThrows(PortalCallException::class.java) {
            lockOrderSession.invoke(lockOrderSession.newRequestWriter(0, 0), null)
        }
        assertTrue(lockFreeVerified.get(), "onFatal must run after releasing stateLock")
    }

    @Test
    fun `multiplexed driver handles HOST_ABORT, mismatched CallbackReply, and unexpected FD on CallbackReply`(
        @TempDir directory: Path,
    ) {
        // 1. Multiplexed HOST_ABORT: guest swallows Throwable, worker emits HOST_ABORT ack Error frame and survives
        val abortIncoming = LinkedBlockingQueue<PortalWorkerReceive>()
        val abortSent = CopyOnWriteArrayList<PortalFrame>()
        val abortTransport =
            object : PortalWorkerTransport {
                override fun receive(): PortalWorkerReceive = abortIncoming.poll(5, TimeUnit.SECONDS) ?: PortalWorkerReceive.PeerClosed

                override fun send(frame: PortalFrame) {
                    abortSent.add(frame)
                    if (frame.kind == PortalKind.CallbackYield) {
                        val reply =
                            PortalFrame(
                                PortalKind.CallbackReply,
                                frame.requestId,
                                frame.method,
                                PortalCallbackWire.encodeHostAbortReply(1),
                                0,
                            )
                        abortIncoming.put(PortalWorkerReceive.Frame(reply))
                    } else if (frame.kind == PortalKind.Error) {
                        abortIncoming.put(PortalWorkerReceive.PeerClosed)
                    }
                }

                override fun retire() = Unit
            }
        abortIncoming.put(PortalWorkerReceive.Idle)
        abortIncoming.put(PortalWorkerReceive.Frame(PortalFrame(PortalKind.Request, 11, PortalMethod.Echo, ByteArray(0), 0)))
        val abortDriver =
            PortalWorkerDriver(
                transport = abortTransport,
                dispatcher =
                    callbackDispatcher(supports = true) { _, _, _, sink ->
                        try {
                            invokeStringCallback(requireNotNull(sink), "boom")
                        } catch (_: Throwable) {
                            // Guest swallows HOST_ABORT; worker must still emit HOST_ABORT ack!
                        }
                        "forged".toByteArray(StandardCharsets.UTF_8)
                    },
                maxConcurrency = 2,
            )
        abortDriver.run()
        val errorFrame = abortSent.single { it.kind == PortalKind.Error }
        val decoded = PortalRemoteFailureCodec.decode(errorFrame.payload.copyToByteArray())
        assertEquals(PortalCallbackWire.HOST_ABORT_ACK_TYPE, decoded.type)

        // 2. Unexpected FD on multiplexed CallbackReply closes FD and fails worker closed
        val badFdFile = Files.writeString(directory.resolve("bad-mux-cb.txt"), "x")
        val badFdCap = openCapability(badFdFile)
        val badFdTransport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(
                        PortalFrame(PortalKind.CallbackReply, 77, PortalMethod.Echo, ByteArray(0), 0),
                        listOf(badFdCap),
                    ),
                ),
            )
        val badFdDriver = PortalWorkerDriver(badFdTransport, callbackDispatcher(supports = true) { _, _, _, _ -> ByteArray(0) }, maxConcurrency = 2)
        val fdFailure = assertThrows(PortalCallException::class.java) { badFdDriver.run() }
        assertTrue(fdFailure.message.orEmpty().contains("unexpected file descriptors"))
        assertThrows(IllegalStateException::class.java) { badFdCap.borrow { it.value } }

        // 3. Mismatched CallbackReply fails worker closed
        val mismatchTransport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.CallbackReply, 999, PortalMethod.Echo, ByteArray(0), 0)),
                ),
            )
        val mismatchDriver = PortalWorkerDriver(mismatchTransport, callbackDispatcher(supports = true) { _, _, _, _ -> ByteArray(0) }, maxConcurrency = 2)
        val mismatchFailure = assertThrows(PortalCallException::class.java) { mismatchDriver.run() }
        assertTrue(mismatchFailure.message.orEmpty().contains("unexpected or mismatched CallbackReply"))
    }

    @Test
    fun `BoundedPlatformDispatcher drains queued work FIFO on one OS thread and cancels queued tasks on forced shutdown`() {
        val gate = CountDownLatch(1)
        val firstStarted = CountDownLatch(1)
        val ran = CopyOnWriteArrayList<Int>()
        val workerThreadIds = CopyOnWriteArrayList<Long>()
        val cancelled = CopyOnWriteArrayList<Int>()
        val dispatcher = BoundedPlatformDispatcher(maxConcurrency = 1, maxQueueDepth = 2)

        assertTrue(
            dispatcher.trySubmit(
                task = {
                    workerThreadIds.add(Thread.currentThread().threadId())
                    firstStarted.countDown()
                    gate.await(5, TimeUnit.SECONDS)
                    ran.add(1)
                },
                onCancel = { cancelled.add(1) },
            ),
        )
        assertTrue(firstStarted.await(5, TimeUnit.SECONDS))
        assertTrue(
            dispatcher.trySubmit(
                task = {
                    workerThreadIds.add(Thread.currentThread().threadId())
                    ran.add(2)
                },
                onCancel = { cancelled.add(2) },
            ),
        )
        assertTrue(
            dispatcher.trySubmit(
                task = {
                    workerThreadIds.add(Thread.currentThread().threadId())
                    ran.add(3)
                },
                onCancel = { cancelled.add(3) },
            ),
        )
        // Queue full (1 active + 2 queued) -> non-blocking false
        assertTrue(!dispatcher.trySubmit(task = { ran.add(4) }, onCancel = { cancelled.add(4) }))

        gate.countDown()
        dispatcher.shutdownAndAwait(forceCancel = false, graceMs = 2_000L)
        assertEquals(listOf(1, 2, 3), ran)
        assertEquals(1, workerThreadIds.toSet().size, "queued items must drain in-place on the same platform thread (zero pids.max spike)")
        assertEquals(emptyList<Int>(), cancelled)
        assertTrue(!dispatcher.trySubmit(task = {}, onCancel = {}))

        // Forced shutdown cancels queued items cleanly via onCancel
        val stuckGate = CountDownLatch(1)
        val stuckStarted = CountDownLatch(1)
        val forcedCancelled = CopyOnWriteArrayList<Int>()
        val forcedDispatcher = BoundedPlatformDispatcher(maxConcurrency = 1, maxQueueDepth = 2)
        assertTrue(
            forcedDispatcher.trySubmit(
                task = {
                    stuckStarted.countDown()
                    try {
                        stuckGate.await(5, TimeUnit.SECONDS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                },
                onCancel = { forcedCancelled.add(1) },
            ),
        )
        assertTrue(stuckStarted.await(5, TimeUnit.SECONDS))
        assertTrue(forcedDispatcher.trySubmit(task = {}, onCancel = { forcedCancelled.add(2) }))
        assertTrue(forcedDispatcher.trySubmit(task = {}, onCancel = { forcedCancelled.add(3) }))
        forcedDispatcher.shutdownAndAwait(forceCancel = true, graceMs = 2_000L)
        assertEquals(listOf(2, 3), forcedCancelled)
    }

    private fun openCapability(path: Path): Capability.ReadFd =
        NativeArena.ofConfined().use { arena ->
            val raw =
                LinuxNative.fileSystem
                    .open(
                        arena.allocateFrom(path.toAbsolutePath().toString()),
                        OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC),
                    ).getOrThrow("open callback test capability")
            Capability.readFd(TestFileDescriptors.adopt(raw.toInt(), FileDescriptorRole.Granted))
        }

    private class QueueTransport(
        receives: List<PortalWorkerReceive>,
        private val sendFailure: Throwable? = null,
    ) : PortalWorkerTransport {
        private val queue = LinkedBlockingQueue(receives)
        val sent = CopyOnWriteArrayList<PortalFrame>()

        override fun receive(): PortalWorkerReceive = queue.poll() ?: PortalWorkerReceive.PeerClosed

        override fun send(frame: PortalFrame) {
            sendFailure?.let { throw it }
            sent.add(frame)
        }

        override fun retire() = Unit
    }
}
