package io.mazewall.portal.worker

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalPeerClosedException
import io.mazewall.portal.wire.PortalCallbackChannel
import io.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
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
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean

class PortalWorkerCallbackTest {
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
    fun `sequential driver round-trips multi-hop callbacks across idle ticks`() {
        val request = PortalFrame(PortalKind.Request, 12, PortalMethod.Echo, ByteArray(0), 0)
        val transport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(request),
                    PortalWorkerReceive.Idle,
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.CallbackReply, 12, PortalMethod.Echo, "r1".toByteArray(StandardCharsets.UTF_8), 0)),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.CallbackReply, 12, PortalMethod.Echo, "r2".toByteArray(StandardCharsets.UTF_8), 0)),
                    PortalWorkerReceive.PeerClosed,
                ),
            )
        val driver =
            PortalWorkerDriver(
                transport = transport,
                dispatcher = { _, _, _ ->
                    val a = String(PortalCallbackChannel.invoke("q1".toByteArray(StandardCharsets.UTF_8)), StandardCharsets.UTF_8)
                    val b = String(PortalCallbackChannel.invoke("q2".toByteArray(StandardCharsets.UTF_8)), StandardCharsets.UTF_8)
                    "$a|$b".toByteArray(StandardCharsets.UTF_8)
                },
            )

        driver.run()

        assertEquals(3, transport.sent.size)
        assertEquals(PortalKind.CallbackYield, transport.sent[0].kind)
        assertEquals(PortalKind.CallbackYield, transport.sent[1].kind)
        assertEquals(PortalKind.Response, transport.sent[2].kind)
        assertArrayEquals("r1|r2".toByteArray(StandardCharsets.UTF_8), transport.sent[2].payload.copyToByteArray())
        assertEquals(PortalWorkerState.Stopped, driver.state)
    }

    @Test
    fun `driver fails closed on callback hop exhaustion send failure peer close and unexpected FD`(
        @TempDir directory: Path,
    ) {
        val request = PortalFrame(PortalKind.Request, 3, PortalMethod.Echo, ByteArray(0), 0)
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerDriver(QueueTransport(emptyList()), { _, _, _ -> ByteArray(0) }, maxCallbackHops = -1)
        }

        val hopTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request)))
        val hopDriver =
            PortalWorkerDriver(
                transport = hopTransport,
                dispatcher = { _, _, _ ->
                    try {
                        PortalCallbackChannel.invoke(byteArrayOf(1))
                    } catch (_: Throwable) {
                        // Guest attempts to swallow hop exhaustion; driver must still fail closed.
                    }
                    "swallowed".toByteArray(StandardCharsets.UTF_8)
                },
                maxCallbackHops = 0,
            )
        assertThrows(PortalCallException::class.java) { hopDriver.run() }
        assertTrue(hopTransport.sent.isEmpty())
        assertEquals(PortalWorkerState.Stopped, hopDriver.state)

        val sendBoom = IOException("send failed")
        val sendTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request)), sendFailure = sendBoom)
        val sendDriver = PortalWorkerDriver(sendTransport, { _, _, _ -> PortalCallbackChannel.invoke(byteArrayOf(1)) })
        assertSame(sendBoom, assertThrows(IOException::class.java) { sendDriver.run() })
        assertEquals(PortalWorkerState.Stopped, sendDriver.state)

        val closedTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request), PortalWorkerReceive.PeerClosed))
        val closedDriver = PortalWorkerDriver(closedTransport, { _, _, _ -> PortalCallbackChannel.invoke(byteArrayOf(1)) })
        assertThrows(PortalPeerClosedException::class.java) { closedDriver.run() }
        assertEquals(PortalWorkerState.Stopped, closedDriver.state)

        val readBoom = IOException("read failed")
        val failTransport = QueueTransport(listOf(PortalWorkerReceive.Frame(request), PortalWorkerReceive.Failure(readBoom)))
        val failDriver = PortalWorkerDriver(failTransport, { _, _, _ -> PortalCallbackChannel.invoke(byteArrayOf(1)) })
        assertSame(readBoom, assertThrows(IOException::class.java) { failDriver.run() })
        assertEquals(PortalWorkerState.Stopped, failDriver.state)

        val file = Files.writeString(directory.resolve("bad-fd.txt"), "x")
        val cap = openCapability(file)
        val fdTransport =
            QueueTransport(
                listOf(
                    PortalWorkerReceive.Frame(request),
                    PortalWorkerReceive.Frame(PortalFrame(PortalKind.CallbackReply, 3, PortalMethod.Echo, ByteArray(0), 0), listOf(cap)),
                ),
            )
        val fdDriver =
            PortalWorkerDriver(
                fdTransport,
                { _, _, _ ->
                    try {
                        PortalCallbackChannel.invoke(byteArrayOf(1))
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
        val badReplyDriver = PortalWorkerDriver(badReplyTransport, { _, _, _ -> PortalCallbackChannel.invoke(byteArrayOf(1)) })
        assertThrows(PortalCallException::class.java) { badReplyDriver.run() }
        assertEquals(PortalWorkerState.Stopped, badReplyDriver.state)
    }

    @Test
    fun `multiplexed driver does not bind PortalCallbackChannel`() {
        val request = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(0), 0)
        val bound = AtomicBoolean(true)
        val transport = QueueTransport(listOf(PortalWorkerReceive.Frame(request), PortalWorkerReceive.PeerClosed))
        val driver =
            PortalWorkerDriver(
                transport = transport,
                dispatcher = { _, _, _ ->
                    bound.set(PortalCallbackChannel.isBound())
                    byteArrayOf(9)
                },
                maxConcurrency = 2,
            )

        driver.run()

        assertFalse(bound.get())
        assertEquals(1, transport.sent.size)
        assertEquals(PortalKind.Response, transport.sent.single().kind)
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
