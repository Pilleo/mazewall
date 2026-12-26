package io.mazewall.portal.worker

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalIncompleteFrameException
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalReadTimeoutException
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.lang.reflect.InvocationTargetException
import java.nio.file.Files
import java.nio.file.Path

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
                    fd: io.mazewall.platform.fd.FileDescriptor<*, io.mazewall.platform.fd.FdState.Open, io.mazewall.platform.fd.FdOwnership.Owned>,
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

    private data class FatalEscalationCase(
        val label: String,
        val sendFailure: Throwable,
        val closeFailure: Throwable,
        val expectSendPrimary: Boolean,
    )

    @TestFactory
    fun `fatal transport errors prioritize first fatal throwable and suppress secondary`(): List<DynamicTest> =
        listOf(
            FatalEscalationCase(
                label = "fatal reply failure remains primary and suppresses transport cleanup",
                sendFailure = AssertionError("fatal reply write"),
                closeFailure = IOException("transport cleanup"),
                expectSendPrimary = true,
            ),
            FatalEscalationCase(
                label = "fatal transport close outranks ordinary reply failure",
                sendFailure = IOException("partial reply write"),
                closeFailure = AssertionError("transport close invariant failed"),
                expectSendPrimary = false,
            ),
            FatalEscalationCase(
                label = "first fatal transport failure outranks a distinct fatal close failure",
                sendFailure = AssertionError("reply write invariant failed"),
                closeFailure = AssertionError("transport close invariant failed"),
                expectSendPrimary = true,
            ),
        ).map { case ->
            DynamicTest.dynamicTest(case.label) {
                val transport = FakeTransport(
                    listOf(PortalWorkerReceive.Frame(request())),
                    sendFailure = case.sendFailure,
                    closeFailure = case.closeFailure,
                )
                val driver = PortalWorkerDriver(transport) { _, _, _ -> byteArrayOf(1) }

                val thrown = assertThrows(AssertionError::class.java) { driver.run() }
                val expectedPrimary = if (case.expectSendPrimary) case.sendFailure else case.closeFailure
                val expectedSuppressed = if (case.expectSendPrimary) case.closeFailure else case.sendFailure

                assertSame(expectedPrimary, thrown)
                assertEquals(listOf(expectedSuppressed), thrown.suppressed.toList())
                assertEquals(1, transport.sendAttempts)
                assertEquals(1, transport.closeAttempts)
                assertEquals(PortalWorkerState.Stopped, driver.state)
            }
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

        override fun retire() {
            closeAttempts++
            closeFailure?.let { throw it }
        }
    }
}
