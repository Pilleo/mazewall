@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.worker

import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.portal.Capability
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalHandleTableScope
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

public interface PublishedTableEchoService

public class PublishedTableEchoServiceImpl : PublishedTableEchoService

/** Same owner-list signature emitted by the generator; the guest closes its capability. */
public object ClosingCapabilityPortalDispatcher {
    public val METHOD_IDS: IntArray = intArrayOf(1101)

    public fun handle(
        impl: PublishedTableEchoService,
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<*>,
    ): ByteArray =
        (granted.single() as Capability.ReadFd).use { owner ->
            owner.borrow { fd ->
            dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                val buffer = arena.allocate(1)
                check(
                    dev.mazewall.platform.engine.LinuxNative.memory
                    .read(fd, buffer, 1)
                    .getOrThrow("guest read") == 1L,
                )
                payload
            }
        }
        }
}

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
@dev.mazewall.portal.wire.PortalGeneratedContract("sha256:test")
public object PublishedTableEchoServicePortalDispatcher {
    public val METHOD_IDS: IntArray = intArrayOf(1100)

    public fun handle(
        impl: PublishedTableEchoService,
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<*>,
    ): ByteArray = payload
}

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
@dev.mazewall.portal.wire.PortalGeneratedContract("sha256:callback-handle")
public object GeneratedCallbackAndHandlePortalDispatcher {
    public const val PLAIN_METHOD_ID: Int = 2100
    public const val CALLBACK_METHOD_ID: Int = 2101
    public const val OPEN_HANDLE_METHOD_ID: Int = 2102
    public const val CALL_HANDLE_METHOD_ID: Int = 2103
    public const val HANDLE_TYPE_ID: Int = 9901

    public val METHOD_IDS: IntArray =
        intArrayOf(PLAIN_METHOD_ID, CALLBACK_METHOD_ID, OPEN_HANDLE_METHOD_ID, CALL_HANDLE_METHOD_ID)

    public val CALLBACK_METHOD_IDS: IntArray = intArrayOf(CALLBACK_METHOD_ID)

    public val closedCount: AtomicInteger = AtomicInteger(0)

    public class SampleHandle(
        private val prefix: String,
    ) : AutoCloseable {
        public fun greet(name: String): String = "$prefix:$name"

        override fun close() {
            closedCount.incrementAndGet()
        }
    }

    public fun handle(
        impl: PublishedTableEchoService,
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<*>,
        callbackSink: PortalWorkerCallbackSink?,
    ): ByteArray =
        when (method.wire) {
            PLAIN_METHOD_ID -> {
                check(callbackSink == null) { "plain method must receive null callbackSink" }
                payload
            }
            CALLBACK_METHOD_ID -> {
                val sink = requireNotNull(callbackSink) { "callback method requires callbackSink" }
                val writer = sink.newRequestWriter(slotIndex = 0, methodIndex = 0)
                writer.string(String(payload, StandardCharsets.UTF_8))
                val reader = sink.invoke(writer, null)
                val reply = reader.string().also { reader.requireExhausted() }
                reply.toByteArray(StandardCharsets.UTF_8)
            }
            OPEN_HANDLE_METHOD_ID -> {
                val handle = SampleHandle(String(payload, StandardCharsets.UTF_8))
                PortalHandleTableScope.registerAndEncode(handle, HANDLE_TYPE_ID)
            }
            CALL_HANDLE_METHOD_ID -> {
                val reader =
                    dev.mazewall.portal.wire.PortalCodec
                        .Reader(payload)
                val slotId = reader.int()
                val arg = reader.string()
                reader.requireExhausted()
                val handle = PortalHandleTableScope.lookup(slotId, HANDLE_TYPE_ID, SampleHandle::class.java)
                handle.greet(arg).toByteArray(StandardCharsets.UTF_8)
            }
            else -> error("unknown method ${method.wire}")
        }
}

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
@dev.mazewall.portal.wire.PortalGeneratedContract("sha256:broken-callback")
public object BrokenCallbackShapePortalDispatcher {
    public val METHOD_IDS: IntArray = intArrayOf(2200)
    public val CALLBACK_METHOD_IDS: IntArray = intArrayOf(2200)

    public fun handle(
        impl: PublishedTableEchoService,
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<*>,
    ): ByteArray = payload
}

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
@dev.mazewall.portal.wire.PortalGeneratedContract("sha256:orphan-callback")
public object OrphanCallbackIdPortalDispatcher {
    public val METHOD_IDS: IntArray = intArrayOf(2201)
    public val CALLBACK_METHOD_IDS: IntArray = intArrayOf(2202)

    public fun handle(
        impl: PublishedTableEchoService,
        method: PortalMethod.Generated,
        payload: ByteArray,
        granted: List<*>,
        callbackSink: PortalWorkerCallbackSink?,
    ): ByteArray = payload
}

class PortalDispatcherTableTest {
    private val granted = emptyList<Capability.ReadFd>()

    @Test
    fun `reflective generated handler and final cleanup share the capability owner`() {
        val path = java.nio.file.Files
            .createTempFile("portal-owner", ".txt")
        java.nio.file.Files
            .writeString(path, "x")
        val broker = dev.mazewall.portal.ProcessBroker(
            grantRoots = dev.mazewall.portal.PortalGrantRoots.of(
                dev.mazewall.portal.PortalGrantRoot(dev.mazewall.portal.PortalGrantRootId("fixture"), path.parent),
            ),
            instanceMode = dev.mazewall.portal.PortalInstanceMode.STATELESS,
        )
        val owner = broker.openReadOnly(dev.mazewall.portal.PortalGrantRootId("fixture"), path.fileName.toString())
        try {
            val builder = PortalDispatcherTable.Builder()
            builder.bootstrapStrict("${PublishedTableEchoService::class.java.name}=${PublishedTableEchoServiceImpl::class.java.name};${ClosingCapabilityPortalDispatcher::class.java.name}")
            val payload = byteArrayOf(7)
            assertSame(payload, builder.build().dispatchOrNull(PortalMethod.Generated(1101), payload, listOf(owner)))
            Capability.closeAll(listOf(owner))
            assertFailsWith<IllegalStateException> { owner.borrow { error("closed owner reached native code") } }
        } finally {
            owner.close()
            broker.close()
            java.nio.file.Files
                .delete(path)
        }
    }

    @Test
    fun `build publishes a stable dispatch table and invalidates its builder`() {
        val firstResult = byteArrayOf(7, 8, 9)
        val first: PortalDispatcherHandler = { _, _, _ -> firstResult }
        val second: PortalDispatcherHandler = { _, _, _ -> byteArrayOf(10) }
        val builder = PortalDispatcherTable.Builder()

        val table = builder.register(intArrayOf(1000), first).build()

        assertSame(
            firstResult,
            table.dispatchOrNull(PortalMethod.Generated(1000), byteArrayOf(1), granted),
        )
        assertNull(table.dispatchOrNull(PortalMethod.Generated(1001), ByteArray(0), granted))
        assertFailsWith<IllegalStateException> {
            builder.register(intArrayOf(1001), second)
        }
        assertFailsWith<IllegalStateException> { builder.build() }
        assertFailsWith<IllegalStateException> { builder.bootstrapFromProperty("malformed") }
    }

    @Test
    fun `duplicate method ids are rejected without replacing the first handler`() {
        val firstResult = byteArrayOf(1)
        val first: PortalDispatcherHandler = { _, _, _ -> firstResult }
        val second: PortalDispatcherHandler = { _, _, _ -> byteArrayOf(2) }
        val builder = PortalDispatcherTable.Builder().register(intArrayOf(1000), first)

        assertFailsWith<IllegalStateException> {
            builder.register(intArrayOf(1000), second)
        }

        assertSame(
            firstResult,
            builder.build().dispatchOrNull(PortalMethod.Generated(1000), ByteArray(0), granted),
        )
    }

    @Test
    fun `production publication seals compatibility registration`() {
        val dispatchers = PortalWorkerMain.publishDispatcherTable(
            "${PublishedTableEchoService::class.java.name}=" +
                "${PublishedTableEchoServiceImpl::class.java.name};" +
                PublishedTableEchoServicePortalDispatcher::class.java.name,
        )
        val payload = byteArrayOf(11)

        assertSame(
            payload,
            dispatchers.table.dispatchOrNull(PortalMethod.Generated(1100), payload, granted),
        )
        assertSame(
            payload,
            PortalDispatcherRegistry.dispatchOrNull(PortalMethod.Generated(1100), payload, granted),
        )

        assertFailsWith<IllegalStateException> {
            PortalDispatcherRegistry.register(intArrayOf(1101)) { _, _, _ -> ByteArray(0) }
        }
        assertFailsWith<IllegalStateException> { PortalDispatcherRegistry.bootstrapStrict(null) }
        assertFailsWith<IllegalStateException> {
            PortalDispatcherRegistry.bootstrapFromProperty(
                "${PublishedTableEchoService::class.java.name}=" +
                    "${PublishedTableEchoServiceImpl::class.java.name};" +
                    PublishedTableEchoServicePortalDispatcher::class.java.name,
                )
        }
    }

    @Test
    fun `generated dispatcher with CALLBACK_METHOD_IDS wires 5-arg handle and handle table release in worker driver`() {
        GeneratedCallbackAndHandlePortalDispatcher.closedCount.set(0)
        val entry =
            "${PublishedTableEchoService::class.java.name}=" +
                "${PublishedTableEchoServiceImpl::class.java.name};" +
                GeneratedCallbackAndHandlePortalDispatcher::class.java.name
        val table = PortalDispatcherTable.Builder().apply { bootstrapStrict(entry) }.build()

        assertFalse(table.supportsCallbacks(PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.PLAIN_METHOD_ID)))
        assertTrue(table.supportsCallbacks(PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.CALLBACK_METHOD_ID)))
        assertFalse(table.supportsCallbacks(PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.OPEN_HANDLE_METHOD_ID)))

        val workerDispatcher =
            object : PortalWorkerDispatcher {
                override fun supportsCallbacks(method: PortalMethod): Boolean = method is PortalMethod.Generated && table.supportsCallbacks(method)

                override fun dispatch(
                    method: PortalMethod,
                    payload: ByteArray,
                    capabilities: List<Capability.ReadFd>,
                ): ByteArray = dispatchWithCallbacks(method, payload, capabilities, null)

                override fun dispatchWithCallbacks(
                    method: PortalMethod,
                    payload: ByteArray,
                    capabilities: List<Capability.ReadFd>,
                    callbackSink: PortalWorkerCallbackSink?,
                ): ByteArray =
                    table.dispatchOrNull(method as PortalMethod.Generated, payload, capabilities, callbackSink)
                        ?: throw UnknownPortalMethod(method)
            }

        val cbReplyBody = PortalRequestWriter().apply { string("host-cb-ok") }.toByteArray()
        val cbReplyFrame =
            PortalFrame(
                PortalKind.CallbackReply,
                2,
                PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.CALLBACK_METHOD_ID),
                PortalCallbackWire.encodeOkReply(1, cbReplyBody, 4096),
                0,
            )
        val callHandlePayload =
            PortalRequestWriter()
                .apply {
                    int(1)
                    string("world")
                }.toByteArray()
        val frames =
            LinkedBlockingQueue<PortalWorkerReceive>(
                listOf(
                    PortalWorkerReceive.Frame(
                        PortalFrame(
                            PortalKind.Request,
                            1,
                            PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.PLAIN_METHOD_ID),
                            "plain".toByteArray(StandardCharsets.UTF_8),
                            0,
                        ),
                    ),
                    PortalWorkerReceive.Frame(
                        PortalFrame(
                            PortalKind.Request,
                            2,
                            PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.CALLBACK_METHOD_ID),
                            "ask".toByteArray(StandardCharsets.UTF_8),
                            0,
                        ),
                    ),
                    PortalWorkerReceive.Frame(cbReplyFrame),
                    PortalWorkerReceive.Frame(
                        PortalFrame(
                            PortalKind.Request,
                            3,
                            PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.OPEN_HANDLE_METHOD_ID),
                            "hi".toByteArray(StandardCharsets.UTF_8),
                            0,
                        ),
                    ),
                    PortalWorkerReceive.Frame(
                        PortalFrame(
                            PortalKind.Request,
                            4,
                            PortalMethod.Generated(GeneratedCallbackAndHandlePortalDispatcher.CALL_HANDLE_METHOD_ID),
                            callHandlePayload,
                            0,
                        ),
                    ),
                    PortalWorkerReceive.Frame(
                        PortalFrame(
                            PortalKind.Request,
                            5,
                            PortalInternalMethods.HANDLE_RELEASE,
                            PortalHandleTableScope.encodeReleasePayload(intArrayOf(1)),
                            0,
                        ),
                    ),
                    PortalWorkerReceive.PeerClosed,
                ),
            )
        val sent = CopyOnWriteArrayList<PortalFrame>()
        val transport =
            object : PortalWorkerTransport {
                override fun receive(): PortalWorkerReceive = frames.poll() ?: PortalWorkerReceive.PeerClosed

                override fun send(frame: PortalFrame) {
                    sent.add(frame)
                }

                override fun retire() = Unit
            }

        PortalWorkerDriver(transport = transport, dispatcher = workerDispatcher).run()

        // 1: plain Response, 2: CallbackYield + Response, 3: open slotId=1 Response, 4: greet Response, 5: empty release Response
        assertEquals(6, sent.size)
        assertEquals("plain", String(sent[0].payload.copyToByteArray(), StandardCharsets.UTF_8))
        assertEquals(PortalKind.CallbackYield, sent[1].kind)
        assertEquals("host-cb-ok", String(sent[2].payload.copyToByteArray(), StandardCharsets.UTF_8))
        assertEquals(1, PortalHandleTableScope.decodeSlotId(sent[3].payload.copyToByteArray()))
        assertEquals("hi:world", String(sent[4].payload.copyToByteArray(), StandardCharsets.UTF_8))
        assertContentEquals(ByteArray(0), sent[5].payload.copyToByteArray())
        assertEquals(1, GeneratedCallbackAndHandlePortalDispatcher.closedCount.get())
    }

    @Test
    fun `dispatcher table fails closed on CALLBACK_METHOD_IDS without 5-arg handle or undeclared callback ids`() {
        val brokenEntry =
            "${PublishedTableEchoService::class.java.name}=" +
                "${PublishedTableEchoServiceImpl::class.java.name};" +
                BrokenCallbackShapePortalDispatcher::class.java.name
        val brokenEx = assertFailsWith<IllegalArgumentException> {
            PortalDispatcherTable.Builder().bootstrapStrict(brokenEntry)
        }
        assertTrue(brokenEx.message.orEmpty().contains("5-arg handle"), brokenEx.message)

        val orphanEntry =
            "${PublishedTableEchoService::class.java.name}=" +
                "${PublishedTableEchoServiceImpl::class.java.name};" +
                OrphanCallbackIdPortalDispatcher::class.java.name
        val orphanEx = assertFailsWith<IllegalArgumentException> {
            PortalDispatcherTable.Builder().bootstrapStrict(orphanEntry)
        }
        assertTrue(orphanEx.message.orEmpty().contains("not declared in METHOD_IDS"), orphanEx.message)
    }
}
