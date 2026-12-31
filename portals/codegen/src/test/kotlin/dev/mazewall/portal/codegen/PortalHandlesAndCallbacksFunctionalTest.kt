package dev.mazewall.portal.codegen

import fixture.handlescallbacks.CodegenHandlesAndCallbacksService
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.util.concurrent.TimeUnit
import kotlin.io.path.appendText
import kotlin.io.path.createDirectories
import kotlin.io.path.writeText

@Tag("portal-testkit")
class PortalHandlesAndCallbacksFunctionalTest : PortalCodegenFunctionalTestBase() {
    @Timeout(value = 5, unit = TimeUnit.MINUTES)
    @Test
    fun `generated handle and callback stubs and dispatchers compile and round trip end to end`() {
        val apiJar = compileApiJar(projectDir)
        writeFixture(apiJar, listOf(CodegenHandlesAndCallbacksService::class.java.name), compileGenerated = true)
        projectDir.resolve("src/portalWorker/kotlin/fixture/Main.kt").writeText("package fixture\n")
        projectDir.resolve("build.gradle.kts").appendText(
            """

            sourceSets["test"].compileClasspath += sourceSets["portalWorker"].output
            sourceSets["test"].runtimeClasspath += sourceSets["portalWorker"].output
            tasks.register<JavaExec>("handlesAndCallbacksRoundTrip") {
                dependsOn("testClasses", "portalWorkerClasses")
                classpath = sourceSets["test"].runtimeClasspath
                mainClass.set("fixture.HandlesAndCallbacksMainKt")
            }
            """.trimIndent() + "\n",
        )
        val testMain = projectDir.resolve("src/test/kotlin/fixture/HandlesAndCallbacksMain.kt")
        testMain.parent.createDirectories()
        testMain.writeText(
            roundTripMainHeader() +
                roundTripBrokerHeaderSource() +
                roundTripBrokerHandlesSource() +
                roundTripAssertionsSource(),
        )

        val result = runner("handlesAndCallbacksRoundTrip").build()
        assertBuilt(result, ":compileKotlin")
        assertBuilt(result, ":compilePortalWorkerKotlin")
        assertTrue(result.output.contains("HANDLES_AND_CALLBACKS_ROUND_TRIP_OK"), result.output)
    }

    private fun roundTripMainHeader(): String =
        """
        @file:OptIn(
            dev.mazewall.enforcer.api.MazewallExperimental::class,
            dev.mazewall.platform.lifecycle.MazewallInternal::class,
        )
        package fixture

        import dev.mazewall.portal.Capability
        import dev.mazewall.portal.PortalBlob
        import dev.mazewall.portal.PortalCallException
        import dev.mazewall.portal.PortalHandlePin
        import dev.mazewall.portal.PortalHandleToken
        import dev.mazewall.portal.PortalHandles
        import fixture.handlescallbacks.CodegenHandlesAndCallbacksService
        import fixture.handlescallbacks.CodegenHandlesAndCallbacksServicePortalDispatcher
        import fixture.handlescallbacks.CodegenHandlesAndCallbacksServicePortalStub
        import fixture.handlescallbacks.CodegenProgressCallback
        import fixture.handlescallbacks.CodegenSessionHandle
        import fixture.handlescallbacks.CodegenTagFilter
        import fixture.handlescallbacks.HandleEntry
        import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
        import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
        import dev.mazewall.portal.wire.PortalCallbackOutcome
        import dev.mazewall.portal.wire.PortalCallbackSpec
        import dev.mazewall.portal.wire.PortalCodec
        import dev.mazewall.portal.wire.PortalGeneratedContract
        import dev.mazewall.portal.wire.PortalHandleStubFactory
        import dev.mazewall.portal.wire.PortalHandleTableScope
        import dev.mazewall.portal.wire.PortalMethod
        import dev.mazewall.portal.wire.PortalRequestWriter
        import dev.mazewall.portal.wire.PortalWireBroker
        import dev.mazewall.portal.wire.PortalWorkerCallbackSink
        import dev.mazewall.portal.wire.ReplyBudgetProfile
        import dev.mazewall.portal.wire.WorkerHandleTable
        import dev.mazewall.portal.wire.drainAuxiliaryDescriptors
        import dev.mazewall.portal.wire.withAuxiliaryFdBudget
        import java.io.IOException
        import java.util.concurrent.atomic.AtomicInteger

        private val closedHandles = AtomicInteger(0)

        class ServiceImpl : CodegenHandlesAndCallbacksService {
            override fun ping(name: String): String = "pong:${'$'}name"

            override fun openSession(name: String): CodegenSessionHandle =
                object : CodegenSessionHandle {
                    private val items = mutableListOf<HandleEntry>()
                    override fun append(entry: HandleEntry): HandleEntry {
                        val updated = HandleEntry("${'$'}name:${'$'}{entry.key}", entry.count + 1)
                        items.add(updated)
                        return updated
                    }
                    override fun summary(): String = items.joinToString(",") { "${'$'}{it.key}=${'$'}{it.count}" }
                    override fun reset() { items.clear() }
                    override fun readWithGrant(fd: Capability.ReadFd): String = name
                    override fun exportBlob(prefix: String): PortalBlob =
                        PortalBlob.fromBytes("${'$'}prefix:${'$'}{summary()}".encodeToByteArray())
                    override fun close() { closedHandles.incrementAndGet() }
                }

            override fun runWithCallbacks(
                label: String,
                progress: CodegenProgressCallback,
                filter: CodegenTagFilter,
            ): HandleEntry {
                progress.onNote("start:${'$'}label")
                val kept = filter.accept(label)
                val next = progress.onStep(1, HandleEntry(label, if (kept) 10 else 0))
                progress.onNote(null)
                return next
            }

            override fun streamWithCallback(seed: String, filter: CodegenTagFilter): PortalBlob {
                val suffix = if (filter.accept(seed)) "ok" else "skip"
                return PortalBlob.fromBytes("${'$'}seed:${'$'}suffix".encodeToByteArray())
            }
        }
        """.trimIndent() + "\n\n"

    private fun roundTripBrokerHeaderSource(): String =
        """
        private fun loopbackBroker(
            handleTable: WorkerHandleTable,
            epoch: Int,
            phaseCounter: AtomicInteger,
            dispatchFn: (PortalMethod.Generated, ByteArray, List<Capability.ReadFd>, PortalWorkerCallbackSink?) -> ByteArray,
        ): PortalWireBroker {
            fun makeSink(spec: PortalCallbackSpec): PortalWorkerCallbackSink =
                object : PortalWorkerCallbackSink {
                    override fun newRequestWriter(slotIndex: Int, methodIndex: Int): PortalRequestWriter =
                        PortalRequestWriter(65536).apply {
                            varint(slotIndex)
                            varint(methodIndex)
                        }

                    override fun invoke(
                        writer: PortalRequestWriter,
                        declaredExceptions: Array<Class<out Throwable>>?,
                    ): PortalCodec.Reader {
                        val phase2 = spec.dispatcher.decode(PortalCodec.Reader(writer.toByteArray(), "cb"), 65536)
                        phaseCounter.incrementAndGet()
                        return when (val outcome = phase2()) {
                            is PortalCallbackOutcome.Ok -> PortalCodec.Reader(outcome.payload, "cbReply")
                            is PortalCallbackOutcome.DeclaredError -> {
                                val exClass = declaredExceptions?.get(outcome.declaredIndex)
                                    ?: error("unexpected declared error index ${'$'}{outcome.declaredIndex}")
                                throw exClass.getConstructor(String::class.java).newInstance(outcome.message)
                            }
                        }
                    }
                }

            return object : PortalWireBroker {
                override fun <T> invokeValidated(
                    method: PortalMethod,
                    payload: ByteArray,
                    vararg granted: Capability.ReadFd,
                    decodeReply: (ByteArray) -> T,
                ): T = decodeReply(PortalHandleTableScope.withTable(handleTable) {
                    dispatchFn(method as PortalMethod.Generated, payload, granted.toList(), null)
                })

                override fun <T> invokeEncoded(
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    encode: (PortalRequestWriter) -> Unit,
                    decodeReply: (ByteArray) -> T,
                ): T = decodeReply(PortalHandleTableScope.withTable(handleTable) {
                    dispatchFn(method as PortalMethod.Generated, PortalRequestWriter().apply(encode).toByteArray(), granted.toList(), null)
                })

                override fun <T> invokeReconstructed(
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    decodeReply: (ByteArray) -> (() -> T),
                ): T {
                    val payload = encode?.let { PortalRequestWriter().apply(it).toByteArray() } ?: ByteArray(0)
                    val reply = PortalHandleTableScope.withTable(handleTable) {
                        dispatchFn(method as PortalMethod.Generated, payload, granted.toList(), null)
                    }
                    return decodeReply(reply)()
                }

                override fun <T> invokeWithCallbacks(
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    replyProfile: ReplyBudgetProfile,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    callbacks: PortalCallbackSpec,
                    decodeReply: (ByteArray) -> T,
                ): T {
                    val payload = encode?.let { PortalRequestWriter().apply(it).toByteArray() } ?: ByteArray(0)
                    val reply = PortalHandleTableScope.withTable(handleTable) {
                        dispatchFn(method as PortalMethod.Generated, payload, granted.toList(), makeSink(callbacks))
                    }
                    return decodeReply(reply)
                }

                override fun invokeOutboundBlobWithCallbacks(
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    maxBulkOutputBytes: Long,
                    callbacks: PortalCallbackSpec,
                ): PortalBlob {
                    val payload = encode?.let { PortalRequestWriter().apply(it).toByteArray() } ?: ByteArray(0)
                    val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = false)
                    val reply = try {
                        PortalAuxiliaryDescriptors.withScope(scope) {
                            PortalHandleTableScope.withTable(handleTable) {
                                dispatchFn(method as PortalMethod.Generated, payload, granted.toList(), makeSink(callbacks))
                            }
                        }
                    } finally {
                        scope.close()
                    }
                    return RuntimePortalSynthesizer.wrapInlineBlobForLoopback(reply, maxBulkOutputBytes)
                }
        """.trimIndent() + "\n"

    private fun roundTripBrokerHandlesSource(): String =
        """
                override fun <H : AutoCloseable> invokeHandleOpen(
                    method: PortalMethod,
                    handleTypeId: Int,
                    handleContractName: String,
                    vararg granted: Capability.ReadFd,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    factory: PortalHandleStubFactory<H>,
                ): H {
                    val payload = encode?.let { PortalRequestWriter().apply(it).toByteArray() } ?: ByteArray(0)
                    val reply = PortalHandleTableScope.withTable(handleTable) {
                        dispatchFn(method as PortalMethod.Generated, payload, granted.toList(), null)
                    }
                    val slotId = PortalHandleTableScope.decodeSlotId(reply, "open")
                    val pin = PortalHandlePin(
                        token = PortalHandleToken.pack(epoch, slotId),
                        contractName = handleContractName,
                        isEpochLive = { true },
                        onReleaseSync = { token ->
                            val releasePayload = PortalHandleTableScope.encodeReleasePayload(intArrayOf(token.slotId))
                            PortalHandleTableScope.handleReleasePayload(handleTable, releasePayload)
                        },
                    )
                    return factory.create(this, pin)
                }

                private fun dispatchPinned(
                    pin: PortalHandlePin,
                    method: PortalMethod,
                    granted: List<Capability.ReadFd>,
                    encode: ((PortalRequestWriter) -> Unit)?,
                ): ByteArray {
                    val token = pin.enterCall()
                    return try {
                        val w = PortalRequestWriter().apply {
                            int(token.slotId)
                            encode?.invoke(this)
                        }
                        PortalHandleTableScope.withTable(handleTable) {
                            dispatchFn(method as PortalMethod.Generated, w.toByteArray(), granted, null)
                        }
                    } finally {
                        pin.exitCall()
                    }
                }

                override fun <T> invokePinnedValidated(
                    pin: PortalHandlePin,
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    replyProfile: ReplyBudgetProfile,
                    decodeReply: (ByteArray) -> T,
                ): T = decodeReply(dispatchPinned(pin, method, granted.toList(), null))

                override fun <T> invokePinnedEncoded(
                    pin: PortalHandlePin,
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    replyProfile: ReplyBudgetProfile,
                    encode: (PortalRequestWriter) -> Unit,
                    decodeReply: (ByteArray) -> T,
                ): T = decodeReply(dispatchPinned(pin, method, granted.toList(), encode))

                override fun <T> invokePinnedReconstructed(
                    pin: PortalHandlePin,
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    decodeReply: (ByteArray) -> (() -> T),
                ): T = decodeReply(dispatchPinned(pin, method, granted.toList(), encode))()

                override fun invokePinnedOutboundBlob(
                    pin: PortalHandlePin,
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    maxBulkOutputBytes: Long,
                ): PortalBlob {
                    val token = pin.enterCall()
                    return try {
                        val w = PortalRequestWriter().withAuxiliaryFdBudget(0).apply {
                            int(token.slotId)
                            encode?.invoke(this)
                        }
                        val aux = w.drainAuxiliaryDescriptors()
                        val scope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = false)
                        val reply = try {
                            PortalAuxiliaryDescriptors.withScope(scope) {
                                PortalHandleTableScope.withTable(handleTable) {
                                    dispatchFn(method as PortalMethod.Generated, w.toByteArray(), granted.toList(), null)
                                }
                            }
                        } finally {
                            scope.close()
                            PortalAuxiliaryDescriptors.closeTemporary(aux)
                        }
                        RuntimePortalSynthesizer.wrapInlineBlobForLoopback(reply, maxBulkOutputBytes)
                    } finally {
                        pin.exitCall()
                    }
                }
            }
        }
        """.trimIndent() + "\n\n"

    private fun roundTripAssertionsSource(): String =
        """
        private fun verifyService(
            stub: CodegenHandlesAndCallbacksService,
            expectedEpoch: Int,
            phaseCounter: AtomicInteger,
        ) {
            check(stub.ping("v5") == "pong:v5")

            val beforeClose = closedHandles.get()
            val handle = stub.openSession("alpha")
            check(PortalHandles.isLive(handle))
            check(PortalHandles.workerEpoch(handle) == expectedEpoch)
            check(handle.toString().startsWith("PortalHandleProxy(CodegenSessionHandle,"))
            val e1 = handle.append(HandleEntry("k", 41))
            check(e1 == HandleEntry("alpha:k", 42))
            check(handle.summary() == "alpha:k=42")
            handle.exportBlob("out").use { blob ->
                val text = blob.asInputStream().use { it.readAllBytes().decodeToString() }
                check(text == "out:alpha:k=42") { "unexpected blob text: ${'$'}text" }
            }
            handle.reset()
            check(handle.summary() == "")
            handle.close()
            check(!PortalHandles.isLive(handle))
            check(closedHandles.get() == beforeClose + 1)
            check(runCatching { handle.summary() }.exceptionOrNull() is PortalCallException)

            val notes = mutableListOf<String?>()
            val beforePhase = phaseCounter.get()
            val cbResult = stub.runWithCallbacks(
                "item",
                object : CodegenProgressCallback {
                    override fun onStep(step: Int, entry: HandleEntry): HandleEntry =
                        HandleEntry("${'$'}{entry.key}#${'$'}step", entry.count + 5)
                    override fun onNote(message: String?) { notes.add(message) }
                },
                CodegenTagFilter { tag -> tag == "item" },
            )
            check(cbResult == HandleEntry("item#1", 15))
            check(notes == listOf("start:item", null))
            check(phaseCounter.get() - beforePhase == 4)

            val thrown = runCatching {
                stub.runWithCallbacks(
                    "boom",
                    object : CodegenProgressCallback {
                        override fun onStep(step: Int, entry: HandleEntry): HandleEntry {
                            throw IOException("bad\r\nline")
                        }
                        override fun onNote(message: String?) {}
                    },
                    CodegenTagFilter { true },
                )
            }.exceptionOrNull()
            check(thrown is IOException && thrown.message == "badline") { "unexpected thrown: ${'$'}thrown" }

            stub.streamWithCallback("seed", CodegenTagFilter { true }).use { blob ->
                val text = blob.asInputStream().use { it.readAllBytes().decodeToString() }
                check(text == "seed:ok") { "unexpected callback blob text: ${'$'}text" }
            }
        }

        fun main() {
            val impl = ServiceImpl()
            val stubFingerprint =
                CodegenHandlesAndCallbacksServicePortalStub::class.java
                    .getAnnotation(PortalGeneratedContract::class.java)
                    .schemaId
            val synthesized =
                RuntimePortalSynthesizer.synthesizeDispatcher(
                    contract = CodegenHandlesAndCallbacksService::class.java,
                    expectedFingerprint = stubFingerprint,
                )
            check(CodegenHandlesAndCallbacksServicePortalDispatcher.METHOD_IDS.contentEquals(synthesized.methodIds))
            check(CodegenHandlesAndCallbacksServicePortalDispatcher.CALLBACK_METHOD_IDS.contentEquals(synthesized.callbackMethodIds))

            val phaseCounter = AtomicInteger(0)
            // 1. Generated Stub <-> Generated Dispatcher
            WorkerHandleTable().use { table ->
                val broker = loopbackBroker(table, 7, phaseCounter) { method, payload, granted, sink ->
                    CodegenHandlesAndCallbacksServicePortalDispatcher.handle(impl, method, payload, granted, sink)
                }
                verifyService(CodegenHandlesAndCallbacksServicePortalStub(broker), 7, phaseCounter)
            }
            // 2. Cross-wire parity: Generated Stub <-> RuntimePortalSynthesizer Dispatcher
            WorkerHandleTable().use { table ->
                val broker = loopbackBroker(table, 9, phaseCounter) { method, payload, granted, sink ->
                    synthesized.dispatch(impl, method.wire, payload, granted, sink)
                }
                verifyService(CodegenHandlesAndCallbacksServicePortalStub(broker), 9, phaseCounter)
            }
            println("HANDLES_AND_CALLBACKS_ROUND_TRIP_OK")
        }
        """.trimIndent() + "\n"
}
