package dev.mazewall.portal.codegen

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalWorkerArtifact
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalGenerationMeasurement
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.PortalWorkerReady
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.worker.PortalWorkerMain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger

internal fun boundedDispatcherMainSource(): String =
    """
    @file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
    package fixture
    import dev.mazewall.portal.PortalCallException
    import dev.mazewall.portal.wire.PortalCodec
    import dev.mazewall.portal.spi.PortalFrame
    import dev.mazewall.portal.PortalInvocationEvidence
    import dev.mazewall.portal.wire.PortalMethod
    import dev.mazewall.portal.wire.PortalRequestWriter
    private fun idFor(name: String): PortalMethod.Generated =
        when (name) {
            "listInts" -> PortalMethod.Generated(BoundedEncodeServicePortalDispatcher.LISTINTS_METHOD_ID)
            "echoString" -> PortalMethod.Generated(BoundedEncodeServicePortalDispatcher.ECHOSTRING_METHOD_ID)
            "echoStrings" -> PortalMethod.Generated(BoundedEncodeServicePortalDispatcher.ECHOSTRINGS_METHOD_ID)
            "sendLists" -> PortalMethod.Generated(BoundedEncodeServicePortalDispatcher.SENDLISTS_METHOD_ID)
            "sendThrowingPojo" -> PortalMethod.Generated(BoundedEncodeServicePortalDispatcher.SENDTHROWINGPOJO_METHOD_ID)
            else -> error("unknown method: " + name)
        }
    fun main() {
        var elementReads = 0
        val counting16385 = object : java.util.AbstractList<Int>() {
            override val size: Int = PortalCodec.MAX_COLLECTION_ELEMENTS + 1
            override fun get(index: Int): Int {
                elementReads++
                return index
            }
        }
        val counting4Strings = object : java.util.AbstractList<String>() {
            override val size: Int = 4
            override fun get(index: Int): String {
                elementReads++
                return "x".repeat(20)
            }
        }
        val service = object : BoundedEncodeService {
            override fun listInts(values: List<Int>): List<Int> =
                if (values.size == 1) counting16385 else List(PortalCodec.MAX_COLLECTION_ELEMENTS) { 1 }
            override fun echoString(value: String): String = value
            override fun echoStrings(values: List<String>): List<String> = counting4Strings
            override fun sendLists(values: List<String>): Int = values.size
            override fun sendThrowingPojo(value: ThrowingGetterPojo): Int = 0
        }

        // Exact 16,384-element reply succeeds; 16,385 fails before reading any elements.
        val exactReply = BoundedEncodeServicePortalDispatcher.handle(
            service,
            idFor("listInts"),
            PortalCodec.encodeInt(0),
            emptyList(),
        )
        check(PortalCodec.Reader(exactReply).collectionCount() == PortalCodec.MAX_COLLECTION_ELEMENTS)
        val overCount = try {
            BoundedEncodeServicePortalDispatcher.handle(
                service,
                idFor("listInts"),
                PortalCodec.concat(listOf(PortalCodec.encodeInt(1), PortalCodec.encodeInt(0))),
                emptyList(),
            )
            error("expected 16,385 reply rejection")
        } catch (e: PortalCallException) {
            e
        }
        check(overCount.evidence == PortalInvocationEvidence.NOT_STARTED)
        check(elementReads == 0) { "expected 0 element reads before rejection, saw " + elementReads }

        // Reply exceeding 8 MiB rejects before creating an over-limit encoded array.
        val giant = "a".repeat(PortalFrame.MAX_PAYLOAD - 3)
        val hugeReply = try {
            BoundedEncodeServicePortalDispatcher.handle(
                service,
                idFor("echoString"),
                PortalCodec.encodeString(giant),
                emptyList(),
            )
            error("expected >8 MiB string reply rejection")
        } catch (e: PortalCallException) {
            e
        }
        check(hugeReply.evidence == PortalInvocationEvidence.NOT_STARTED)

        // Small reply byte limit rejects >64B string and stops counting List<String> mid-traversal before element 3.
        PortalRequestWriter.withReplyLimit(64) {
            val strAborted = try {
                BoundedEncodeServicePortalDispatcher.handle(
                    service,
                    idFor("echoString"),
                    PortalCodec.encodeString("x".repeat(61)),
                    emptyList(),
                )
                error("expected 64-byte string reply limit failure")
            } catch (e: PortalCallException) {
                e
            }
            check(strAborted.evidence == PortalInvocationEvidence.NOT_STARTED)

            elementReads = 0
            val listAborted = try {
                BoundedEncodeServicePortalDispatcher.handle(
                    service,
                    idFor("echoStrings"),
                    PortalCodec.encodeInt(0),
                    emptyList(),
                )
                error("expected 64-byte list reply limit failure")
            } catch (e: PortalCallException) {
                e
            }
            check(listAborted.evidence == PortalInvocationEvidence.NOT_STARTED)
            check(elementReads == 3) { "expected stop at element 2 (3 reads), saw " + elementReads }

            val exact = BoundedEncodeServicePortalDispatcher.handle(
                service,
                idFor("echoString"),
                PortalCodec.encodeString("x".repeat(60)),
                emptyList(),
            )
            check(PortalCodec.Reader(exact).string().length == 60)
        }
        println("BOUNDED_DISPATCHER_OK")
    }
    """.trimIndent()

private fun newBoundedEchoMockLauncher(
    generation: PortalWorkerGeneration,
    dispatchedRequests: AtomicInteger,
    peerThreads: MutableList<Thread>,
): ProcessLauncher =
    object : ProcessLauncher by RealProcessLauncher {
        override fun startProcess(
            args: List<String>,
            redirectErrorStream: Boolean,
            preparation: JvmLaunchPreparation,
        ): Process {
            val mainIdx = args.indexOf(PortalWorkerMain::class.java.name)
            val epPath = args[mainIdx + 1]
            val child = ProcessBuilder("cat").redirectErrorStream(true).start()
            val peer =
                Thread {
                    PortalChannel(RealSocketManager.connect(epPath)).retireAfter { channel ->
                        val authFrame = channel.receive(10_000).first
                        val lines =
                            authFrame.payload
                                .copyToByteArray()
                                .toString(Charsets.UTF_8)
                                .removeSuffix("\n")
                                .split('\n')
                        val session = lines[1].removePrefix("session=")
                        val launch = lines[3].removePrefix("launch=")
                        val resources = lines[4].removePrefix("resources=")
                        val deadline = Deadline.afterMillis(10_000)
                        val permit = PortalParentAuthorization.accept(authFrame, session, child.pid(), launch, resources)
                        channel.sendControl(permit.acknowledgement(), deadline)
                        channel.sendControl(PortalWorkerReady(session, child.pid(), generation, launch, resources).frame(), deadline)
                        while (!Thread.currentThread().isInterrupted) {
                            val req = runCatching { channel.receive(10_000).first }.getOrNull() ?: break
                            dispatchedRequests.incrementAndGet()
                            channel.send(PortalFrame(PortalKind.Response, req.requestId, req.method, PortalPayload(req.payload.copyToByteArray()), 0))
                        }
                    }
                }
            peer.isDaemon = true
            peer.start()
            peerThreads += peer
            return child
        }
    }

internal fun verifyLiveBrokerRequestBounds(
    projectDir: Path,
    apiJar: Path,
    expectInvocationFailure: (() -> Unit) -> Throwable,
) {
    val generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
    val dispatchedRequests = AtomicInteger(0)
    val peerThreads = mutableListOf<Thread>()
    val dummyBundle = Files.write(projectDir.resolve("dummy-bounded-worker.zip"), ByteArray(0))
    val launcher = newBoundedEchoMockLauncher(generation, dispatchedRequests, peerThreads)

    val broker =
        ProcessBroker(
            launcher = launcher,
            workerClasspath = projectDir.toString(),
            instanceMode = PortalInstanceMode.STATELESS,
            workerLaunch = PortalWorkerLaunch(emptyList(), PortalWorkerArtifact(dummyBundle, "0".repeat(64)), PortalGenerationMeasurement { _, _, _ -> generation }),
            limits = PortalRuntimeLimits(
                maxRequestBytes = 32,
                startupTimeout = Duration.ofMillis(5_000L),
                callTimeout = Duration.ofMillis(5_000L),
                closeTimeout = Duration.ofMillis(2_000L),
            ),
        )
    try {
        broker.start()
        val classesDir = projectDir.resolve("build/classes/kotlin/main").toUri().toURL()
        val apiClassLoader = URLClassLoader(arrayOf(apiJar.toUri().toURL()), PortalWireBroker::class.java.classLoader)
        URLClassLoader(arrayOf(classesDir), apiClassLoader).use { loader ->
            val serviceInterface = loader.loadClass("fixture.BoundedEncodeService")
            val pojoClass = loader.loadClass("fixture.ThrowingGetterPojo")
            val stubClass = loader.loadClass("fixture.BoundedEncodeServicePortalStub")
            val stub = stubClass.getConstructor(PortalWireBroker::class.java).newInstance(broker)

            val sendListsMethod = serviceInterface.getMethod("sendLists", List::class.java)
            val echoStringMethod = serviceInterface.getMethod("echoString", String::class.java)
            val sendPojoMethod = serviceInterface.getMethod("sendThrowingPojo", pojoClass)

            // 16,385 and 40-element lists reject before iterating or dispatching.
            var elementReads = 0
            val overCount = object : java.util.AbstractList<String>() {
                override val size: Int = 40

                override fun get(index: Int): String {
                    elementReads++
                    return "a"
                }
            }
            val callFailure = expectInvocationFailure { sendListsMethod.invoke(stub, overCount) } as PortalCallException
            assertEquals(PortalInvocationEvidence.NOT_STARTED, callFailure.evidence)
            assertEquals(0, elementReads)
            assertEquals(0, dispatchedRequests.get())

            // Multi-element list stops mid-traversal once an item pushes over the 32-byte limit.
            val midList = object : java.util.AbstractList<String>() {
                override val size: Int = 4

                override fun get(index: Int): String {
                    elementReads++
                    return if (index == 2) "x".repeat(30) else "a"
                }
            }
            val midFailure = expectInvocationFailure { sendListsMethod.invoke(stub, midList) } as PortalCallException
            assertEquals(PortalInvocationEvidence.NOT_STARTED, midFailure.evidence)
            assertEquals(3, elementReads, "element 3 must never be visited after element 2 exceeds budget")
            assertEquals(0, dispatchedRequests.get())

            // Oversized string rejects before dispatch; exact 32-byte string dispatches and returns.
            val strFailure = expectInvocationFailure { echoStringMethod.invoke(stub, "a".repeat(29)) } as PortalCallException
            assertEquals(PortalInvocationEvidence.NOT_STARTED, strFailure.evidence)
            assertEquals(0, dispatchedRequests.get())

            assertEquals("a".repeat(28), echoStringMethod.invoke(stub, "a".repeat(28)))
            assertEquals(1, dispatchedRequests.get())

            // Throwing POJO getter propagates exact IllegalStateException without dispatching.
            val throwingPojo = pojoClass.getConstructor(String::class.java, Boolean::class.javaPrimitiveType).newInstance("ok", true)
            val getterFailure = expectInvocationFailure { sendPojoMethod.invoke(stub, throwingPojo) }
            assertTrue(getterFailure is IllegalStateException)
            assertEquals("user getter exploded", getterFailure.message)
            assertEquals(1, dispatchedRequests.get())
        }
    } finally {
        broker.close()
        peerThreads.forEach { it.interrupt() }
        peerThreads.forEach { it.join(1_000) }
    }
}
