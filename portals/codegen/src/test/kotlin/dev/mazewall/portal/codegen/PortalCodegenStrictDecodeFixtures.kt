package dev.mazewall.portal.codegen

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalWorkerArtifact
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.codegen.testapi.StrictContractService
import dev.mazewall.portal.codegen.testapi.StrictDto
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalGenerationMeasurement
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.PortalWorkerReady
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.spi.openGrantedRead
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.worker.PortalWorkerMain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import java.net.URL
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport

internal fun strictDecodeDispatcherMainSource(): String =
    """
    @file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
    package fixture
    import dev.mazewall.portal.Capability
    import dev.mazewall.portal.wire.PortalCodec
    import dev.mazewall.portal.PortalMalformedPayloadException
    import dev.mazewall.portal.wire.PortalMethod
    import dev.mazewall.portal.codegen.testapi.StrictContractService
    import dev.mazewall.portal.codegen.testapi.StrictContractServicePortalDispatcher
    import dev.mazewall.portal.codegen.testapi.StrictDto
    private fun idFor(name: String): PortalMethod.Generated =
        when (name) {
            "unitOp" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.UNITOP_METHOD_ID)
            "echoInt" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.ECHOINT_METHOD_ID)
            "echoBool" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.ECHOBOOL_METHOD_ID)
            "echoString" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.ECHOSTRING_METHOD_ID)
            "echoMap" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.ECHOMAP_METHOD_ID)
            "buildDto" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.BUILDDTO_METHOD_ID)
            "acceptDto" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.ACCEPTDTO_METHOD_ID)
            "acceptPair" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.ACCEPTPAIR_METHOD_ID)
            "readGrant" -> PortalMethod.Generated(StrictContractServicePortalDispatcher.READGRANT_METHOD_ID)
            else -> error("unknown method: " + name)
        }
    private fun expectMalformed(block: () -> Unit) {
        try {
            block()
            error("expected PortalMalformedPayloadException")
        } catch (_: PortalMalformedPayloadException) {
        }
    }
    fun main() {
        var entries = 0
        val service = object : StrictContractService {
            override fun unitOp() { entries++ }
            override fun echoInt(value: Int): Int {
                entries++
                require(value >= 0) { "service rejected negative value" }
                return value
            }
            override fun echoBool(value: Boolean): Boolean { entries++; return value }
            override fun echoString(value: String): String { entries++; return value }
            override fun echoMap(values: Map<String, Int>): Map<String, Int> { entries++; return values }
            override fun buildDto(label: String): StrictDto { entries++; return StrictDto(label, 7) }
            override fun acceptDto(value: StrictDto): Int { entries++; return value.count }
            override fun acceptPair(first: StrictDto, second: StrictDto?): Int {
                entries++
                return first.count + (second?.count ?: 0)
            }
            override fun readGrant(fd: Capability.ReadFd, label: String): Int { entries++; return label.length }
        }

        // 1. Trailing and truncated payloads rejected before service entry.
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(service, idFor("echoInt"), PortalCodec.encodeInt(1) + byteArrayOf(9), emptyList())
        }
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(service, idFor("echoInt"), byteArrayOf(0, 1), emptyList())
        }
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(service, idFor("unitOp"), byteArrayOf(1), emptyList())
        }
        // 2. Noncanonical boolean byte 2, invalid UTF-8 C3 28, and duplicate map keys.
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(service, idFor("echoBool"), byteArrayOf(2), emptyList())
        }
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(
                service,
                idFor("echoString"),
                PortalCodec.encodeInt(2) + byteArrayOf(0xC3.toByte(), 0x28),
                emptyList(),
            )
        }
        val dupMap = PortalCodec.concat(
            listOf(
                PortalCodec.encodeInt(2),
                PortalCodec.encodeString("k"),
                PortalCodec.encodeInt(1),
                PortalCodec.encodeString("k"),
                PortalCodec.encodeInt(2),
            ),
        )
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(service, idFor("echoMap"), dupMap, emptyList())
        }
        // 3. Missing capability rejected before service entry (extra/exact capabilities covered via real grants below).
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(service, idFor("readGrant"), PortalCodec.encodeString("ok"), emptyList())
        }
        check(entries == 0) { "service entered " + entries + " times on malformed requests" }

        // 4. Positive controls and non-wire IllegalArgumentException distinction.
        check(PortalCodec.Reader(StrictContractServicePortalDispatcher.handle(service, idFor("echoInt"), PortalCodec.encodeInt(5), emptyList())).int() == 5)
        check(PortalCodec.Reader(StrictContractServicePortalDispatcher.handle(service, idFor("echoBool"), PortalCodec.encodeBoolean(true), emptyList())).boolean())
        check(PortalCodec.Reader(StrictContractServicePortalDispatcher.handle(service, idFor("echoString"), PortalCodec.encodeString("ok"), emptyList())).string() == "ok")
        check(StrictContractServicePortalDispatcher.handle(service, idFor("unitOp"), ByteArray(0), emptyList()).isEmpty())
        check(entries == 4)
        val businessFailure = try {
            StrictContractServicePortalDispatcher.handle(service, idFor("echoInt"), PortalCodec.encodeInt(-1), emptyList())
            error("expected business IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            e
        }
        check(businessFailure.message == "service rejected negative value")
        val dtoBytes = PortalCodec.concat(listOf(PortalCodec.encodeString("invalid-dto"), PortalCodec.encodeInt(1)))
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(
                service, idFor("acceptDto"), dtoBytes + byteArrayOf(9), emptyList(),
            )
        }
        val dtoFailure = try {
            StrictContractServicePortalDispatcher.handle(
                service,
                idFor("acceptDto"),
                dtoBytes,
                emptyList(),
            )
            error("expected DTO IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            e
        }
        check(dtoFailure.message == "rejected by dto")
        val goodDto = PortalCodec.concat(listOf(PortalCodec.encodeString("ok"), PortalCodec.encodeInt(5)))
        val pairMethod = idFor("acceptPair")
        val present = goodDto + PortalCodec.encodeBoolean(true) + goodDto
        val absent = goodDto + PortalCodec.encodeBoolean(false)
        check(PortalCodec.Reader(StrictContractServicePortalDispatcher.handle(service, pairMethod, present, emptyList())).int() == 10)
        check(PortalCodec.Reader(StrictContractServicePortalDispatcher.handle(service, pairMethod, absent, emptyList())).int() == 5)
        expectMalformed {
            StrictContractServicePortalDispatcher.handle(
                service, pairMethod, dtoBytes + byteArrayOf(2), emptyList(),
            )
        }
        println("STRICT_DECODE_DISPATCHER_OK")
    }
    """.trimIndent()

internal fun newStrictStubMockLauncher(
    generation: PortalWorkerGeneration,
    queuedReplies: ConcurrentLinkedQueue<ByteArray>,
    peerThreads: MutableList<Thread>,
    readySignals: Semaphore,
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
                        channel.sendControl(PortalParentAuthorization(session, child.pid(), launch, resources).acknowledgement(), deadline)
                        channel.sendControl(PortalWorkerReady(session, child.pid(), generation, launch, resources).frame(), deadline)
                        readySignals.release()
                        while (!Thread.currentThread().isInterrupted) {
                            val req = runCatching { channel.receive(10_000).first }.getOrNull() ?: break
                            val body = queuedReplies.poll() ?: ByteArray(0)
                            channel.send(PortalFrame(PortalKind.Response, req.requestId, req.method, PortalPayload(body), 0))
                        }
                    }
                }
            peer.isDaemon = true
            peer.start()
            peerThreads += peer
            return child
        }
    }

internal fun exerciseStubMalformedReplies(
    projectDir: Path,
    classesDir: URL,
    broker: ProcessBroker,
    launcher: ProcessLauncher,
    generation: PortalWorkerGeneration,
    dummyBundle: Path,
    queuedReplies: ConcurrentLinkedQueue<ByteArray>,
    readySignals: Semaphore,
) {
    URLClassLoader(arrayOf(classesDir), StrictContractService::class.java.classLoader).use { loader ->
        val stubClass = loader.loadClass("dev.mazewall.portal.codegen.testapi.StrictContractServicePortalStub")
        val stub = stubClass.getConstructor(PortalWireBroker::class.java).newInstance(broker) as StrictContractService
        var observedReady = 1

        fun awaitReplaced(expectedSpawns: Int) {
            val wait = Deadline.afterMillis(5_000)
            while (observedReady < expectedSpawns) {
                val remainingMs = wait.remainingMillis()
                check(remainingMs > 0 && readySignals.tryAcquire(remainingMs.toLong(), TimeUnit.MILLISECONDS)) {
                    "timed out waiting for replacement worker $expectedSpawns ready signal"
                }
                observedReady++
            }
            while ((broker.spawnedWorkers() < expectedSpawns || broker.idleSize() == 0) && wait.remainingMillis() > 0) {
                LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1))
            }
            assertEquals(expectedSpawns, broker.spawnedWorkers())
        }

        queuedReplies += byteArrayOf(1)
        assertThrows(PortalMalformedPayloadException::class.java) { stub.unitOp() }
        awaitReplaced(2)

        queuedReplies += PortalCodec.encodeInt(1) + byteArrayOf(9)
        assertThrows(PortalMalformedPayloadException::class.java) { stub.echoInt(1) }
        awaitReplaced(3)

        queuedReplies += byteArrayOf(0, 1)
        assertThrows(PortalMalformedPayloadException::class.java) { stub.echoInt(1) }
        awaitReplaced(4)

        queuedReplies += byteArrayOf(2)
        assertThrows(PortalMalformedPayloadException::class.java) { stub.echoBool(true) }
        awaitReplaced(5)

        queuedReplies += PortalCodec.encodeInt(2) + byteArrayOf(0xC3.toByte(), 0x28)
        assertThrows(PortalMalformedPayloadException::class.java) { stub.echoString("ok") }
        awaitReplaced(6)

        queuedReplies +=
            PortalCodec.concat(
                listOf(
                    PortalCodec.encodeInt(2),
                    PortalCodec.encodeString("dup"),
                    PortalCodec.encodeInt(1),
                    PortalCodec.encodeString("dup"),
                    PortalCodec.encodeInt(2),
                ),
            )
        assertThrows(PortalMalformedPayloadException::class.java) { stub.echoMap(emptyMap()) }
        awaitReplaced(7)

        // Wire validation (including requireExhausted) must defeat host DTO constructor failure
        // and retire the corrupt worker before any DTO failure escapes.
        queuedReplies += PortalCodec.concat(listOf(PortalCodec.encodeString("invalid-dto"), PortalCodec.encodeInt(1))) + byteArrayOf(9)
        assertThrows(PortalMalformedPayloadException::class.java) { stub.buildDto("x") }
        awaitReplaced(8)

        // A valid-wire DTO whose host constructor throws preserves its identity and keeps the healthy worker.
        queuedReplies += PortalCodec.concat(listOf(PortalCodec.encodeString("invalid-dto"), PortalCodec.encodeInt(1)))
        val dtoFailure = assertThrows(IllegalArgumentException::class.java) { stub.buildDto("x") }
        assertEquals("rejected by dto", dtoFailure.message)
        assertEquals(8, broker.spawnedWorkers())

        queuedReplies += PortalCodec.concat(listOf(PortalCodec.encodeString("ok"), PortalCodec.encodeInt(42)))
        assertEquals(StrictDto("ok", 42), stub.buildDto("ok"))
        assertEquals(8, broker.spawnedWorkers())

        exerciseStatefulSingletonMalformedReply(projectDir, stubClass, launcher, generation, dummyBundle, queuedReplies)
    }
}

private fun exerciseStatefulSingletonMalformedReply(
    projectDir: Path,
    stubClass: Class<*>,
    launcher: ProcessLauncher,
    generation: PortalWorkerGeneration,
    dummyBundle: Path,
    queuedReplies: ConcurrentLinkedQueue<ByteArray>,
) {
    // Compiled host stub bound to a stateful singleton broker terminally loses state on malformed wire replies.
    val singletonBroker =
        ProcessBroker(
            launcher = launcher,
            workerClasspath = projectDir.toString(),
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            workerLaunch = PortalWorkerLaunch(emptyList(), PortalWorkerArtifact(dummyBundle, "0".repeat(64)), PortalGenerationMeasurement { _, _, _ -> generation }),
            limits = PortalRuntimeLimits(
                workers = 1,
                startupTimeout = Duration.ofMillis(5_000L),
                callTimeout = Duration.ofMillis(5_000L),
                closeTimeout = Duration.ofMillis(2_000L),
            ),
        )
    try {
        singletonBroker.start()
        val singletonStub = stubClass.getConstructor(PortalWireBroker::class.java).newInstance(singletonBroker) as StrictContractService
        queuedReplies += PortalCodec.concat(listOf(PortalCodec.encodeString("invalid-dto"), PortalCodec.encodeInt(1)))
        assertEquals("rejected by dto", assertThrows(IllegalArgumentException::class.java) { singletonStub.buildDto("x") }.message)
        assertEquals(1, singletonBroker.spawnedWorkers())

        queuedReplies += PortalCodec.concat(listOf(PortalCodec.encodeString("ok"), PortalCodec.encodeInt(42))) + byteArrayOf(9)
        assertThrows(PortalMalformedPayloadException::class.java) { singletonStub.buildDto("x") }
        assertTrue(singletonBroker.lifecycleState() is ProcessBrokerLifecycle.Failed)
        assertEquals(1, singletonBroker.spawnedWorkers())
        assertThrows(IllegalStateException::class.java) { singletonStub.echoInt(1) }
    } finally {
        singletonBroker.close()
    }
}

internal fun exerciseDispatcherCapabilityGrants(
    projectDir: Path,
    broker: ProcessBroker,
    expectInvocationFailure: (() -> Unit) -> Throwable,
) {
    check(broker.spawnedWorkers() >= 1)
    val workerClassesDir = projectDir.resolve("build/classes/kotlin/portalWorker").toUri().toURL()
    URLClassLoader(arrayOf(workerClassesDir), StrictContractService::class.java.classLoader).use { workerLoader ->
        val dispatcherClass = workerLoader.loadClass("dev.mazewall.portal.codegen.testapi.StrictContractServicePortalDispatcher")
        val instance = dispatcherClass.getField("INSTANCE").get(null)
        val handleMethod =
            dispatcherClass.getMethod(
                "handle",
                StrictContractService::class.java,
                PortalMethod.Generated::class.java,
                ByteArray::class.java,
                List::class.java,
            )
        var readEntries = 0
        val countingService =
            object : StrictContractService {
                override fun unitOp() = Unit

                override fun echoInt(value: Int) = value

                override fun echoBool(value: Boolean) = value

                override fun echoString(value: String) = value

                override fun echoMap(values: Map<String, Int>) = values

                override fun buildDto(label: String) = StrictDto(label, 0)

                override fun acceptDto(value: StrictDto) = value.count

                override fun acceptPair(
                    first: StrictDto,
                    second: StrictDto?,
                ) = first.count + (second?.count ?: 0)

                override fun readGrant(
                    fd: Capability.ReadFd,
                    label: String,
                ): Int {
                    readEntries++
                    return label.length
                }
            }
        val readGrantMethod = StrictContractService::class.java.methods.single { it.name == "readGrant" }
        val readGrantId = PortalMethod.Generated(PortalStubGenerator.methodId(StrictContractService::class.java, readGrantMethod))
        Files.writeString(projectDir.resolve("grant.txt"), "grant-bytes")
        val grantA = openGrantedRead(projectDir, "grant.txt")
        val grantB = openGrantedRead(projectDir, "grant.txt")
        try {
            val missingFailure =
                expectInvocationFailure {
                    handleMethod.invoke(instance, countingService, readGrantId, PortalCodec.encodeString("ok"), emptyList<Capability.ReadFd>())
                }
            assertTrue(missingFailure is PortalMalformedPayloadException)
            val extraFailure =
                expectInvocationFailure {
                    handleMethod.invoke(instance, countingService, readGrantId, PortalCodec.encodeString("ok"), listOf(grantA, grantB))
                }
            assertTrue(extraFailure is PortalMalformedPayloadException)
            assertEquals(0, readEntries)

            val validReply =
                handleMethod.invoke(instance, countingService, readGrantId, PortalCodec.encodeString("hello"), listOf(grantA)) as ByteArray
            assertEquals(5, PortalCodec.Reader(validReply).int())
            assertEquals(1, readEntries)
        } finally {
            grantA.close()
            grantB.close()
        }
    }
}
