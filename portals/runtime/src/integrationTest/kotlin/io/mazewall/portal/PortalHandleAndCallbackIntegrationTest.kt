package io.mazewall.portal

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.internal.PortalCallbackContext
import io.mazewall.portal.internal.PortalCallbackHandler
import io.mazewall.portal.spi.PortalServiceManifestCodec
import io.mazewall.portal.spi.PortalWorkerLaunch
import io.mazewall.portal.spi.WorkerBundleMaterializer
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

@OptIn(MazewallExperimental::class, MazewallInternal::class)
@Execution(ExecutionMode.SAME_THREAD)
class PortalHandleAndCallbackIntegrationTest {
    @PortalHandle
    interface DocumentSession : AutoCloseable {
        fun getPage(index: Int): String
    }

    @Test
    fun `pinned DocumentSession handle rejects stale workerEpoch after worker restart with NOT_STARTED`(
        @TempDir directory: Path,
    ) {
        assumeTrue(isLinux())
        val fixture = handleCallbackFixture(directory)
        val method = PortalMethod.Generated(HANDLE_CALLBACK_METHOD_ID)
        val closeCalls = AtomicInteger(0)

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val pid1 = broker.workerPids.single().toString()
            val session1 = openDocumentSession(broker, method, closeCalls)
            assertEquals("page-0:pid=$pid1", session1.getPage(0))
            assertEquals("page-1:pid=$pid1", session1.getPage(1))

            assertThrows(PortalCallException::class.java) {
                broker.invokeValidated(method, "halt".toByteArray(StandardCharsets.UTF_8)) { String(it, StandardCharsets.UTF_8) }
            }
            awaitCondition(Duration.ofSeconds(10), "replacement worker ready after halt") {
                broker.spawnedWorkers() == 2 && broker.idleSize() == 1
            }
            val pid2 = broker.workerPids.single().toString()
            assertNotEquals(pid1, pid2)

            val stale = assertThrows(PortalCallException::class.java) { session1.getPage(0) }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, stale.evidence)
            assertTrue(stale.message.orEmpty().contains("stale portal handle"))

            session1.close()
            assertEquals(0, closeCalls.get())

            val session2 = openDocumentSession(broker, method, closeCalls)
            assertEquals("page-0:pid=$pid2", session2.getPage(0))
            session2.close()
            session2.close()
            assertEquals(1, closeCalls.get())

            val closedFailure = assertThrows(PortalCallException::class.java) { session2.getPage(0) }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, closedFailure.evidence)
        }
    }

    @Test
    fun `worker invokes host callback sub-frames on the waiting caller thread`(
        @TempDir directory: Path,
    ) {
        assumeTrue(isLinux())
        val fixture = handleCallbackFixture(directory)
        val method = PortalMethod.Generated(HANDLE_CALLBACK_METHOD_ID)
        val callerThread = Thread.currentThread()
        val callbackThreads = CopyOnWriteArrayList<Thread>()
        val receivedPayloads = CopyOnWriteArrayList<String>()

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val reply =
                PortalCallbackContext.withCallbackHandler(
                    PortalCallbackHandler { bytes ->
                        callbackThreads += Thread.currentThread()
                        val text = String(bytes, StandardCharsets.UTF_8)
                        receivedPayloads += text
                        "reply:$text".toByteArray(StandardCharsets.UTF_8)
                    },
                ) {
                    broker.invokeValidated(method, "callback:ask-1,ask-2".toByteArray(StandardCharsets.UTF_8)) {
                        String(it, StandardCharsets.UTF_8)
                    }
                }
            assertEquals("reply:ask-1|reply:ask-2", reply)
            assertEquals(listOf("ask-1", "ask-2"), receivedPayloads.toList())
            assertEquals(2, callbackThreads.size)
            callbackThreads.forEach { thread -> assertSame(callerThread, thread) }
        }
    }

    @Test
    fun `callback re-entering the same ProcessBroker fails immediately with NOT_STARTED without deadlocking`(
        @TempDir directory: Path,
    ) {
        assumeTrue(isLinux())
        val fixture = handleCallbackFixture(directory)
        val method = PortalMethod.Generated(HANDLE_CALLBACK_METHOD_ID)

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val captured = AtomicReference<PortalCallException?>()
            val caughtStart = System.nanoTime()
            val guardedReply =
                PortalCallbackContext.withCallbackHandler(
                    PortalCallbackHandler {
                        val failure = assertThrows(PortalCallException::class.java) { broker.echo("reenter") }
                        captured.set(failure)
                        "guarded".toByteArray(StandardCharsets.UTF_8)
                    },
                ) {
                    broker.invokeValidated(method, "callback-one:reenter".toByteArray(StandardCharsets.UTF_8)) {
                        String(it, StandardCharsets.UTF_8)
                    }
                }
            val caughtElapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - caughtStart)
            assertEquals("ok:guarded", guardedReply)
            assertTrue(caughtElapsedMs < 2_000L, "re-entrancy guard took ${caughtElapsedMs}ms")
            val reentrantError = checkNotNull(captured.get())
            assertEquals(PortalInvocationEvidence.NOT_STARTED, reentrantError.evidence)
            assertTrue(reentrantError.message.orEmpty().contains("re-entrant"))
            assertEquals(1, broker.spawnedWorkers())

            val uncaughtStart = System.nanoTime()
            val uncaughtFailure =
                assertThrows(PortalCallException::class.java) {
                    PortalCallbackContext.withCallbackHandler(
                        PortalCallbackHandler {
                            broker.echo("reenter-uncaught").toByteArray(StandardCharsets.UTF_8)
                        },
                    ) {
                        broker.invokeValidated(method, "callback-one:reenter".toByteArray(StandardCharsets.UTF_8)) {
                            String(it, StandardCharsets.UTF_8)
                        }
                    }
                }
            val uncaughtElapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - uncaughtStart)
            assertTrue(uncaughtElapsedMs < 2_000L, "uncaught re-entrancy took ${uncaughtElapsedMs}ms")
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, uncaughtFailure.evidence)
            val innerCause = uncaughtFailure.cause as? PortalCallException
            assertEquals(PortalInvocationEvidence.NOT_STARTED, innerCause?.evidence)
            assertTrue(innerCause?.message.orEmpty().contains("re-entrant"))
        }
    }

    private fun openDocumentSession(
        broker: ProcessBroker,
        method: PortalMethod,
        closeCalls: AtomicInteger,
    ): DocumentSession {
        val epoch = broker.spawnedWorkers()
        val slotId =
            broker
                .invokeValidated(method, "open".toByteArray(StandardCharsets.UTF_8)) { String(it, StandardCharsets.UTF_8) }
                .toInt()
        val token = PortalHandleToken.pack(epoch, slotId)
        val pin =
            PortalHandlePin(token, broker::spawnedWorkers) { liveToken ->
                closeCalls.incrementAndGet()
                broker.invokeValidated(method, "close:${liveToken.slotId}".toByteArray(StandardCharsets.UTF_8)) {
                    String(it, StandardCharsets.UTF_8)
                }
            }
        return PortalHandles.createProxy(DocumentSession::class.java, pin) { liveToken, invokedMethod, args ->
            check(invokedMethod.name == "getPage")
            val index = args[0] as Int
            broker.invokeValidated(method, "page:${liveToken.slotId}:$index".toByteArray(StandardCharsets.UTF_8)) {
                String(it, StandardCharsets.UTF_8)
            }
        }
    }

    private data class HandleCallbackFixture(
        val brokerClasspath: String,
        val workerLaunch: PortalWorkerLaunch,
    )

    private fun handleCallbackFixture(directory: Path): HandleCallbackFixture {
        val manifest =
            PortalServiceManifest(
                PortalServiceId("handle-callback"),
                "fixture.HandleCallbackService",
                "fixture.HandleCallbackImpl",
                "fixture.HandleCallbackPortalDispatcher",
                "handle-callback-fixture",
                "handle-callback",
                PortalInstanceMode.STATELESS,
                "restricted",
                "worker",
            )
        val work = Files.createTempDirectory(directory, "handle-callback-")
        val source = Files.createDirectory(work.resolve("fixture-source"))
        val classes = Files.createDirectory(work.resolve("fixture-classes"))
        val sources =
            mapOf(
                "HandleCallbackService.java" to "package fixture; public interface HandleCallbackService { String handle(String input); }",
                "HandleCallbackImpl.java" to
                    """
                    package fixture;
                    import io.mazewall.portal.wire.PortalCallbackChannel;
                    import java.nio.charset.StandardCharsets;
                    import java.util.concurrent.ConcurrentHashMap;
                    import java.util.concurrent.atomic.AtomicInteger;
                    public class HandleCallbackImpl implements HandleCallbackService {
                        private final AtomicInteger nextSlot = new AtomicInteger(1);
                        private final ConcurrentHashMap<Integer, Long> sessions = new ConcurrentHashMap<>();
                        public HandleCallbackImpl() {}
                        public String handle(String input) {
                            if ("open".equals(input)) {
                                int slot = nextSlot.getAndIncrement();
                                sessions.put(slot, ProcessHandle.current().pid());
                                return Integer.toString(slot);
                            }
                            if (input.startsWith("page:")) {
                                String[] parts = input.split(":");
                                int slot = Integer.parseInt(parts[1]);
                                int index = Integer.parseInt(parts[2]);
                                Long pid = sessions.get(slot);
                                if (pid == null) {
                                    throw new IllegalArgumentException("closed handle " + slot);
                                }
                                return "page-" + index + ":pid=" + pid;
                            }
                            if (input.startsWith("close:")) {
                                int slot = Integer.parseInt(input.substring("close:".length()));
                                return sessions.remove(slot) != null ? "closed" : "missing";
                            }
                            if ("halt".equals(input)) {
                                Runtime.getRuntime().halt(42);
                            }
                            if (input.startsWith("callback:")) {
                                String[] items = input.substring("callback:".length()).split(",");
                                String r1 = new String(PortalCallbackChannel.invoke(items[0].getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
                                String r2 = new String(PortalCallbackChannel.invoke(items[1].getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
                                return r1 + "|" + r2;
                            }
                            if (input.startsWith("callback-one:")) {
                                String item = input.substring("callback-one:".length());
                                String r = new String(PortalCallbackChannel.invoke(item.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
                                return "ok:" + r;
                            }
                            throw new IllegalArgumentException("unknown command: " + input);
                        }
                    }
                    """.trimIndent(),
                "HandleCallbackPortalDispatcher.java" to
                    """
                    package fixture;
                    import java.nio.charset.StandardCharsets;
                    @io.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${manifest.schemaId}")
                    public class HandleCallbackPortalDispatcher {
                        public static final HandleCallbackPortalDispatcher INSTANCE = new HandleCallbackPortalDispatcher();
                        public int[] getMETHOD_IDS() { return new int[] {$HANDLE_CALLBACK_METHOD_ID}; }
                        public byte[] handle(Object service, Object method, byte[] payload, java.util.List<?> capabilities) {
                            String input = new String(payload, StandardCharsets.UTF_8);
                            return ((HandleCallbackService) service).handle(input).getBytes(StandardCharsets.UTF_8);
                        }
                    }
                    """.trimIndent(),
            )
        val sourceFiles = sources.map { (name, text) -> source.resolve(name).also { Files.writeString(it, text) } }
        val arguments = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + sourceFiles.map(Path::toString)
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *arguments.toTypedArray()) == 0) {
            "handle/callback fixture Java compilation failed"
        }
        val jar = work.resolve("handle-callback-fixture.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { output ->
            Files.walk(classes).use { paths ->
                paths.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    output.putNextEntry(JarEntry(classes.relativize(file).toString()))
                    Files.copy(file, output)
                    output.closeEntry()
                }
            }
            mapOf(
                "META-INF/mazewall/portal/services.index" to "${manifest.serviceId.value}\n",
                "META-INF/mazewall/portal/services/${manifest.serviceId.value}" to PortalServiceManifestCodec.encode(manifest),
                "META-INF/mazewall/portal/${manifest.contractName}" to "${manifest.dispatcherName}\n",
            ).forEach { (name, text) ->
                output.putNextEntry(JarEntry(name))
                output.write(text.toByteArray(StandardCharsets.UTF_8))
                output.closeEntry()
            }
        }
        val bundle = work.resolve("worker.zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            System.getProperty("io.mazewall.portal.worker.classpath").split(File.pathSeparator).forEachIndexed { index, file ->
                val path = Path.of(file)
                check(Files.isRegularFile(path) && file.endsWith(".jar")) { "integration worker classpath must contain packaged JARs" }
                zip.putNextEntry(JarEntry("lib/$index-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
            zip.putNextEntry(JarEntry("lib/handle-callback-fixture.jar"))
            Files.copy(jar, zip)
            zip.closeEntry()
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)).joinToString("") { "%02x".format(Locale.ROOT, it) }
        val artifact = PortalWorkerArtifact(bundle, digest)
        val materialized = WorkerBundleMaterializer.materialize(artifact, Files.createTempDirectory(directory, "portal-cache-"))
        return HandleCallbackFixture(
            brokerClasspath = WorkerBundleMaterializer.classpath(materialized.directory),
            workerLaunch = PortalWorkerLaunch(listOf(manifest), artifact),
        )
    }

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    private companion object {
        const val HANDLE_CALLBACK_METHOD_ID = 4343
    }
}
