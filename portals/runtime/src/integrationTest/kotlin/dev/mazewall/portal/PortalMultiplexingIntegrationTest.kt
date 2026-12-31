package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import dev.mazewall.portal.wire.PortalMethod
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
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
class PortalMultiplexingIntegrationTest {
    @Test
    fun `eight concurrent 100ms calls execute concurrently on one worker JVM with exact requestId correlation`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val fixture = muxEchoFixture(directory)
        val method = PortalMethod.Generated(MUX_METHOD_ID)
        val concurrency = 8

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 16, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = concurrency),
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val warmupReply = broker.invokeValidated(method, "warmup:0".toByteArray(StandardCharsets.UTF_8)) {
                String(it, StandardCharsets.UTF_8)
            }
            val workerPid = warmupReply.substringAfter(":pid=")
            assertEquals(1, broker.spawnedWorkers())

            val ready = CountDownLatch(concurrency)
            val start = CountDownLatch(1)
            Executors.newVirtualThreadPerTaskExecutor().use { executor ->
                val futures =
                    (0 until concurrency).map { index ->
                        val tag = "call-$index"
                        executor.submit(
                            Callable {
                                ready.countDown()
                                check(start.await(5, TimeUnit.SECONDS))
                                val reply =
                                    broker.invokeValidated(method, "$tag:100".toByteArray(StandardCharsets.UTF_8)) {
                                        String(it, StandardCharsets.UTF_8)
                                    }
                                tag to reply
                            },
                        )
                    }
                assertTrue(ready.await(5, TimeUnit.SECONDS))
                val startedAt = System.nanoTime()
                start.countDown()
                val results = futures.map { it.get(10, TimeUnit.SECONDS) }
                val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)

                assertEquals(1, broker.spawnedWorkers())
                assertTrue(elapsedMs < 300L, "expected 8 concurrent 100ms calls in < 300ms on 1 worker JVM, took ${elapsedMs}ms")
                results.forEach { (tag, reply) ->
                    assertEquals("$tag:pid=$workerPid", reply)
                }
            }
        }
    }

    @Test
    fun `remote error on one multiplexed call preserves sibling calls and keeps worker alive`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val fixture = muxEchoFixture(directory)
        val method = PortalMethod.Generated(MUX_METHOD_ID)

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 16, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 4),
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val workerPid = broker.workerPids.single().toString()
            Executors.newVirtualThreadPerTaskExecutor().use { executor ->
                val failing = executor.submit(
                    Callable {
                        assertThrows(PortalRemoteCallException::class.java) {
                            broker.invokeValidated(method, "error:50".toByteArray(StandardCharsets.UTF_8)) {
                                String(it, StandardCharsets.UTF_8)
                            }
                        }
                    },
                )
                val siblings = (0 until 3).map { index ->
                    val tag = "ok-$index"
                    executor.submit(
                        Callable {
                            tag to broker.invokeValidated(method, "$tag:100".toByteArray(StandardCharsets.UTF_8)) {
                                String(it, StandardCharsets.UTF_8)
                            }
                        },
                    )
                }
                val remoteError = failing.get(10, TimeUnit.SECONDS)
                assertEquals(PortalInvocationEvidence.COMPLETED, remoteError.evidence)
                siblings.forEach { future ->
                    val (tag, reply) = future.get(10, TimeUnit.SECONDS)
                    assertEquals("$tag:pid=$workerPid", reply)
                }
            }
            assertEquals(1, broker.spawnedWorkers())
            assertEquals("after:pid=$workerPid", broker.invokeValidated(method, "after:0".toByteArray(StandardCharsets.UTF_8)) { String(it, StandardCharsets.UTF_8) })
        }
    }

    @Test
    fun `terminal reader error fails all in-flight calls with UNKNOWN_COMPLETION and recycles once`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val fixture = muxEchoFixture(directory)
        val method = PortalMethod.Generated(MUX_METHOD_ID)
        val inFlightCount = 3

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 16, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 4),
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val originalPid = broker.workerPids.single().toString()
            Executors.newVirtualThreadPerTaskExecutor().use { executor ->
                val failures =
                    (0 until inFlightCount).map {
                        executor.submit(
                            Callable {
                                assertThrows(PortalCallException::class.java) {
                                    broker.invokeValidated(method, "crash:$inFlightCount".toByteArray(StandardCharsets.UTF_8)) {
                                        String(it, StandardCharsets.UTF_8)
                                    }
                                }
                            },
                        )
                    }
                failures.forEach { future ->
                    val failure = future.get(10, TimeUnit.SECONDS)
                    assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, failure.evidence)
                }
            }
            awaitCondition(java.time.Duration.ofSeconds(10), "single replacement worker ready after crash") {
                broker.spawnedWorkers() == 2 && broker.idleSize() == 1
            }
            assertEquals(2, broker.spawnedWorkers())
            val replacementPid = broker.workerPids.single().toString()
            assertNotEquals(originalPid, replacementPid)
            val reply = broker.invokeValidated(method, "recovered:0".toByteArray(StandardCharsets.UTF_8)) {
                String(it, StandardCharsets.UTF_8)
            }
            assertEquals("recovered:pid=$replacementPid", reply)
        }
    }

    @Test
    fun `multiplexed slot permit is held through reply validation until decodeReply finishes`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val fixture = muxEchoFixture(directory)
        val method = PortalMethod.Generated(MUX_METHOD_ID)

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 16, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 2),
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val workerPid = broker.workerPids.single().toString()
            val decodeEntered = CountDownLatch(2)
            val releaseDecode = CountDownLatch(1)
            Executors.newVirtualThreadPerTaskExecutor().use { executor ->
                val slowDecodes =
                    (0 until 2).map { index ->
                        executor.submit(
                            Callable {
                                broker.invokeValidated(method, "slow-$index:0".toByteArray(StandardCharsets.UTF_8)) { bytes ->
                                    decodeEntered.countDown()
                                    check(releaseDecode.await(5, TimeUnit.SECONDS))
                                    String(bytes, StandardCharsets.UTF_8)
                                }
                            },
                        )
                    }
                val thirdFuture =
                    try {
                        assertTrue(decodeEntered.await(5, TimeUnit.SECONDS))
                        val third =
                            executor.submit(
                                Callable {
                                    broker.invokeValidated(method, "third:0".toByteArray(StandardCharsets.UTF_8)) { bytes ->
                                        String(bytes, StandardCharsets.UTF_8)
                                    }
                                },
                            )
                        assertThrows(java.util.concurrent.TimeoutException::class.java) {
                            third.get(100, TimeUnit.MILLISECONDS)
                        }
                        assertFalse(third.isDone, "third call must wait while both permits are held inside reply validation")
                        third
                    } finally {
                        releaseDecode.countDown()
                    }
                assertEquals("third:pid=$workerPid", thirdFuture.get(10, TimeUnit.SECONDS))
                assertEquals("slow-0:pid=$workerPid", slowDecodes[0].get(10, TimeUnit.SECONDS))
                assertEquals("slow-1:pid=$workerPid", slowDecodes[1].get(10, TimeUnit.SECONDS))
            }
            assertEquals(1, broker.spawnedWorkers())
        }
    }

    @Test
    @OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
    fun `multiplexed invokeReconstructed quarantines worker on PortalProtocolViolation report and keeps healthy worker on ordinary HostFailure`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val fixture = muxEchoFixture(directory)
        val method = PortalMethod.Generated(MUX_METHOD_ID)

        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 16, callTimeout = java.time.Duration.ofMillis(10_000L)),
            workerClasspath = fixture.brokerClasspath,
            workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 4),
            workerLaunch = fixture.workerLaunch,
        ).use { broker ->
            broker.start()
            val originalPid = broker.workerPids.single()

            // Ordinary host exception in deferred DTO constructor without report() keeps healthy worker alive.
            val hostFailure =
                assertThrows(IllegalStateException::class.java) {
                    broker.invokeReconstructed<String>(
                        method = method,
                        encode = { writer -> "ok:0".toByteArray(StandardCharsets.UTF_8).forEach(writer::byte) },
                        decodeReply = { _ -> { throw IllegalStateException("ordinary dto validation") } },
                    )
                }
            assertEquals("ordinary dto validation", hostFailure.message)
            assertEquals(1, broker.spawnedWorkers())
            assertEquals(listOf(originalPid), broker.workerPids)
            val afterHostFailure =
                broker.invokeValidated(method, "still-healthy:0".toByteArray(StandardCharsets.UTF_8)) {
                    String(it, StandardCharsets.UTF_8)
                }
            assertEquals("still-healthy:pid=$originalPid", afterHostFailure)

            // Semantic PortalProtocolViolation.report(...) inside deferred DTO constructor quarantines and kills worker.
            val violation =
                assertThrows(PortalMalformedPayloadException::class.java) {
                    broker.invokeReconstructed<String>(
                        method = method,
                        encode = { writer -> "suspect:0".toByteArray(StandardCharsets.UTF_8).forEach(writer::byte) },
                        decodeReply = { bytes ->
                            val wireText = String(bytes, StandardCharsets.UTF_8)
                            val reconstruct: () -> String = {
                                PortalProtocolViolation.report("semantic violation on $wireText")
                                wireText
                            }
                            reconstruct
                        },
                    )
                }
            assertTrue(violation.message.orEmpty().contains("semantic violation on suspect:pid=$originalPid"))

            awaitCondition(java.time.Duration.ofSeconds(10), "replacement worker after multiplexed protocol violation") {
                broker.spawnedWorkers() == 2 && broker.idleSize() == 1
            }
            val replacementPid = broker.workerPids.single()
            assertNotEquals(originalPid, replacementPid)
            val baselineHealth = PortalServiceHealth("mux-echo", PortalInstanceMode.STATELESS, PortalServiceHealthState.AVAILABLE)
            assertEquals(1L, broker.health(baselineHealth).protocolViolationCount)

            val recovered =
                broker.invokeValidated(method, "after-quarantine:0".toByteArray(StandardCharsets.UTF_8)) {
                    String(it, StandardCharsets.UTF_8)
                }
            assertEquals("after-quarantine:pid=$replacementPid", recovered)
        }
    }

    @Test
    fun `stateful singleton rejects maxConcurrencyPerWorker greater than one`() {
        assertThrows(IllegalArgumentException::class.java) {
            ProcessBroker(
                limits = PortalRuntimeLimits(workers = 1),
                workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 2),
                policy = PortalBrokerPolicy(instanceMode = PortalInstanceMode.STATEFUL_SINGLETON),
            ).close()
        }
    }

    @Test
    fun `worker profile validates maxConcurrencyPerWorker and preserves it across legacy copy overloads`() {
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerProfile(maxConcurrencyPerWorker = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerProfile(maxConcurrencyPerWorker = -1)
        }
        val base = PortalWorkerProfile(maxConcurrencyPerWorker = 8)
        assertEquals(8, base.maxConcurrencyPerWorker)
        assertEquals(8, base.copy(maxHeapBytes = null, memoryMaxBytes = null, cpuLimit = null).maxConcurrencyPerWorker)
        assertEquals(8, base.copy(maxTasks = 64).maxConcurrencyPerWorker)
        assertEquals(8, base.copy(resources = PortalWorkerResourceLimits.of(maxOpenFiles = 256)).maxConcurrencyPerWorker)
    }

    private data class MuxFixture(
        val brokerClasspath: String,
        val workerLaunch: PortalWorkerLaunch,
    )

    private fun muxEchoFixture(directory: Path): MuxFixture {
        val manifest = PortalServiceManifest(
            PortalServiceId("mux-echo"),
            "fixture.MuxEchoService",
            "fixture.MuxEchoImpl",
            "fixture.MuxEchoPortalDispatcher",
            "mux-echo-fixture",
            "mux-echo",
            PortalInstanceMode.STATELESS,
            "restricted",
            "worker",
        )
        val work = Files.createTempDirectory(directory, "mux-echo-")
        val source = Files.createDirectory(work.resolve("fixture-source"))
        val classes = Files.createDirectory(work.resolve("fixture-classes"))
        val sources = mapOf(
            "MuxEchoService.java" to "package fixture; public interface MuxEchoService { String handle(String input); }",
            "MuxEchoImpl.java" to """
                package fixture;
                import java.util.concurrent.CountDownLatch;
                import java.util.concurrent.TimeUnit;
                import java.util.concurrent.atomic.AtomicInteger;
                public class MuxEchoImpl implements MuxEchoService {
                    private static final AtomicInteger CRASH_ARRIVALS = new AtomicInteger();
                    private static final CountDownLatch CRASH_GATE = new CountDownLatch(1);
                    public MuxEchoImpl() {}
                    public String handle(String input) {
                        int sep = input.indexOf(':');
                        String tag = sep >= 0 ? input.substring(0, sep) : input;
                        long value = sep >= 0 ? Long.parseLong(input.substring(sep + 1)) : 0L;
                        if ("crash".equals(tag)) {
                            int arrived = CRASH_ARRIVALS.incrementAndGet();
                            if (arrived >= value) {
                                Runtime.getRuntime().halt(42);
                            }
                            try {
                                CRASH_GATE.await(10, TimeUnit.SECONDS);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            return "unreachable";
                        }
                        if (value > 0L) {
                            try {
                                new CountDownLatch(1).await(value, TimeUnit.MILLISECONDS);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                throw new IllegalStateException("interrupted", e);
                            }
                        }
                        if ("error".equals(tag)) {
                            throw new IllegalArgumentException("simulated mux error");
                        }
                        return tag + ":pid=" + ProcessHandle.current().pid();
                    }
                }
            """.trimIndent(),
            "MuxEchoPortalDispatcher.java" to """
                package fixture;
                import java.nio.charset.StandardCharsets;
                @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${manifest.schemaId}")
                public class MuxEchoPortalDispatcher {
                    public static final MuxEchoPortalDispatcher INSTANCE = new MuxEchoPortalDispatcher();
                    public int[] getMETHOD_IDS() { return new int[] {$MUX_METHOD_ID}; }
                    public byte[] handle(Object service, Object method, byte[] payload, java.util.List<?> capabilities) {
                        String input = new String(payload, StandardCharsets.UTF_8);
                        return ((MuxEchoService) service).handle(input).getBytes(StandardCharsets.UTF_8);
                    }
                }
            """.trimIndent(),
        )
        val sourceFiles = sources.map { (name, text) -> source.resolve(name).also { Files.writeString(it, text) } }
        val arguments = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + sourceFiles.map(Path::toString)
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *arguments.toTypedArray()) == 0) {
            "mux echo fixture Java compilation failed"
        }
        val jar = work.resolve("mux-echo-fixture.jar")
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
            System.getProperty("dev.mazewall.portal.worker.classpath").split(File.pathSeparator).forEachIndexed { index, file ->
                val path = Path.of(file)
                check(Files.isRegularFile(path) && file.endsWith(".jar")) { "integration worker classpath must contain packaged JARs" }
                zip.putNextEntry(JarEntry("lib/$index-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
            zip.putNextEntry(JarEntry("lib/mux-echo-fixture.jar"))
            Files.copy(jar, zip)
            zip.closeEntry()
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)).joinToString("") { "%02x".format(Locale.ROOT, it) }
        val artifact = PortalWorkerArtifact(bundle, digest)
        val materialized = WorkerBundleMaterializer.materialize(artifact, Files.createTempDirectory(directory, "portal-cache-"))
        return MuxFixture(
            brokerClasspath = WorkerBundleMaterializer.classpath(materialized.directory),
            workerLaunch = PortalWorkerLaunch(listOf(manifest), artifact),
        )
    }

    private companion object {
        const val MUX_METHOD_ID = 4242
    }
}
