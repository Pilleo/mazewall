@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.BrokerCallContext
import dev.mazewall.portal.internal.DirectPortalWorkerLaunch
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalWorkerOutput
import dev.mazewall.portal.internal.RecycleReason
import dev.mazewall.portal.internal.WorkerSlot
import dev.mazewall.portal.internal.callAdmittedFlow
import dev.mazewall.portal.internal.callWithOutboundMemfd
import dev.mazewall.portal.internal.callWithOutboundPipe
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalGrantIssuer
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalParentResources
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunchSecurity
import dev.mazewall.portal.spi.PortalWorkerReady
import dev.mazewall.portal.spi.RawPortalProtocol
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertFailsWith

@Execution(ExecutionMode.SAME_THREAD)
internal class PortalOutboundMemfdAndPipeIntegrationTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `returns 64 MiB outbound PortalBlob via broker-minted memfd with zero reply FDs and blocks worker sendmsg and memfd_create`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val runtimeCp = workerRuntimeClasspath()
        val handlerJar = compileHandlerJar(tempDir, runtimeCp)
        withHardenedWorkerHarness(tempDir, runtimeCp, handlerJar) { harness ->
            val blobSize = 64L * 1024L * 1024L
            val requestBytes = RawPortalProtocol.encodeRequest("memfd-write-64m", ByteArray(0), PortalFrame.MAX_PAYLOAD)
            callWithOutboundMemfd(
                context = harness.context,
                method = PortalInternalMethods.RAW_INVOKE,
                payload = requestBytes,
                deadline = Deadline.afterMillis(30_000L),
                maxBulkOutputBytes = blobSize,
            ).use { blob ->
                assertEquals(blobSize, blob.sizeBytes)
                val readOnly = blob.asReadOnlyByteBuffer()
                assertTrue(readOnly.isReadOnly)
                assertTrue(readOnly.isDirect)
                assertArrayEquals(expectedPatternSha256(blobSize.toInt(), seed = 23), sha256(readOnly))
            }

            // Prove worker-side MEMFD_CREATE and SENDMSG stay unconditionally EPERM.
            val checkRequest = RawPortalProtocol.encodeRequest("check-worker-denials", ByteArray(0), PortalFrame.MAX_PAYLOAD)
            val denialBytes =
                callAdmittedFlow(
                    context = harness.context,
                    method = PortalInternalMethods.RAW_INVOKE,
                    payload = checkRequest,
                    fds = emptyList(),
                    decodeReply = { it },
                    deadline = Deadline.afterMillis(15_000L),
                )
            assertEquals("memfd=${NativeConstants.EPERM};sendmsg=${NativeConstants.EPERM}", denialBytes.decodeToString())
        }
    }

    @Test
    fun `retires worker immediately with PortalMalformedPayloadException when worker retains MAP_SHARED PROT_WRITE mapping on outbound memfd`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val runtimeCp = workerRuntimeClasspath()
        val handlerJar = compileHandlerJar(tempDir, runtimeCp)
        withHardenedWorkerHarness(tempDir, runtimeCp, handlerJar) { harness ->
            val originalPid = harness.currentPid()

            val leakRequest = RawPortalProtocol.encodeRequest("memfd-leak-writable-mmap", ByteArray(0), PortalFrame.MAX_PAYLOAD)
            val failure =
                assertFailsWith<PortalMalformedPayloadException> {
                    callWithOutboundMemfd(
                        context = harness.context,
                        method = PortalInternalMethods.RAW_INVOKE,
                        payload = leakRequest,
                        deadline = Deadline.afterMillis(15_000L),
                        maxBulkOutputBytes = 64L * 1024L * 1024L,
                    )
                }
            assertTrue(
                failure.message.orEmpty().contains("EBUSY"),
                "Expected EBUSY failure message, got: ${failure.message}",
            )
            assertEquals(RecycleReason.WORKER_FAILURE, harness.lastRecycleReason.get())
            assertTrue(
                awaitProcessExit(originalPid, timeoutMs = 5_000L),
                "Compromised worker PID $originalPid was not retired after F_SEAL_WRITE EBUSY",
            )

            // Fresh replacement worker succeeds normally.
            val freshRequest = RawPortalProtocol.encodeRequest("memfd-write-small", ByteArray(0), PortalFrame.MAX_PAYLOAD)
            callWithOutboundMemfd(
                context = harness.context,
                method = PortalInternalMethods.RAW_INVOKE,
                payload = freshRequest,
                deadline = Deadline.afterMillis(15_000L),
                maxBulkOutputBytes = 1024L * 1024L,
            ).use { blob ->
                assertEquals(4096L, blob.sizeBytes)
                assertArrayEquals(expectedPatternSha256(4096, seed = 23), sha256(blob.asReadOnlyByteBuffer()))
            }

            assertNotEquals(originalPid, harness.currentPid())
        }
    }

    @Test
    fun `streams 1 MiB over outbound pipe2 without deadlock and denies worker vmsplice with EPERM`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val runtimeCp = workerRuntimeClasspath()
        val handlerJar = compileHandlerJar(tempDir, runtimeCp)
        withHardenedWorkerHarness(tempDir, runtimeCp, handlerJar) { harness ->
            val pipeSize = 1024 * 1024
            val sink = ByteArrayOutputStream(pipeSize)
            val streamRequest = RawPortalProtocol.encodeRequest("pipe-write-1m", ByteArray(0), PortalFrame.MAX_PAYLOAD)
            val outcome =
                callWithOutboundPipe(
                    context = harness.context,
                    method = PortalInternalMethods.RAW_INVOKE,
                    payload = streamRequest,
                    deadline = Deadline.afterMillis(15_000L),
                    sink = sink,
                    maxBytes = pipeSize.toLong(),
                ) { reply -> reply }
            assertEquals(pipeSize.toLong(), outcome.bytesStreamed)
            assertEquals(pipeSize, sink.size())
            assertArrayEquals(expectedPatternSha256(pipeSize, seed = 53), sha256(sink.toByteArray()))

            // Adversarial: calling vmsplice(2) on the outbound pipe2 FD inside the hardened worker returns EPERM.
            val vmspliceSink = ByteArrayOutputStream()
            val vmspliceRequest = RawPortalProtocol.encodeRequest("pipe-vmsplice", ByteArray(0), PortalFrame.MAX_PAYLOAD)
            val vmspliceOutcome =
                callWithOutboundPipe(
                    context = harness.context,
                    method = PortalInternalMethods.RAW_INVOKE,
                    payload = vmspliceRequest,
                    deadline = Deadline.afterMillis(15_000L),
                    sink = vmspliceSink,
                    maxBytes = 4096L,
                ) { reply -> reply.decodeToString() }
            assertEquals("vmsplice=${NativeConstants.EPERM}", vmspliceOutcome.reply)
            assertEquals(0L, vmspliceOutcome.bytesStreamed)
            assertFalse(vmspliceSink.size() > 0)
        }
    }

    @Test
    fun `Portals isolate returns over 8 MiB outbound PortalBlob via memfd and supports inbound plus outbound echo`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileSourcesJar(tempDir, "outbound-contract.jar", PortalOutboundBulkFixtures.isolateContractSources(), runtimeCp)
        val implJar = compileSourcesJar(tempDir, "outbound-impl.jar", PortalOutboundBulkFixtures.isolateImplSources(), runtimeCp + listOf(contractJar))

        Portals
            .isolate(
                contract = test.outbound.OutboundBlobService::class.java,
                implementationClassName = PortalOutboundBulkFixtures.ISOLATE_IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1, maxRequestBytes = PortalFrame.MAX_PAYLOAD),
                    ),
            ).use { portal ->
                portal.warmUp()
                val tenMiB = 10 * 1024 * 1024

                // Returned via PortalBlob.fromBytes inside hardened worker (>8 MiB, zero worker memfd_create).
                portal.service.produceBytes(tenMiB, 17).use { blob ->
                    assertEquals(tenMiB.toLong(), blob.sizeBytes)
                    val ro = blob.asReadOnlyByteBuffer()
                    assertTrue(ro.isReadOnly)
                    assertTrue(ro.isDirect)
                    assertArrayEquals(expectedPatternSha256(tenMiB, seed = 17), sha256(ro))
                }

                // Returned via PortalBlob.fromStream streaming directly into the claimed outbound memfd slot.
                portal.service.produceStream(tenMiB, 41).use { blob ->
                    assertEquals(tenMiB.toLong(), blob.sizeBytes)
                    val ro = blob.asReadOnlyByteBuffer()
                    assertTrue(ro.isReadOnly)
                    assertTrue(ro.isDirect)
                    assertArrayEquals(expectedPatternSha256(tenMiB, seed = 41), sha256(ro))
                }

                // Inbound + outbound PortalBlob round-trip in a single RPC.
                val inputBytes = ByteArray(512 * 1024) { ((it * 13) xor 0x2F).toByte() }
                PortalBlob.fromBytes(inputBytes).use { inputBlob ->
                    portal.service.echoBlob(inputBlob).use { outputBlob ->
                        assertEquals(inputBytes.size.toLong(), outputBlob.sizeBytes)
                        val actual = outputBlob.asInputStream().use { it.readAllBytes() }
                        val expected = ByteArray(inputBytes.size) { i -> (inputBytes[i].toInt() xor 0x5A).toByte() }
                        assertArrayEquals(expected, actual)
                    }
                }
            }
    }

    @Test
    fun `Portals isolate under CrossPlatformDevOnly returns inline PortalBlob fallback and rejects nested PortalBlob contracts`(
        @TempDir tempDir: Path,
    ) {
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileSourcesJar(tempDir, "outbound-dev-contract.jar", PortalOutboundBulkFixtures.isolateContractSources(), runtimeCp)
        val implJar = compileSourcesJar(tempDir, "outbound-dev-impl.jar", PortalOutboundBulkFixtures.isolateImplSources(), runtimeCp + listOf(contractJar))

        Portals
            .isolate(
                contract = test.outbound.OutboundBlobService::class.java,
                implementationClassName = PortalOutboundBulkFixtures.ISOLATE_IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            ).use { portal ->
                val size = 512 * 1024
                portal.service.produceBytes(size, 29).use { blob ->
                    assertEquals(size.toLong(), blob.sizeBytes)
                    assertArrayEquals(expectedPatternSha256(size, seed = 29), sha256(blob.asReadOnlyByteBuffer()))
                }
                portal.service.produceStream(size, 37).use { blob ->
                    assertEquals(size.toLong(), blob.sizeBytes)
                    assertArrayEquals(expectedPatternSha256(size, seed = 37), sha256(blob.asReadOnlyByteBuffer()))
                }
            }

        // Negative: nested PortalBlob in DTO or collection stays rejected by Portals.isolate.
        assertFailsWith<IllegalArgumentException> {
            Portals.isolate(
                contract = BadNestedBlobDtoContract::class.java,
                implementationClassName = "test.outbound.UnusedBadImpl",
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            Portals.isolate(
                contract = BadListBlobContract::class.java,
                implementationClassName = "test.outbound.UnusedBadImpl",
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }
    }

    public data class BadBlobWrapper(
        public val blob: PortalBlob,
    )

    public interface BadNestedBlobDtoContract {
        public fun bad(): BadBlobWrapper
    }

    public interface BadListBlobContract {
        public fun bad(): List<PortalBlob>
    }

    private class WorkerHarness(
        val context: BrokerCallContext,
        val lastRecycleReason: AtomicReference<RecycleReason?>,
        private val activeSlot: AtomicReference<WorkerSlot?>,
    ) {
        fun currentPid(): Long = checkNotNull(activeSlot.get()).process.brokerPid
    }

    // Launches the real PortalWorkerMain under PreExecLandlockLauncher + TSYNC PortalWorkerSeccompComposer,
    // using classpath mode so the test fixture can exercise raw syscalls (mmap/vmsplice/memfd_create/sendmsg)
    // inside the real sandbox without weakening JPMS module-info exports (matches PortalWorkerPreExecIsolationIntegrationTest).
    private fun withHardenedWorkerHarness(
        tempDir: Path,
        runtimeCp: List<Path>,
        handlerJar: Path,
        block: (WorkerHarness) -> Unit,
    ) {
        val dummyBroker = ProcessBroker(limits = PortalRuntimeLimits(workers = 1, maxCapabilities = 1))
        val activeSlot = AtomicReference<WorkerSlot?>()
        val lastRecycleReason = AtomicReference<RecycleReason?>()
        val workerSeq = AtomicInteger(0)

        fun retireSlot(slot: WorkerSlot) {
            if (activeSlot.compareAndSet(slot, null)) {
                runCatching { slot.channel.retire() }
                runCatching { slot.process.terminate() }
                runCatching { slot.process.awaitExit(5L, TimeUnit.SECONDS) }
                runCatching { slot.process.closeStreams() }
                runCatching { slot.pump.thread.join(2_000L) }
            }
        }

        fun ensureSlot(deadline: Deadline): WorkerSlot {
            activeSlot.get()?.let { existing ->
                if (existing.process.isAlive) return existing
            }
            val spawned = spawnHardenedWorkerSlot(tempDir, runtimeCp, handlerJar, workerSeq.incrementAndGet(), deadline)
            activeSlot.set(spawned)
            return spawned
        }

        val context =
            BrokerCallContext(
                broker = dummyBroker,
                policy = PortalBrokerPolicy(instanceMode = PortalInstanceMode.STATELESS, grantIssuer = PortalGrantIssuer()),
                nextId = AtomicInteger(1),
                checkoutWorker = ::ensureSlot,
                returnToPoolOrDestroy = { slot -> activeSlot.set(slot) },
                scheduleRecycle = { slot, reason ->
                    lastRecycleReason.set(reason)
                    retireSlot(slot)
                },
                destroySlotNow = { slot ->
                    retireSlot(slot)
                    true
                },
                captureCrashReportNow = {},
                recordTiming = {},
            )
        try {
            ensureSlot(Deadline.afterMillis(15_000L))
            block(WorkerHarness(context, lastRecycleReason, activeSlot))
        } finally {
            activeSlot.get()?.let(::retireSlot)
            dummyBroker.close()
        }
    }

    private fun spawnHardenedWorkerSlot(
        tempDir: Path,
        runtimeCp: List<Path>,
        handlerJar: Path,
        seq: Int,
        deadline: Deadline,
    ): WorkerSlot {
        val sockPath = tempDir.resolve("outbound-$seq.sock").toString()
        val canary = tempDir.resolve("landlock-canary-$seq")
        Files.writeString(canary, "canary")
        val launchContract = PortalLaunchProfile.strict().contract()
        val workerCpString = runtimeCp.joinToString(File.pathSeparator)
        val generation = PortalWorkerGeneration.captureRaw(workerCpString, HANDLER_CLASS_NAME, listOf(handlerJar))
        val session = UUID.randomUUID().toString().replace("-", "")
        val server = RealSocketManager.createUnixServer(sockPath)
        var process: Process? = null
        var channel: PortalChannel? = null
        try {
            val realJavaHome = Path.of(System.getProperty("java.home")).toRealPath()
            val readOnlyPaths =
                buildSet {
                    add(realJavaHome)
                    addAll(PortalWorkerLaunchSecurity.resolveJavaHomeRuntimeConfigTargets(realJavaHome))
                    add(handlerJar.toRealPath())
                    runtimeCp.forEach { add(it.toRealPath()) }
                }
            val launched =
                PreExecLandlockLauncher.start(
                    PreExecLandlockLaunchRequest(
                        command =
                            listOf(
                                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                                "--enable-native-access=ALL-UNNAMED",
                                "-XX:-UsePerfData",
                                "-XX:-UseContainerSupport",
                                "-cp",
                                workerCpString,
                                "dev.mazewall.portal.worker.PortalWorkerMain",
                                sockPath,
                                PortalWorkerArgs.PARENT_SESSION,
                                session,
                                "--parent-timeout-ms",
                                "15000",
                                "--launch-contract",
                                launchContract.argument(),
                                "--worker-generation",
                                "${generation.inputs}:${generation.manifests}:${generation.runtime}",
                                PortalWorkerArgs.PRE_EXEC_LANDLOCK,
                                PortalWorkerArgs.LANDLOCK_CANARY,
                                canary.toString(),
                                RawPortalProtocol.RAW_HANDLER_ARG,
                                HANDLER_CLASS_NAME,
                                RawPortalProtocol.RAW_CLASSPATH_ARG,
                                handlerJar.toString(),
                            ),
                        workingDir = tempDir,
                        readOnlyPaths = readOnlyPaths,
                        environment = emptyMap(),
                        redirectErrorStream = true,
                    ),
                )
            process = launched.process
            val pump = PortalWorkerOutput(process.inputStream)
            val clientFd = RealSocketManager.accept(server)
            channel = PortalChannel(clientFd, RealSocketManager, capabilityLimit = PortalFrame.MAX_FDS)
            val resources = PortalParentResources.measureBrokerPreExec(process.pid(), requireCgroup = false, maxOpenFiles = null)
            val auth =
                PortalParentAuthorization(
                    session = session,
                    childPid = process.pid(),
                    launch = launchContract.identity,
                    resources = resources,
                    isolatedLaunch = null,
                    maxRequestBytes = PortalFrame.MAX_PAYLOAD,
                    maxResponseBytes = PortalFrame.MAX_PAYLOAD,
                    maxCapabilities = PortalFrame.MAX_FDS,
                )
            channel.sendControl(auth.frame(), deadline)
            PortalParentAuthorization.acceptAcknowledgement(
                channel.receiveControl(deadline),
                session,
                process.pid(),
                launchContract.identity,
                resources,
                null,
                PortalFrame.MAX_PAYLOAD,
                PortalFrame.MAX_PAYLOAD,
                PortalFrame.MAX_FDS,
            )
            val policyBaseline = PortalWorkerReady.preExecBaselineForAbi(launched.landlockAbi, allowScratchFsWrites = false)
            PortalWorkerReady.accept(
                channel.receiveControl(deadline),
                PortalWorkerReady(session, process.pid(), generation, launchContract.identity, resources, null, policyBaseline),
            )
            return WorkerSlot(DirectPortalWorkerLaunch(process), channel, null, pump, null)
        } catch (failure: Throwable) {
            runCatching { channel?.retire() }
            runCatching { process?.destroyForcibly() }
            runCatching { process?.outputStream?.close() }
            runCatching { process?.inputStream?.close() }
            runCatching { process?.errorStream?.close() }
            throw failure
        } finally {
            runCatching { server.close(dev.mazewall.platform.engine.LinuxNative.fileSystem) }
            runCatching { Files.deleteIfExists(Path.of(sockPath)) }
        }
    }

    private fun awaitProcessExit(
        pid: Long,
        timeoutMs: Long,
    ): Boolean {
        val deadline = Deadline.afterMillis(timeoutMs)
        val latch = CountDownLatch(1)
        while (!deadline.isExpired()) {
            val alive = ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
            if (!alive) return true
            latch.await(20L, TimeUnit.MILLISECONDS)
        }
        return !ProcessHandle.of(pid).map { it.isAlive }.orElse(false)
    }

    private fun expectedPatternSha256(
        size: Int,
        seed: Int,
    ): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val chunk = ByteArray(256 * 1024)
        var offset = 0
        while (offset < size) {
            val count = minOf(chunk.size, size - offset)
            for (i in 0 until count) {
                val pos = offset + i
                chunk[i] = ((pos * 31 + seed) xor (pos ushr 12)).toByte()
            }
            md.update(chunk, 0, count)
            offset += count
        }
        return md.digest()
    }

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun sha256(buffer: java.nio.ByteBuffer): ByteArray {
        val copy = buffer.duplicate()
        val md = MessageDigest.getInstance("SHA-256")
        val chunk = ByteArray(256 * 1024)
        while (copy.hasRemaining()) {
            val count = minOf(chunk.size, copy.remaining())
            copy.get(chunk, 0, count)
            md.update(chunk, 0, count)
        }
        return md.digest()
    }

    private fun compileHandlerJar(
        tempDir: Path,
        runtimeCp: List<Path>,
    ): Path =
        compileSourcesJar(
            tempDir = tempDir,
            jarName = "outbound-handler.jar",
            sources = mapOf(PortalOutboundBulkFixtures.RAW_HANDLER_CLASS_NAME to PortalOutboundBulkFixtures.rawHandlerSource()),
            classpath = runtimeCp,
        )

    private fun compileSourcesJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: List<Path>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "outbound-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqn, content) ->
                val file = srcDir.resolve(fqn.replace('.', File.separatorChar) + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, content)
                file
            }

        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val options = listOf("-d", outDir.toString(), "-classpath", classpath.joinToString(File.pathSeparator))
            val errors = java.io.StringWriter()
            val ok = compiler.getTask(errors, fm, null, options, null, fm.getJavaFileObjectsFromPaths(srcFiles)).call()
            assertTrue(ok, "javac failed for $jarName:\n$errors")
        }

        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            Files.walk(outDir).use { stream ->
                stream.filter { Files.isRegularFile(it) }.forEach { file ->
                    val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                    out.putNextEntry(JarEntry(rel))
                    out.write(Files.readAllBytes(file))
                    out.closeEntry()
                }
            }
        }
        Files.setPosixFilePermissions(jarPath, PosixFilePermissions.fromString("rw-r--r--"))
        return jarPath
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)

    private companion object {
        const val HANDLER_CLASS_NAME = PortalOutboundBulkFixtures.RAW_HANDLER_CLASS_NAME
    }
}
