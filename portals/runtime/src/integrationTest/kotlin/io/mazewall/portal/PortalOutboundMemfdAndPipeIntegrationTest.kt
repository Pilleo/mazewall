@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.portal

import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import io.mazewall.enforcer.api.PreExecLandlockLauncher
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.internal.BrokerCallContext
import io.mazewall.portal.internal.DirectPortalWorkerLaunch
import io.mazewall.portal.internal.PortalBrokerPolicy
import io.mazewall.portal.internal.PortalWorkerOutput
import io.mazewall.portal.internal.RecycleReason
import io.mazewall.portal.internal.WorkerSlot
import io.mazewall.portal.internal.callAdmittedFlow
import io.mazewall.portal.internal.callWithOutboundMemfd
import io.mazewall.portal.internal.callWithOutboundPipe
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalGrantIssuer
import io.mazewall.portal.spi.PortalInternalMethods
import io.mazewall.portal.spi.PortalParentAuthorization
import io.mazewall.portal.spi.PortalParentResources
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.spi.PortalWorkerReady
import io.mazewall.portal.spi.RawPortalProtocol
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
            val readOnlyPaths =
                (runtimeCp + listOf(handlerJar, Path.of(System.getProperty("java.home"))))
                    .map { it.toRealPath() }
                    .toSet()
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
                                "io.mazewall.portal.worker.PortalWorkerMain",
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
            runCatching { server.close(io.mazewall.platform.engine.LinuxNative.fileSystem) }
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
    ): Path {
        val work = Files.createTempDirectory(tempDir, "outbound-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFile = srcDir.resolve("test/outbound/OutboundBulkHandler.java")
        Files.createDirectories(srcFile.parent)
        Files.writeString(srcFile, handlerSource())

        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val options = listOf("-d", outDir.toString(), "-classpath", runtimeCp.joinToString(File.pathSeparator))
            val errors = java.io.StringWriter()
            val ok = compiler.getTask(errors, fm, null, options, null, fm.getJavaFileObjectsFromPaths(listOf(srcFile))).call()
            assertTrue(ok, "javac failed for outbound-handler.jar:\n$errors")
        }

        val jarPath = tempDir.resolve("outbound-handler.jar")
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

    private fun handlerSource(): String = handlerHeader() + "\n" + handlerMethods()

    private fun handlerHeader(): String =
        """
        package test.outbound;

        import io.mazewall.ffi.Layouts;
        import io.mazewall.ffi.NativeConstants;
        import io.mazewall.ffi.memory.ManagedSegment;
        import io.mazewall.ffi.memory.NativeArena;
        import io.mazewall.platform.engine.LinuxNative;
        import io.mazewall.platform.fd.FdOwnership;
        import io.mazewall.platform.fd.FdState;
        import io.mazewall.platform.fd.FileDescriptor;
        import io.mazewall.portal.Capability;
        import io.mazewall.portal.RawPortalHandler;
        import java.lang.foreign.Arena;
        import java.lang.foreign.FunctionDescriptor;
        import java.lang.foreign.Linker;
        import java.lang.foreign.MemorySegment;
        import java.lang.foreign.StructLayout;
        import java.lang.foreign.ValueLayout;
        import java.lang.invoke.MethodHandle;
        import java.lang.invoke.VarHandle;
        import java.nio.ByteBuffer;
        import java.nio.charset.StandardCharsets;
        import java.util.List;

        public final class OutboundBulkHandler implements RawPortalHandler {
            private static final int MAP_SHARED = 1;
            private static final int CHUNK_BYTES = 256 * 1024;
            private static final Linker LINKER = Linker.nativeLinker();
            private static final StructLayout ERRNO_LAYOUT = Linker.Option.captureStateLayout();
            private static final VarHandle ERRNO_HANDLE = ERRNO_LAYOUT.varHandle(java.lang.foreign.MemoryLayout.PathElement.groupElement("errno"));
            private static final Linker.Option CAPTURE_ERRNO = Linker.Option.captureCallState("errno");
            private static final MethodHandle MMAP =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("mmap"),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG),
                    CAPTURE_ERRNO
                );
            private static final MethodHandle VMSPLICE =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("vmsplice"),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT),
                    CAPTURE_ERRNO
                );
            private static final MethodHandle MEMFD_CREATE =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("memfd_create"),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                    CAPTURE_ERRNO
                );
            private static final MethodHandle SENDMSG =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("sendmsg"),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                    CAPTURE_ERRNO
                );
            private static volatile long leakedMmapAddr = 0L;

            @Override
            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                return switch (toolId) {
                    case "memfd-write-64m" -> writePattern(capabilities.get(0), 64L * 1024L * 1024L, 23);
                    case "memfd-write-small" -> writePattern(capabilities.get(0), 4096L, 23);
                    case "memfd-leak-writable-mmap" -> writeAndLeakWritableMmap(capabilities.get(0));
                    case "pipe-write-1m" -> writePattern(capabilities.get(0), 1024L * 1024L, 53);
                    case "pipe-vmsplice" -> attemptVmsplice(capabilities.get(0));
                    case "check-worker-denials" -> checkWorkerDenials();
                    default -> throw new IllegalArgumentException("Unknown toolId: " + toolId);
                };
            }
        """.trimIndent()

    private fun handlerMethods(): String =
        """
            private static byte[] writePattern(Capability.ReadFd target, long totalBytes, int seed) {
                return target.borrow(fd -> {
                    byte[] chunk = new byte[CHUNK_BYTES];
                    try (NativeArena arena = NativeArena.Companion.ofConfined()) {
                        ManagedSegment scratch = arena.allocate(CHUNK_BYTES, 8L);
                        long offset = 0L;
                        while (offset < totalBytes) {
                            int count = (int) Math.min(CHUNK_BYTES, totalBytes - offset);
                            for (int i = 0; i < count; i++) {
                                int pos = (int) (offset + i);
                                chunk[i] = (byte) ((pos * 31 + seed) ^ (pos >>> 12));
                            }
                            ManagedSegment.Companion.copy(chunk, 0, scratch, 0L, count);
                            writeFully(fd, scratch, count);
                            offset += count;
                        }
                    }
                    return ByteBuffer.allocate(Long.BYTES).putLong(totalBytes).array();
                });
            }

            private static byte[] writeAndLeakWritableMmap(Capability.ReadFd target) {
                return target.borrow(fd -> {
                    int length = 4096;
                    try (NativeArena arena = NativeArena.Companion.ofConfined()) {
                        ManagedSegment scratch = arena.allocate(length, 8L);
                        writeFully(fd, scratch, length);
                    }
                    try (Arena arena = Arena.ofConfined()) {
                        MemorySegment err = arena.allocate(ERRNO_LAYOUT);
                        MemorySegment mapped = (MemorySegment) MMAP.invokeExact(
                            err,
                            MemorySegment.NULL,
                            (long) length,
                            NativeConstants.PROT_READ | NativeConstants.PROT_WRITE,
                            MAP_SHARED,
                            fd.getValue(),
                            0L
                        );
                        if (mapped.address() == -1L) {
                            throw new IllegalStateException("Expected writable MAP_SHARED mmap to succeed before sealing, errno=" + ERRNO_HANDLE.get(err, 0L));
                        }
                        leakedMmapAddr = mapped.address();
                        return ByteBuffer.allocate(Long.BYTES).putLong(length).array();
                    } catch (Throwable t) {
                        throw new IllegalStateException("mmap failed", t);
                    }
                });
            }

            private static byte[] attemptVmsplice(Capability.ReadFd pipeWriteEnd) {
                return pipeWriteEnd.borrow(fd -> {
                    try (Arena arena = Arena.ofConfined()) {
                        MemorySegment err = arena.allocate(ERRNO_LAYOUT);
                        MemorySegment page = arena.allocate(4096L, 4096L);
                        MemorySegment iov = arena.allocate(Layouts.INSTANCE.getIOVEC().byteSize(), 8L);
                        iov.set(ValueLayout.JAVA_LONG, Layouts.INSTANCE.getIOVEC_BASE_OFFSET(), page.address());
                        iov.set(ValueLayout.JAVA_LONG, Layouts.INSTANCE.getIOVEC_LEN_OFFSET(), 4096L);
                        long rc = (long) VMSPLICE.invokeExact(err, fd.getValue(), iov, 1L, 0);
                        if (rc < 0L) {
                            return ("vmsplice=" + (int) ERRNO_HANDLE.get(err, 0L)).getBytes(StandardCharsets.UTF_8);
                        }
                        return ("vmsplice=OK:" + rc).getBytes(StandardCharsets.UTF_8);
                    } catch (Throwable t) {
                        throw new IllegalStateException("vmsplice invocation failed", t);
                    }
                });
            }

            private static byte[] checkWorkerDenials() {
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment err = arena.allocate(ERRNO_LAYOUT);
                    MemorySegment name = arena.allocateFrom("denied");
                    int memfdRc = (int) MEMFD_CREATE.invokeExact(err, name, NativeConstants.MFD_CLOEXEC);
                    int memfdErrno = memfdRc < 0 ? (int) ERRNO_HANDLE.get(err, 0L) : -1;
                    ERRNO_HANDLE.set(err, 0L, 0);
                    long sendmsgRc = (long) SENDMSG.invokeExact(err, -1, MemorySegment.NULL, 0);
                    int sendmsgErrno = sendmsgRc < 0L ? (int) ERRNO_HANDLE.get(err, 0L) : -1;
                    return ("memfd=" + memfdErrno + ";sendmsg=" + sendmsgErrno).getBytes(StandardCharsets.UTF_8);
                } catch (Throwable t) {
                    throw new IllegalStateException("denial check failed", t);
                }
            }

            private static void writeFully(FileDescriptor<?, ? extends FdState.Open, ? extends FdOwnership> fd, ManagedSegment scratch, int totalBytes) {
                int written = 0;
                while (written < totalBytes) {
                    long remaining = totalBytes - written;
                    ManagedSegment slice = (written == 0) ? scratch : scratch.asSlice(written, remaining);
                    LinuxNative.SyscallResult<Long, ?> res = LinuxNative.INSTANCE.getMemory().write(fd, slice, remaining);
                    if (res instanceof LinuxNative.SyscallResult.Success<?, ?> ok) {
                        int count = ((Number) ok.getValue()).intValue();
                        if (count <= 0 || count > remaining) {
                            throw new IllegalStateException("Unexpected write count: " + count);
                        }
                        written += count;
                    } else if (res instanceof LinuxNative.SyscallResult.Error<?> err) {
                        if (err.getErrno() == NativeConstants.EINTR) continue;
                        throw new IllegalStateException("write failed errno=" + err.getErrno());
                    }
                }
            }
        }
        """.trimIndent()

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("io.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)

    private companion object {
        const val HANDLER_CLASS_NAME = "test.outbound.OutboundBulkHandler"
    }
}
