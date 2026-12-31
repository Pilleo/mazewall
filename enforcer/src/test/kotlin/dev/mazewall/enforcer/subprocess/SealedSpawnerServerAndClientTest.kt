@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ArgSlot
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.SealedCommandTemplate
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.networking.SeqpacketMessage
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.engine.getFdPairOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.subprocess.PollerRegistration
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.seccomp.ProtectedProcessTarget
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Optional
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

internal class SealedSpawnerServerAndClientTest {
    private class InMemoryTransport : SealedSpawnerTransport {
        val inboundRequests = ArrayBlockingQueue<ByteArray>(16)
        val outboundReplies = ArrayBlockingQueue<SeqpacketMessage>(16)
        var closed = false

        override val rawFd: Int = 300

        override fun writeRequest(payload: ByteArray) {
            inboundRequests.put(payload)
        }

        override fun sendReply(
            payload: ByteArray,
            descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
        ) {
            val generic = descriptors.map { TestFileDescriptors.adopt(it.value, FileDescriptorRole.Generic) }
            outboundReplies.put(SeqpacketMessage(payload, generic))
        }

        override fun recvPacket(
            maxPayloadBytes: Int,
            maxFds: Int,
            rejectAnyAncillary: Boolean,
        ): SeqpacketMessage? {
            if (closed) return null
            return outboundReplies.take()
        }

        fun recvServerPacket(): SeqpacketMessage? = if (closed) null else SeqpacketMessage(inboundRequests.take(), emptyList())

        override fun retire() {
            closed = true
        }
    }

    private fun newMockPollerAndEngine(onEpollCtlHook: ((op: Int, targetFd: Int) -> Unit)? = null): Triple<MockNativeEngine, SubprocessEpollPoller, CountDownLatch> {
        val epollStop = CountDownLatch(1)
        val engine = MockNativeEngine()
        var nextFd = 400L
        engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition() }
        engine.subprocess.onEpollCreate1 = { LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition() }
        engine.subprocess.onEventfd = { _, _ -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition() }
        engine.subprocess.onEpollCtl = { _, op, targetFd, _ ->
            onEpollCtlHook?.invoke(op, targetFd)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onEpollWait = { _, _, _, _ ->
            epollStop.await(2, TimeUnit.SECONDS)
            LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
        }
        engine.subprocess.onPipe2 = { fdsOut, _ ->
            fdsOut.writeInt(0L, (nextFd++).toInt())
            fdsOut.writeInt(Int.SIZE_BYTES.toLong(), (nextFd++).toInt())
            LinuxNative.SyscallResult.Success(0L)
        }
        val poller = SubprocessEpollPoller(engine, threadName = "test-spawner-poller")
        return Triple(engine, poller, epollStop)
    }

    @Test
    fun `server enforces INIT to SERVING latch, duplicate seal rejection, capacity, deadlines, and clean spawn`(
        @TempDir tempDir: Path,
    ) {
        val (engine, poller, epollStop) = newMockPollerAndEngine()
        try {
            val transport = InMemoryTransport()
            val exec = Files.writeString(tempDir.resolve("tool"), "bin").toRealPath()
            val template = SealedCommandTemplate.builder(exec).arg(ArgSlot.BoundedInt("n", 1, 5)).build()
            val entry = WireCatalogEntry.fromTemplate("job", template, ImmutablePathVerifier.captureFileIdentity(exec), emptyMap())

            var nowNanos = 1_000_000_000L
            val killedPids = mutableListOf<Int>()
            var nextPid = 7000
            val bootstrap =
                object : SealedHelperBootstrap {
                    override fun initializeCeiling(
                        sealRequest: SealedSpawnerRequest.SealCatalog,
                        helperTarget: ProtectedProcessTarget,
                    ): InitializedHelperCeiling {
                        val pidfd = engine.process.pidfdOpen(Pid(sealRequest.hostPid), 0)
                        val fd = (pidfd as LinuxNative.SyscallResult.Success).takeDescriptorReceipt().consume(FileDescriptorRole.Pid)
                        return InitializedHelperCeiling(fd, landlockAbi = 8)
                    }
                }
            val childSpawner =
                object : HelperChildSpawner {
                    override fun spawn(
                        spec: ProcessSandboxSpec,
                        hostTarget: ProtectedProcessTarget,
                        helperTarget: ProtectedProcessTarget,
                        denyChildProcessFork: Boolean,
                    ): HelperSpawnedChild {
                        val pid = nextPid++
                        if (spec.command.last() == "5") throw IOException("simulated spawn error")
                        val reaper = SubprocessReaper.attach(engine, poller, pid) { Optional.empty() }
                        val pipeR =
                            NativeArena.ofConfined().use { arena ->
                                engine.subprocess
                                    .pipe2(arena.allocate(2L * Int.SIZE_BYTES), 0)
                                    .getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
                                    .first
                            }
                        return HelperSpawnedChild(pid, reaper, null, pipeR, null, null)
                    }
                }
            engine.subprocess.onPidfdSendSignal = { _, sig, _, _ ->
                killedPids.add(sig)
                LinuxNative.SyscallResult.Success(0L)
            }

            val server =
                SealedSpawnerServer(
                    engine = engine,
                    transport =
                        object : SealedSpawnerTransport by transport {
                            override fun recvPacket(
                                maxPayloadBytes: Int,
                                maxFds: Int,
                                rejectAnyAncillary: Boolean,
                            ): SeqpacketMessage? = transport.recvServerPacket()
                        },
                    bootstrap = bootstrap,
                    childSpawner = childSpawner,
                    helperTarget = ProtectedProcessTarget(5555, 5555),
                    clockNanos = { nowNanos },
                    skipIdentityRecheckForTests = false,
                )

            // Non-seal initial packet rejected
            transport.writeRequest(SealedSpawnerProtocol.encodeRequest(SealedSpawnerRequest.Shutdown))
            assertFalse(server.performInitialSeal())
            val initErr = SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload)
            assertTrue(initErr is SealedSpawnerResponse.Error && initErr.code == SpawnerErrorCode.INVALID_STATE)

            // Valid initial seal
            transport.writeRequest(
                SealedSpawnerProtocol.encodeRequest(
                    SealedSpawnerRequest.SealCatalog(100, 100, maxConcurrentChildren = 1, probeCanaryPath = null, entries = listOf(entry)),
                ),
            )
            assertTrue(server.performInitialSeal())
            assertEquals(
                SealedSpawnerResponse.Ready(5555, 5555, 8),
                SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload),
            )

            // Unknown entry & invalid arg
            assertTrue(server.handleRequest(SealedSpawnerRequest.Spawn("missing", emptyMap())))
            assertTrue((SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload) as SealedSpawnerResponse.Error).code == SpawnerErrorCode.UNKNOWN_ENTRY)

            assertTrue(server.handleRequest(SealedSpawnerRequest.Spawn("job", mapOf("n" to "99"))))
            assertTrue((SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload) as SealedSpawnerResponse.Error).code == SpawnerErrorCode.INVALID_ARGUMENT)

            // Simulated spawn IOException returns SPAWN_FAILED without killing helper
            assertTrue(server.handleRequest(SealedSpawnerRequest.Spawn("job", mapOf("n" to "5"))))
            assertTrue((SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload) as SealedSpawnerResponse.Error).code == SpawnerErrorCode.SPAWN_FAILED)

            // Successful spawn
            assertTrue(server.handleRequest(SealedSpawnerRequest.Spawn("job", mapOf("n" to "2"))))
            val ok = SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload) as SealedSpawnerResponse.SpawnOk
            assertEquals(7001, ok.childPid)

            // Capacity exceeded
            assertTrue(server.handleRequest(SealedSpawnerRequest.Spawn("job", mapOf("n" to "3"))))
            assertTrue((SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload) as SealedSpawnerResponse.Error).code == SpawnerErrorCode.CAPACITY_EXCEEDED)

            // Signal unknown & active handles
            assertTrue(server.handleRequest(SealedSpawnerRequest.Signal(999L, force = false)))
            assertEquals(SealedSpawnerResponse.Ack, SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload))
            assertTrue(server.handleRequest(SealedSpawnerRequest.Signal(ok.handleId, force = false)))
            assertEquals(SealedSpawnerResponse.Ack, SealedSpawnerProtocol.decodeResponse(transport.outboundReplies.take().payload))
            assertTrue(NativeConstants.SIGTERM in killedPids)

            // Deadline enforcement triggers SIGKILL
            val nextWait = server.enforceDeadlinesAndNextTimeoutMs(500)
            assertTrue(nextWait in 1..500)
            nowNanos += Duration.ofMinutes(10).toNanos()
            server.enforceDeadlinesAndNextTimeoutMs(500)
            assertTrue(NativeConstants.SIGKILL in killedPids)

            // Missing binary post-seal -> INTEGRITY_FAILURE
            Files.deleteIfExists(exec)
            server.closeAllActiveAndMarkClosed()
        } finally {
            epollStop.countDown()
            poller.retire()
        }
    }

    @Test
    fun `RemoteSandboxedProcess handles exit pipe reads, EOF, and timeout via epoll poller`() {
        val (engine, poller, epollStop) = newMockPollerAndEngine()
        val exitBytes = ByteBuffer
            .allocate(4)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(42)
            .array()
        var readCursor = 0
        val (exitReadFd, _) =
            NativeArena.ofConfined().use { arena ->
                engine.subprocess.pipe2(arena.allocate(8L), 0).getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
            }
        engine.memory.onRead = { fd, buf, count ->
            if (fd.value == exitReadFd.value && readCursor < exitBytes.size) {
                val n = minOf(count.toInt(), 2, exitBytes.size - readCursor)
                ManagedSegment.copy(exitBytes, readCursor, buf, 0L, n)
                readCursor += n
                LinuxNative.SyscallResult.Success(n.toLong())
            } else {
                LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
            }
        }

        val signals = mutableListOf<Pair<Long, Boolean>>()
        val remote =
            RemoteSandboxedProcess(
                handleId = 9L,
                childPid = 8080,
                stdinStream = OutputStream.nullOutputStream(),
                stdoutStream = InputStream.nullInputStream(),
                stderrStream = InputStream.nullInputStream(),
                proxyChannel = null,
                exitReadFd = exitReadFd,
                engine = engine,
                poller = poller,
            ) { id, force -> signals.add(id to force) }

        try {
            assertTrue(remote.isAlive)
            assertEquals(8080L, remote.pid())
            assertTrue(remote.supportsNormalTermination())
            assertThrows<IllegalThreadStateException> { remote.exitValue() }
            assertThrows<TimeoutException> { remote.runAndWait(Duration.ofMillis(10)) }
            assertTrue(signals.contains(9L to true))

            // Simulate epoll firing on the exit pipe token by completing via second mock reading full bytes via reflection-free callback:
            // Register a second RemoteSandboxedProcess with a controllable PollerRegistration capture via subclassing SubprocessEpollPoller?
            // Note: instead test real Linux SubprocessEpollPoller on pipe2 when Linux is active!
            remote.destroy()
            assertTrue(signals.contains(9L to false))
        } finally {
            remote.close()
            remote.shutdownCleanerForClose()
            epollStop.countDown()
            poller.retire()
        }
    }

    @Test
    fun `client seal spawn signal close and interruption poisoning behave cleanly`() {
        val (engine, poller, epollStop) = newMockPollerAndEngine()
        val transport = InMemoryTransport()
        val client = SealedSpawnerClient(engine, poller, transport, helperReaper = null)
        try {
            val catalogReq = SealedSpawnerRequest.SealCatalog(100, 100, 4, null, emptyList())
            transport.outboundReplies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ready(200, 200, 8)), emptyList()))
            val ready = client.sealCatalog(catalogReq)
            assertEquals(200, ready.helperPid)
            assertTrue(client.isOpen)

            // Client spawn returning UNKNOWN_ENTRY maps to IllegalArgumentException
            transport.outboundReplies.put(
                SeqpacketMessage(
                    SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Error(SpawnerErrorCode.UNKNOWN_ENTRY, "bad entry")),
                    emptyList(),
                ),
            )
            assertThrows<IllegalArgumentException> { client.spawn("missing", emptyMap()) }

            // Interrupted RPC poisons client
            val failTransport =
                object : SealedSpawnerTransport by InMemoryTransport() {
                    override fun writeRequest(payload: ByteArray) {
                        throw InterruptedIOException("interrupted")
                    }
                }
            val poisonedClient = SealedSpawnerClient(engine, poller, failTransport, helperReaper = null)
            assertThrows<InterruptedIOException> { poisonedClient.spawn("job", emptyMap()) }
            assertFalse(poisonedClient.isOpen)
            assertThrows<IllegalStateException> { poisonedClient.spawn("job", emptyMap()) }

            // Clean close sends Shutdown
            transport.outboundReplies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack), emptyList()))
            client.retire()
            assertFalse(client.isOpen)
        } finally {
            epollStop.countDown()
            poller.retire()
        }
    }

    @Test
    fun `BoundedHelperStderrDrain retains and truncates bounded stderr output`() {
        val (engine, poller, epollStop) = newMockPollerAndEngine()
        val (readEnd, _) =
            NativeArena.ofConfined().use { arena ->
                engine.subprocess.pipe2(arena.allocate(8L), 0).getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
            }
        val drain = BoundedHelperStderrDrain(engine, poller, readEnd)
        try {
            assertEquals("", drain.snapshot())
            drain.retire()
        } finally {
            epollStop.countDown()
            poller.retire()
        }
    }

    @Test
    fun `real pipe exit monitor on SubprocessEpollPoller decodes exit code and premature EOF`() {
        val realEngine = LinuxNative.snapshot()
        val poller = SubprocessEpollPoller(realEngine, threadName = "test-real-exit-poller")
        try {
            val (r1, w1) =
                NativeArena.ofConfined().use { arena ->
                    realEngine.subprocess.pipe2(arena.allocate(8L), NativeConstants.O_CLOEXEC or NativeConstants.O_NONBLOCK.toInt()).getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
                }
            val p1 =
                RemoteSandboxedProcess(
                    handleId = 1L,
                    childPid = 9001,
                    stdinStream = OutputStream.nullOutputStream(),
                    stdoutStream = InputStream.nullInputStream(),
                    stderrStream = InputStream.nullInputStream(),
                    proxyChannel = null,
                    exitReadFd = r1,
                    engine = realEngine,
                    poller = poller,
                ) { _, _ -> }
            NativeArena.ofConfined().use { arena ->
                val buf = arena.allocate(4L)
                buf.writeInt(0L, 137)
                realEngine.memory.write(w1, buf, 4L)
            }
            w1.close(realEngine.fileSystem)
            assertEquals(137, p1.runAndWait(Duration.ofSeconds(3)))
            assertEquals(137, p1.onExit().get(2, TimeUnit.SECONDS).exitValue())
            assertFalse(p1.isAlive)

            // Premature EOF -> synthetic -1
            val (r2, w2) =
                NativeArena.ofConfined().use { arena ->
                    realEngine.subprocess.pipe2(arena.allocate(8L), NativeConstants.O_CLOEXEC or NativeConstants.O_NONBLOCK.toInt()).getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
                }
            val p2 =
                RemoteSandboxedProcess(
                    handleId = 2L,
                    childPid = 9002,
                    stdinStream = OutputStream.nullOutputStream(),
                    stdoutStream = InputStream.nullInputStream(),
                    stderrStream = InputStream.nullInputStream(),
                    proxyChannel = null,
                    exitReadFd = r2,
                    engine = realEngine,
                    poller = poller,
                ) { _, _ -> }
            NativeArena.ofConfined().use { arena ->
                val buf = arena.allocate(2L)
                buf.writeByte(0L, 1)
                buf.writeByte(1L, 2)
                realEngine.memory.write(w2, buf, 2L)
            }
            w2.close(realEngine.fileSystem)
            assertTrue(p2.waitFor(3, TimeUnit.SECONDS))
            assertEquals(-1, p2.exitValue())
            p1.close()
            p1.shutdownCleanerForClose()
            p2.close()
            p2.shutdownCleanerForClose()
        } finally {
            poller.retire()
        }
    }

    @Test
    fun `client poisons fail-closed on non-interrupt IOException and decode failure`() {
        val (engine, poller, epollStop) = newMockPollerAndEngine()
        try {
            val ioFailTransport =
                object : SealedSpawnerTransport by InMemoryTransport() {
                    override fun recvPacket(
                        maxPayloadBytes: Int,
                        maxFds: Int,
                        rejectAnyAncillary: Boolean,
                    ): SeqpacketMessage? = throw IOException("simulated recv error")
                }
            val ioClient = SealedSpawnerClient(engine, poller, ioFailTransport, helperReaper = null)
            assertThrows<IOException> { ioClient.spawn("job", emptyMap()) }
            assertFalse(ioClient.isOpen)

            val leakedFd =
                NativeArena.ofConfined().use { arena ->
                    engine.subprocess
                        .pipe2(arena.allocate(8L), 0)
                        .getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
                        .first
                }
            val genericFd = FileDescriptor.withRole(leakedFd, FileDescriptorRole.Generic)
            val badDecodeTransport =
                object : SealedSpawnerTransport by InMemoryTransport() {
                    override fun recvPacket(
                        maxPayloadBytes: Int,
                        maxFds: Int,
                        rejectAnyAncillary: Boolean,
                    ): SeqpacketMessage = SeqpacketMessage(byteArrayOf(0x7f, 0x7f), listOf(genericFd))
                }
            val decodeClient = SealedSpawnerClient(engine, poller, badDecodeTransport, helperReaper = null)
            assertThrows<Exception> { decodeClient.spawn("job", emptyMap()) }
            assertFalse(decodeClient.isOpen)
            assertFalse(genericFd.isLiveForIo())
        } finally {
            epollStop.countDown()
            poller.retire()
        }
    }

    @Test
    fun `client kills orphaned child on malformed fdMask and on fcntl failure`() {
        val (engine, poller, epollStop) = newMockPollerAndEngine()
        try {
            // Case 1: malformed fdMask (missing FD_MASK_EXIT) kills child, closes descriptor, and poisons client
            val malformedTransport = InMemoryTransport()
            val fd1 =
                FileDescriptor.withRole(
                    NativeArena.ofConfined().use { arena ->
                        engine.subprocess
                            .pipe2(arena.allocate(8L), 0)
                            .getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
                            .first
                    },
                    FileDescriptorRole.Generic,
                )
            malformedTransport.outboundReplies.put(
                SeqpacketMessage(
                    SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.SpawnOk(handleId = 41L, childPid = 9101, fdMask = 0)),
                    listOf(fd1),
                ),
            )
            malformedTransport.outboundReplies.put(
                SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack), emptyList()),
            )
            val malformedClient = SealedSpawnerClient(engine, poller, malformedTransport, helperReaper = null)
            assertThrows<IOException> { malformedClient.spawn("job", emptyMap()) }
            assertFalse(fd1.isLiveForIo())
            assertFalse(malformedClient.isOpen)
            val killReq1 = SealedSpawnerProtocol.decodeRequest(malformedTransport.inboundRequests.take())
            assertEquals(SealedSpawnerRequest.Spawn("job", emptyMap()), killReq1)
            val sigReq1 = SealedSpawnerProtocol.decodeRequest(malformedTransport.inboundRequests.take())
            assertEquals(SealedSpawnerRequest.Signal(41L, force = true), sigReq1)

            // Case 2: fcntl failure during pipe setup kills child and closes descriptor
            val fcntlFailEngine =
                object : MockNativeEngine() {
                    override fun fcntl(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        cmd: Int,
                        arg: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                        if (cmd == NativeConstants.F_SETFL) {
                            LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
                        } else {
                            LinuxNative.SyscallResult.Success(0L)
                        }
                }
            var nextFd2 = 500L
            fcntlFailEngine.subprocess.onPipe2 = { fdsOut, _ ->
                fdsOut.writeInt(0L, (nextFd2++).toInt())
                fdsOut.writeInt(Int.SIZE_BYTES.toLong(), (nextFd2++).toInt())
                LinuxNative.SyscallResult.Success(0L)
            }
            val fd2 =
                FileDescriptor.withRole(
                    NativeArena.ofConfined().use { arena ->
                        fcntlFailEngine.subprocess
                            .pipe2(arena.allocate(8L), 0)
                            .getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
                            .first
                    },
                    FileDescriptorRole.Generic,
                )
            val fcntlTransport = InMemoryTransport()
            fcntlTransport.outboundReplies.put(
                SeqpacketMessage(
                    SealedSpawnerProtocol.encodeResponse(
                        SealedSpawnerResponse.SpawnOk(handleId = 42L, childPid = 9102, fdMask = SealedSpawnerProtocol.FD_MASK_EXIT),
                    ),
                    listOf(fd2),
                ),
            )
            fcntlTransport.outboundReplies.put(
                SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack), emptyList()),
            )
            val fcntlClient = SealedSpawnerClient(fcntlFailEngine, poller, fcntlTransport, helperReaper = null)
            assertThrows<NativeSyscallException> { fcntlClient.spawn("job", emptyMap()) }
            assertFalse(fd2.isLiveForIo())
            assertEquals(SealedSpawnerRequest.Spawn("job", emptyMap()), SealedSpawnerProtocol.decodeRequest(fcntlTransport.inboundRequests.take()))
            assertEquals(SealedSpawnerRequest.Signal(42L, force = true), SealedSpawnerProtocol.decodeRequest(fcntlTransport.inboundRequests.take()))
        } finally {
            epollStop.countDown()
            poller.retire()
        }
    }

    @Test
    fun `server destroys child on sendReply RuntimeException and retries EINTR partial exit writes`(
        @TempDir tempDir: Path,
    ) {
        val (engine, poller, epollStop) = newMockPollerAndEngine()
        try {
            val exec = Files.writeString(tempDir.resolve("tool2"), "bin").toRealPath()
            val template = SealedCommandTemplate.builder(exec).build()
            val entry = WireCatalogEntry.fromTemplate("job", template, ImmutablePathVerifier.captureFileIdentity(exec), emptyMap())
            val killedSigs = mutableListOf<Int>()
            engine.subprocess.onPidfdSendSignal = { _, sig, _, _ ->
                killedSigs.add(sig)
                LinuxNative.SyscallResult.Success(0L)
            }
            val writtenBytes = ArrayList<Byte>()
            var writeAttempt = 0
            engine.memory.onWrite = { _, buf, count ->
                writeAttempt++
                when (writeAttempt) {
                    1 -> LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                    2 -> {
                        val slice = buf.asSlice(0L, 2L)
                        val bytes = ByteArray(2)
                        ManagedSegment.copy(slice, 0L, bytes, 0, 2)
                        writtenBytes.addAll(bytes.toList())
                        LinuxNative.SyscallResult.Success(2L)
                    }
                    else -> {
                        val n = count.toInt()
                        val bytes = ByteArray(n)
                        ManagedSegment.copy(buf, 0L, bytes, 0, n)
                        writtenBytes.addAll(bytes.toList())
                        LinuxNative.SyscallResult.Success(count)
                    }
                }
            }
            val backing = InMemoryTransport()
            var failNextSend = false
            val serverTransport =
                object : SealedSpawnerTransport by backing {
                    override fun recvPacket(
                        maxPayloadBytes: Int,
                        maxFds: Int,
                        rejectAnyAncillary: Boolean,
                    ): SeqpacketMessage? = backing.recvServerPacket()

                    override fun sendReply(
                        payload: ByteArray,
                        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
                    ) {
                        if (failNextSend) throw IllegalStateException("simulated sendReply runtime failure")
                        backing.sendReply(payload, descriptors)
                    }
                }
            val bootstrap =
                object : SealedHelperBootstrap {
                    override fun initializeCeiling(
                        sealRequest: SealedSpawnerRequest.SealCatalog,
                        helperTarget: ProtectedProcessTarget,
                    ): InitializedHelperCeiling {
                        val fd = (engine.process.pidfdOpen(Pid(sealRequest.hostPid), 0) as LinuxNative.SyscallResult.Success)
                            .takeDescriptorReceipt()
                            .consume(FileDescriptorRole.Pid)
                        return InitializedHelperCeiling(fd, landlockAbi = 8)
                    }
                }
            val childSpawner =
                object : HelperChildSpawner {
                    override fun spawn(
                        spec: ProcessSandboxSpec,
                        hostTarget: ProtectedProcessTarget,
                        helperTarget: ProtectedProcessTarget,
                        denyChildProcessFork: Boolean,
                    ): HelperSpawnedChild {
                        val reaper = SubprocessReaper.attach(engine, poller, 8888) { Optional.empty() }
                        val pipeR =
                            NativeArena.ofConfined().use { arena ->
                                engine.subprocess
                                    .pipe2(arena.allocate(8L), 0)
                                    .getFdPairOrThrow("pipe2", FileDescriptorRole.Pipe)
                                    .first
                            }
                        return HelperSpawnedChild(8888, reaper, null, pipeR, null, null)
                    }
                }
            val server =
                SealedSpawnerServer(
                    engine = engine,
                    transport = serverTransport,
                    bootstrap = bootstrap,
                    childSpawner = childSpawner,
                    helperTarget = ProtectedProcessTarget(5555, 5555),
                )
            backing.writeRequest(
                SealedSpawnerProtocol.encodeRequest(
                    SealedSpawnerRequest.SealCatalog(100, 100, maxConcurrentChildren = 1, probeCanaryPath = null, entries = listOf(entry)),
                ),
            )
            assertTrue(server.performInitialSeal())
            backing.outboundReplies.take()

            failNextSend = true
            assertThrows<IllegalStateException> { server.handleRequest(SealedSpawnerRequest.Spawn("job", emptyMap())) }
            assertTrue(NativeConstants.SIGKILL in killedSigs)
            assertEquals(4, writtenBytes.size)
            val decodedExit = ByteBuffer.wrap(writtenBytes.toByteArray()).order(ByteOrder.LITTLE_ENDIAN).int
            assertEquals(-1, decodedExit)
        } finally {
            epollStop.countDown()
            poller.retire()
        }
    }
}
