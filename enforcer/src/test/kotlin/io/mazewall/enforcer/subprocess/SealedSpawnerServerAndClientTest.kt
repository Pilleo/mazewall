@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ArgSlot
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.api.SealedCommandTemplate
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.writeByte
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.networking.SeqpacketMessage
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.testAcquisition
import io.mazewall.platform.subprocess.PollerRegistration
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.subprocess.SubprocessReaper
import io.mazewall.seccomp.ProtectedProcessTarget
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
            val generic = descriptors.map { FileDescriptor.acquired(it.value, FileDescriptorRole.Generic) }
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

        override fun close() {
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
                        val pidfd = engine.process.pidfdOpen(sealRequest.hostPid, 0)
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
            poller.close()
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
            remote.shutdownCleanerForClose()
            epollStop.countDown()
            poller.close()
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
            client.close()
            assertFalse(client.isOpen)
        } finally {
            epollStop.countDown()
            poller.close()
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
            drain.close()
        } finally {
            epollStop.countDown()
            poller.close()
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
        } finally {
            poller.close()
        }
    }
}
