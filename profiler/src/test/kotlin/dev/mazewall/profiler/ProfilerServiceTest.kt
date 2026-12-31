package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.ffi.enforcer.networking.ListenerStartupReporter
import dev.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.internal.ProfilerDaemonManager
import dev.mazewall.profiler.internal.ProfilerRetentionLimits
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.profiler.internal.engine.ProfilerInstallerInterface
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.io.DataOutputStream
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.Channels
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

@dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
class ProfilerServiceTest {
    @Test
    fun `native network inspection failures retain permission diagnostics and refuse policy conversion`() {
        StreamInstaller().use { stream ->
            val session = ProfilerService(runtime(stream)).openSession()
            try {
                for (errno in listOf(1, 13)) {
                    val event = SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                        Tid(73),
                        "CONNECT",
                        listOf(3, 4096, 16),
                        PathResolution.NotApplicable,
                        ConnectResolution.Failed(ConnectResolution.Reason.MEMORY_READ_FAILED, "native memory errno=$errno"),
                    )
                    session.recordLog(TraceEvent.fromSyscallEvent(event))
                }
                session.retire()
                val result = session.result(Unit)
                kotlin.test.assertFalse(result.coverage.complete)
                assertTrue(result.coverage.warnings.any { it.contains("errno=1") })
                assertTrue(result.coverage.warnings.any { it.contains("errno=13") })
                assertFailsWith<IncompleteProfileException> { result.toPolicy() }
            } finally {
                session.retire()
            }
        }
    }

    @Test
    fun `execution limits retain the production defaults and reject nonpositive values`() {
        assertEquals(60_000L, ProfilerExecutionLimits.DEFAULT.workerTimeoutMillis)
        assertEquals(5_000L, ProfilerExecutionLimits.DEFAULT.workerGraceMillis)
        assertFailsWith<IllegalArgumentException> { ProfilerExecutionLimits(0, 1) }
        assertFailsWith<IllegalArgumentException> { ProfilerExecutionLimits(1, 0) }
    }

    @Test
    @Timeout(20)
    fun `profile attaches incomplete session cleanup failures as suppressed on worker failure`() {
        StreamInstaller().use { stream ->
            val actual = LinuxNative.snapshot()
            val native = object : NativeEngine by actual {
                override val fileSystem = object : NativeFileSystem by actual.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        actual.fileSystem.close(fd).getOrThrow("close worker failure fixture")
                        return LinuxNative.SyscallResult.Error(13, -1L)
                    }
                }
            }
            val service = ProfilerService(runtime(stream).copy(native = native))
            val workerBoom = IllegalStateException("worker boom")
            val thrown = assertFailsWith<IllegalStateException> {
                service.profile<Unit> {
                    throw workerBoom
                }
            }
            assertSame(workerBoom, thrown)
            assertTrue(
                thrown.suppressed.any { (it.message ?: "").contains("errno=13") },
                "Expected incomplete cleanup failure (errno=13) in suppressed: ${thrown.suppressed.toList()}",
            )
        }
    }

    @Test
    @Timeout(20)
    fun `diagnostic limits bound a blocked profiler worker`() {
        StreamInstaller().use { stream ->
            val service = ProfilerService(runtime(stream))
            val failure = assertFailsWith<IllegalStateException> {
                service.profile(
                    limits = ProfilerExecutionLimits(workerTimeoutMillis = 20, workerGraceMillis = 500),
                ) {
                    CountDownLatch(1).await()
                }
            }

            assertTrue(failure.message!!.contains("20ms"))
        }
    }

    @Test
    @Timeout(20)
    fun `service retains cleanup failures from a listener acquired after close`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        StreamInstaller {
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }.use { stream ->
            val actual = LinuxNative.snapshot()
            val closes = AtomicInteger()
            val native = object : NativeEngine by actual {
                override val fileSystem = object : NativeFileSystem by actual.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        closes.incrementAndGet()
                        actual.fileSystem.close(fd).getOrThrow("close late session fixture")
                        return LinuxNative.SyscallResult.Error(13, -1L)
                    }
                }
            }
            val service = ProfilerService(runtime(stream).copy(native = native))
            val session = service.openSession()
            val callers = Executors.newFixedThreadPool(2)
            val installation = callers.submit { session.installOnCurrentThread() }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                callers.submit { service.shutdown() }.get(1, TimeUnit.SECONDS)
                release.countDown()
                assertFailsWith<ExecutionException> { installation.get(5, TimeUnit.SECONDS) }
                val outcome = assertIs<SeccompCleanupOutcome.Incomplete>(session.cleanupOutcome)
                assertTrue(outcome.retryableOwnership.isEmpty())
                assertFailsWith<IllegalStateException> { service.shutdown() }
                assertEquals(outcome, service.cleanupOutcome)
                assertEquals(1, closes.get(), "Late terminal native errors must not lose or reacquire ownership")
            } finally {
                release.countDown()
                callers.shutdown()
                assertTrue(callers.awaitTermination(5, TimeUnit.SECONDS))
                session.closeWithResult()
            }
        }
    }

    @Test
    @Timeout(20)
    fun `close returns during stalled installation and disposes its late listener`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        StreamInstaller {
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }.use { stream ->
            val session = ProfilerService(runtime(stream)).openSession()
            val callers = Executors.newFixedThreadPool(2)
            val installation = callers.submit { session.installOnCurrentThread() }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val close = callers.submit(Callable { session.closeWithResult() })
                assertEquals(SeccompCleanupOutcome.Complete, close.get(1, TimeUnit.SECONDS))
                assertNull(session.state.threadFor(Tid(73)))
                release.countDown()
                val failure = assertFailsWith<ExecutionException> { installation.get(5, TimeUnit.SECONDS) }
                assertIs<IllegalStateException>(failure.cause)
                assertEquals(0x54, stream.commands.poll(5, TimeUnit.SECONDS), "A late listener must enter pass-through")
                assertTrue(session.logs.isEmpty(), "A closed session must not publish late observations")
                assertNull(session.state.threadFor(Tid(73)))
                assertEquals(SeccompCleanupOutcome.Complete, session.cleanupOutcome)
            } finally {
                release.countDown()
                callers.shutdown()
                assertTrue(callers.awaitTermination(5, TimeUnit.SECONDS))
                session.retire()
            }
        }
    }

    @Test
    @Timeout(20)
    fun `closing a session unregisters only its own tid mapping`() {
        StreamInstaller().use { firstStream ->
            StreamInstaller().use { secondStream ->
                val first = ProfilerService(runtime(firstStream)).openSession()
                val second = ProfilerService(runtime(secondStream)).openSession()
                try {
                    first.installOnCurrentThread()
                    second.installOnCurrentThread()
                    assertSame(Thread.currentThread(), first.state.threadFor(Tid(73)))
                    assertSame(Thread.currentThread(), second.state.threadFor(Tid(73)))
                    first.retire()
                    assertNull(first.state.threadFor(Tid(73)))
                    assertSame(Thread.currentThread(), second.state.threadFor(Tid(73)))
                    secondStream.emit("/tmp/surviving-session")
                    second.retire()
                    assertEquals(listOf("/tmp/surviving-session"), second.logs.flatMap { it.paths })
                } finally {
                    first.retire()
                    second.retire()
                }
            }
        }
    }

    @Test
    fun `session retains terminal native close failure without retrying the consumed descriptor`() {
        StreamInstaller().use { stream ->
            val actual = LinuxNative.snapshot()
            val closes = AtomicInteger()
            val native = object : NativeEngine by actual {
                override val fileSystem = object : NativeFileSystem by actual.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        closes.incrementAndGet()
                        actual.fileSystem.close(fd).getOrThrow("close owned session fixture")
                        return LinuxNative.SyscallResult.Error(13, -1L)
                    }
                }
            }
            val session = ProfilerService(runtime(stream).copy(native = native)).openSession()
            session.installOnCurrentThread()
            val outcome = assertIs<SeccompCleanupOutcome.Incomplete>(session.closeWithResult())
            assertTrue(
                outcome.failures
                .single()
                .message!!
                .contains("errno=13"),
            )
            assertTrue(outcome.retryableOwnership.isEmpty())
            assertEquals(outcome, session.cleanupOutcome)
            assertFailsWith<IllegalStateException> { session.retire() }
            assertEquals(1, closes.get())
        }
    }

    @Test
    fun `session persists cancellation before propagating it and can retry a pre-dispatch close`() {
        StreamInstaller().use { stream ->
            val actual = LinuxNative.snapshot()
            val cancellation = CancellationException("cancel before native close")
            var reject = true
            val native = object : NativeEngine by actual {
                override val fileSystem = object : NativeFileSystem by actual.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (reject) throw cancellation
                        return actual.fileSystem.close(fd)
                    }
                }
            }
            val service = ProfilerService(runtime(stream).copy(native = native))
            val session = service.openSession()
            session.installOnCurrentThread()
            try {
                assertSame(cancellation, assertFailsWith<CancellationException> { session.retire() })
                val outcome = assertIs<SeccompCleanupOutcome.Incomplete>(session.cleanupOutcome)
                assertEquals(listOf(cancellation), outcome.failures)
                assertEquals(1, outcome.retryableOwnership.size)
                assertNull(session.state.threadFor(Tid(73)))
            } finally {
                reject = false
                session.retire()
                service.shutdown()
            }
        }
    }

    @Test
    @Timeout(20)
    fun `concurrent services with identical tids retain their own events and shutdown authority`() {
        StreamInstaller().use { firstStream ->
            StreamInstaller().use { secondStream ->
                val first = ProfilerService(runtime(firstStream))
                val second = ProfilerService(runtime(secondStream))
                val entered = CountDownLatch(2)
                val releaseFirst = CountDownLatch(1)
                val releaseSecond = CountDownLatch(1)
                val callers = Executors.newFixedThreadPool(2)
                try {
                    val a = callers.submit(
                        Callable {
                        first.profile {
                            entered.countDown()
                            releaseFirst.await()
                            "first"
                        }
                    },
                    )
                    val b = callers.submit(
                        Callable {
                        second.profile {
                            entered.countDown()
                            releaseSecond.await()
                            "second"
                        }
                    },
                    )
                    assertTrue(entered.await(5, TimeUnit.SECONDS))
                    firstStream.emit("/tmp/shared")
                    secondStream.emit("/tmp/shared")
                    firstStream.emit("/tmp/first-only")
                    secondStream.emit("/tmp/second-only")
                    releaseFirst.countDown()
                    assertEquals(listOf("/tmp/shared", "/tmp/first-only"), a.get(5, TimeUnit.SECONDS).observations.flatMap { it.paths })

                    first.shutdown()
                    assertEquals(
                        null,
                        secondStream.commands.poll(),
                        "Closing the first service must not send pass-through to the second service",
                    )
                    secondStream.emit("/tmp/second-still-recording")
                    releaseSecond.countDown()
                    assertEquals(
                        listOf("/tmp/shared", "/tmp/second-only", "/tmp/second-still-recording"),
                        b.get(5, TimeUnit.SECONDS).observations.flatMap { it.paths },
                    )
                } finally {
                    releaseFirst.countDown()
                    releaseSecond.countDown()
                    callers.shutdownNow()
                    first.shutdown()
                    second.shutdown()
                }
            }
        }
    }

    @Test
    @Timeout(20)
    fun `caller interruption cancels blocked worker, restores interrupt, and leaves no survivors`() {
        StreamInstaller().use { stream ->
            val service = ProfilerService(runtime(stream))
            val started = CountDownLatch(1)
            val workerInterrupted = CountDownLatch(1)
            val workerRef = AtomicReference<Thread>()
            val callerFailure = AtomicReference<Throwable>()
            val callerInterruptPreserved = AtomicBoolean(false)

            val caller = Thread {
                try {
                    service.profile(
                        limits = ProfilerExecutionLimits(workerTimeoutMillis = 10_000, workerGraceMillis = 2_000),
                    ) {
                        workerRef.set(Thread.currentThread())
                        started.countDown()
                        try {
                            CountDownLatch(1).await()
                        } catch (interrupted: InterruptedException) {
                            workerInterrupted.countDown()
                            throw interrupted
                        }
                    }
                } catch (expected: Throwable) {
                    callerInterruptPreserved.set(Thread.currentThread().isInterrupted)
                    callerFailure.set(expected)
                }
            }.apply {
                isDaemon = true
                start()
            }

            assertTrue(started.await(5, TimeUnit.SECONDS))
            caller.interrupt()
            caller.join(5_000)
            assertFalse(caller.isAlive, "Caller thread must return promptly after interruption")
            assertIs<InterruptedException>(callerFailure.get())
            assertTrue(callerInterruptPreserved.get(), "Caller interrupt flag must be restored before propagating")
            assertTrue(workerInterrupted.await(5, TimeUnit.SECONDS), "Worker must receive cancellation interrupt")
            val worker = workerRef.get()!!
            worker.join(5_000)
            assertFalse(worker.isAlive, "Cancelled worker must terminate within grace period")
            assertTrue(service.survivingWorkers().isEmpty(), "Terminated worker must not remain tracked as a survivor")
            service.shutdown()
            assertEquals(SeccompCleanupOutcome.Complete, service.cleanupOutcome)
        }
    }

    @Test
    @Timeout(20)
    fun `caller interruption preserves primary exception when session cleanup fails and still retires worker`() {
        StreamInstaller().use { stream ->
            val actual = LinuxNative.snapshot()
            val native = object : NativeEngine by actual {
                override val fileSystem = object : NativeFileSystem by actual.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        actual.fileSystem.close(fd).getOrThrow("close interrupted fixture")
                        return LinuxNative.SyscallResult.Error(13, -1L)
                    }
                }
            }
            val service = ProfilerService(runtime(stream).copy(native = native))
            val started = CountDownLatch(1)
            val workerInterrupted = CountDownLatch(1)
            val callerFailure = AtomicReference<Throwable>()
            val callerInterruptPreserved = AtomicBoolean(false)

            val caller = Thread {
                try {
                    service.profile(
                        limits = ProfilerExecutionLimits(workerTimeoutMillis = 10_000, workerGraceMillis = 2_000),
                    ) {
                        started.countDown()
                        try {
                            CountDownLatch(1).await()
                        } catch (interrupted: InterruptedException) {
                            workerInterrupted.countDown()
                            throw interrupted
                        }
                    }
                } catch (expected: Throwable) {
                    callerInterruptPreserved.set(Thread.currentThread().isInterrupted)
                    callerFailure.set(expected)
                }
            }.apply {
                isDaemon = true
                start()
            }

            assertTrue(started.await(5, TimeUnit.SECONDS))
            caller.interrupt()
            caller.join(5_000)
            assertFalse(caller.isAlive)
            val failure = assertIs<InterruptedException>(callerFailure.get())
            assertTrue(callerInterruptPreserved.get())
            assertTrue(workerInterrupted.await(5, TimeUnit.SECONDS))
            assertTrue(
                failure.suppressedExceptions.any { suppressed ->
                    suppressed.message?.contains("errno=13") == true ||
                        suppressed.message?.contains("cleanup was incomplete") == true
                },
                "Cleanup failure must be attached as suppressed on primary InterruptedException: ${failure.suppressedExceptions.toList()}",
            )
            assertTrue(service.survivingWorkers().isEmpty())
            assertFailsWith<IllegalStateException> { service.shutdown() }
        }
    }

    @Test
    @Timeout(20)
    fun `interrupt-resistant worker is bounded by grace timeout, tracked as survivor, and pruned after exit`() {
        StreamInstaller().use { stream ->
            val service = ProfilerService(runtime(stream))
            val started = CountDownLatch(1)
            val release = AtomicBoolean(false)
            val releaseLatch = CountDownLatch(1)
            val workerRef = AtomicReference<Thread>()
            val callerFailure = AtomicReference<Throwable>()
            val callerInterruptPreserved = AtomicBoolean(false)

            val caller = Thread {
                try {
                    service.profile(
                        limits = ProfilerExecutionLimits(workerTimeoutMillis = 10_000, workerGraceMillis = 50),
                    ) {
                        workerRef.set(Thread.currentThread())
                        started.countDown()
                        while (!release.get()) {
                            try {
                                releaseLatch.await()
                            } catch (_: InterruptedException) {
                                // Deliberately resist interruption until test release.
                            }
                        }
                    }
                } catch (expected: Throwable) {
                    callerInterruptPreserved.set(Thread.currentThread().isInterrupted)
                    callerFailure.set(expected)
                }
            }.apply {
                isDaemon = true
                start()
            }

            val worker = try {
                assertTrue(started.await(5, TimeUnit.SECONDS))
                caller.interrupt()
                caller.join(5_000)
                assertFalse(caller.isAlive, "profile() must return after bounded grace wait even when worker ignores interrupts")
                val failure = assertIs<InterruptedException>(callerFailure.get())
                assertTrue(callerInterruptPreserved.get())
                assertTrue(
                    failure.suppressedExceptions.any { it.message?.contains("remained alive after 50ms grace") == true },
                    "Grace expiration survivor notice must be attached as suppressed",
                )
                val tracked = workerRef.get()!!
                assertEquals(setOf(tracked), service.survivingWorkers())
                assertFailsWith<IllegalStateException> { service.shutdown() }
                assertIs<SeccompCleanupOutcome.Incomplete>(service.cleanupOutcome)
                tracked
            } finally {
                release.set(true)
                releaseLatch.countDown()
            }

            worker.join(5_000)
            assertFalse(worker.isAlive)
            assertTrue(service.survivingWorkers().isEmpty())
            service.shutdown()
            assertEquals(SeccompCleanupOutcome.Complete, service.cleanupOutcome)
        }
    }

    @Test
    @Timeout(20)
    fun `session enforces retention limits end-to-end and marks dropped events incomplete`() {
        StreamInstaller().use { stream ->
            val session = ProfilerService(
                runtime(stream).copy(retentionLimits = ProfilerRetentionLimits(maxRetainedEvents = 2)),
            ).openSession(captureStackTraces = true)
            val delegate = Executors.newSingleThreadExecutor()
            try {
                val wrapper = Profiler.ProfilerExecutorWrapper(delegate, session)
                session.installOnCurrentThread()
                repeat(4) { idx -> stream.emit("/tmp/session-bounded-$idx") }
                session.retire()

                val snapshot = wrapper.recentLogs
                assertEquals(2, snapshot.size)
                snapshot.clear()
                assertEquals(2, session.logs.size, "Clearing wrapper.recentLogs must not mutate retained session evidence")

                val result = session.result(Unit)
                assertEquals(2, result.observations.size)
                assertTrue(result.coverage.droppedEvents >= 2, "Dropped events from session cap must be accounted in coverage")
                assertFalse(result.coverage.complete, "Dropped retained observations must prevent complete coverage")
            } finally {
                delegate.shutdownNow()
                session.retire()
            }
        }
    }

    @Test
    @Timeout(20)
    fun `activeSessions and shutdown tolerate concurrent sole-session removal`() {
        StreamInstaller().use { stream ->
            val service = ProfilerService(runtime(stream))
            val failures = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
            val stop = AtomicBoolean(false)
            val reader = Thread.ofPlatform().start {
                while (!stop.get()) {
                    try {
                        service.activeSessions()
                        service.shutdown()
                    } catch (thrown: Throwable) {
                        failures.add(thrown)
                    }
                }
            }
            try {
                repeat(200) {
                    val session = service.openSession()
                    session.retire()
                }
            } finally {
                stop.set(true)
                reader.join(5_000)
                service.shutdown()
            }
            assertTrue(failures.isEmpty(), "Concurrent session snapshots threw: ${failures.firstOrNull()}")
        }
    }

    private fun runtime(installer: StreamInstaller): ProfilerRuntime {
        val manager = ProfilerDaemonManager(MockNativeEngine(), ProfilerTest.MockSocketManager(), ProfilerTest.MockProcessLauncher())
        val actual = LinuxNative.snapshot()
        val native = object : NativeEngine by actual {
            override val memory = object : NativeMemory by actual.memory {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    assertEquals(installer.listenerFd, fd.value, "A runtime must only read its own listener")
                    return actual.memory.read(fd, buf, count)
                }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    assertEquals(installer.listenerFd, fd.value, "A runtime must only ACK or drain its own listener")
                    return actual.memory.write(fd, buf, count)
                }
            }
        }
        return ProfilerRuntime({ manager }, installer, { Tid(73) }, native)
    }

    private class StreamInstaller(
        private val beforeInstall: () -> Unit = {},
    ) : ProfilerInstallerInterface,
        AutoCloseable {
        private val directory = Files.createTempDirectory("profiler-service-test-")
        private val path = directory.resolve("trace.sock")
        private val server = ServerSocketChannel.open(StandardProtocolFamily.UNIX).bind(UnixDomainSocketAddress.of(path))
        private lateinit var peer: SocketChannel
        private lateinit var output: DataOutputStream
        private lateinit var commandReader: Thread
        val commands = LinkedBlockingQueue<Int>()
        var listenerFd: Int? = null
            private set

        override fun installProfilingFilterForThread(
            socketPath: String,
            policy: PolicyDefinition<*>,
            accumulatedLogs: MutableList<TraceEvent>,
            stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
            pathCache: MutableMap<String, Long>,
            processWide: Boolean,
            startTraceListener: (
                dev.mazewall.platform.fd.FileDescriptor<dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
                MutableList<TraceEvent>,
                MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                MutableMap<String, Long>,
                ListenerStartupReporter,
            ) -> Unit,
        ) {
            beforeInstall()
            val fd = dev.mazewall.ffi.networking.SupervisorSocketUtils
                .connectDescriptorWithRetry(path.toString(), LinuxNative.snapshot())
            listenerFd = fd.value
            peer = server.accept()
            output = DataOutputStream(Channels.newOutputStream(peer))
            output.writeByte(0xAC)
            output.flush()
            commandReader = Thread {
                val byte = ByteBuffer.allocate(1)
                while (true) {
                    byte.clear()
                    if (peer.read(byte) == -1) break
                    val command = byte.get(0).toInt() and 0xff
                    commands.put(command)
                    if (command == 0x54) {
                        output.write(
                            dev.mazewall.profiler.internal.TraceStreamEndWire
                            .encode(dev.mazewall.platform.seccomp.daemon.SeccompStreamEnd.PASS_THROUGH),
                        )
                        output.flush()
                        peer.close()
                        break
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }
            val startup = CompletableFuture<SeccompListenerStartup>()
            startTraceListener(fd, accumulatedLogs, stackTracesMap, pathCache) { startup.complete(it) }
            check(startup.get(5, TimeUnit.SECONDS) == SeccompListenerStartup.Ready)
        }

        fun emit(path: String) {
            output.writeInt(73)
            output.writeInt(1) // private profiler event version
            output.writeInt(6)
            output.writeBytes("OPENAT")
            output.writeInt(3)
            output.writeLong(-100L)
            output.writeLong(0L)
            output.writeLong(0L)
            output.writeInt(1)
            output.writeInt(path.length)
            output.writeBytes(path)
            output.writeByte(1) // Resolved
            output.writeInt(0) // failures
            output.flush()
            assertEquals(0xAC, commands.poll(5, TimeUnit.SECONDS), "Every trace event requires its own ACK")
        }

        override fun close() {
            if (::peer.isInitialized) peer.close()
            if (::commandReader.isInitialized) commandReader.join(1000)
            server.close()
            Files.deleteIfExists(path)
            Files.deleteIfExists(directory)
        }
    }
}
