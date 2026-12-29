package io.mazewall.profiler.internal
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.ListenerStartupReporter
import io.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeMemory
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.api.profilerCleanupOutcome
import io.mazewall.profiler.api.throwIfIncomplete
import io.mazewall.profiler.ffi.ProfilerNativeCommandWriter
import io.mazewall.profiler.internal.engine.PASS_THROUGH_COMMAND_BYTE
import io.mazewall.profiler.internal.engine.PROTOCOL_ACK_BYTE
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.InputStream
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger

internal data class ListenerStartupHooks(
    // SUPPRESSION-RATIONALE: [ownership-transfer] Factory lambda transfers NativeArena ownership to ProfilerTraceListener, which closes it via closeArena.
    @Suppress("MissingUseCall")
    val openArena: () -> NativeArena = { NativeArena.ofShared() },
    val closeArena: (NativeArena) -> Unit = { it.close() },
    val createInputStream: (
        FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        NativeArena,
        NativeMemory,
    ) -> InputStream = { fd, arena, memory -> NativeSocketInputStream(fd, arena, memory) },
    val startThread: (String, Runnable) -> Thread = { threadName, task ->
        Thread(task, threadName).apply {
            isDaemon = true
            start()
        }
    },
)

/**
 * Background listener that reads trace events from a daemon socket and resolves them.
 *
 * ARCHITECTURAL INVARIANT: This listener implements [AutoCloseable] to ensure a
 * deterministic lifecycle. Closing the listener ensures that the worker thread is joined
 * and the underlying Unix domain socket is explicitly released, preventing "half-dead"
 * listeners or socket leaks during consecutive profiling runs.
 */
internal class ProfilerTraceListener(
    private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val accumulatedLogs: MutableList<TraceEvent>,
    private val stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
    private val pathCache: MutableMap<String, Long>,
    private val threadFor: (Tid) -> Thread?,
    private val native: NativeEngine,
    private val startupHooks: ListenerStartupHooks = ListenerStartupHooks(),
    private val evidence: BoundedSessionEvidence? = null,
    private val maxDedupEntries: Int = ProfilerRetentionLimits.DEFAULT.maxDedupEntries,
) : Retireable {
    private fun compareAndSetDrain(
        expect: DrainLifecycle,
        update: DrainLifecycle,
    ): Boolean {
        while (true) {
            val cur = runtimeRef.get()
            if (cur.drainLifecycle != expect) return false
            if (runtimeRef.compareAndSet(cur, cur.copy(drainLifecycle = update))) return true
        }
    }

    private val logger = Logger.getLogger(ProfilerTraceListener::class.java.name)
    private val drainLifecycle: DrainLifecycle get() = runtimeRef.get().drainLifecycle

    // Thread-safe idempotent close guards to prevent native double-close.
    private val socketCloseLock = Any()
    private var socketCloseState: SocketCloseState = SocketCloseState.Open
    private val arenaCloseState = AtomicReference<ArenaCloseState>(ArenaCloseState.Open)

    private val socketCleanupOutcome: SeccompCleanupOutcome
        get() = synchronized(socketCloseLock) {
            when (val current = socketCloseState) {
                SocketCloseState.Open -> SeccompCleanupOutcome.Complete
                is SocketCloseState.Closed -> current.outcome
                is SocketCloseState.FailedRetryable -> current.outcome
            }
        }

    private val arenaCleanupOutcome: SeccompCleanupOutcome
        get() = when (val current: ArenaCloseState = arenaCloseState.get()) {
            is ArenaCloseState.Closed -> current.outcome
            ArenaCloseState.Open, ArenaCloseState.Closing -> SeccompCleanupOutcome.Complete
        }

    val cleanupOutcome: SeccompCleanupOutcome
        get() =
            profilerCleanupOutcome(
                listOf(socketCleanupOutcome, arenaCleanupOutcome, threadCleanupOutcome),
                retryableOwnership(),
            )

    private val runtimeRef = AtomicReference(ListenerRuntimeState())
    private val workerThread: Thread? get() = runtimeRef.get().worker
    private val collectorThread: Thread? get() = runtimeRef.get().collector
    private val collectionOutcome: CollectionOutcome get() = runtimeRef.get().collectionOutcome
    private val threadCleanupOutcome: SeccompCleanupOutcome get() = runtimeRef.get().threadCleanupOutcome

    /** Closes the socket descriptor at most once via [socketCloseLock] to prevent native double-close. */
    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Persist pre-dispatch native dependency failures for the session owner.
    private fun closeSocketOnce() {
        synchronized(socketCloseLock) {
            if (socketCloseState is SocketCloseState.Closed) return
            try {
                val result = native.fileSystem.close(socketFd)
                // A returned native error may already have released the integer. Never retry it.
                val outcome = when (result) {
                    is LinuxNative.SyscallResult.Success -> SeccompCleanupOutcome.Complete
                    is LinuxNative.SyscallResult.Error -> SeccompCleanupOutcome.Incomplete(
                        listOf(IllegalStateException("close(fd=${socketFd.value}) failed: errno=${result.errno}")),
                        emptyList(),
                    )
                }
                socketCloseState = SocketCloseState.Closed(outcome)
            } catch (failure: Exception) {
                recordCloseFailure(failure)
            } catch (failure: Error) {
                recordCloseFailure(IllegalStateException("Profiler listener socket cleanup aborted", failure))
                throw failure
            }
        }
    }

    private fun recordCloseFailure(failure: Exception) {
        // Native engines retire the generation before dispatch. An exception alone cannot
        // prove retryability, and a retired token must never be adopted or closed again.
        val live = socketFd.isLiveForIo()
        val retryable = if (live) listOf(socketFd) else emptyList()
        val outcome = SeccompCleanupOutcome.Incomplete(listOf(failure), retryable)
        socketCloseState = if (live) SocketCloseState.FailedRetryable(outcome) else SocketCloseState.Closed(outcome)
    }

    fun retryableOwnership(): List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>> =
        synchronized(socketCloseLock) {
            if (socketCloseState is SocketCloseState.Closed || !socketFd.isLiveForIo()) emptyList() else listOf(socketFd)
        }

    internal val eventQueue = TraceEventQueue()

    internal val workerTerminatedLatch = CountDownLatch(1)
    internal val collectorTerminatedLatch = CountDownLatch(1)

    internal val onEventCollected: ((TraceEvent) -> Unit)? get() = runtimeRef.get().onEventCollected

    internal fun registerEventCallbackForTest(callback: ((TraceEvent) -> Unit)?) {
        runtimeRef.updateAndGet { it.copy(onEventCollected = callback) }
    }

    val state: TraceListenerState get() = runtimeRef.get().state
    val drainComplete: Boolean get() = runtimeRef.get().drainComplete
    val droppedEvents: Int
        get() = (runtimeRef.get().droppedEvents.toLong() + eventQueue.droppedCount).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    internal val ackWriteFailure: TraceCommandWriteResult? get() = runtimeRef.get().ackWriteFailure

    companion object {
        private const val JOIN_TIMEOUT_MS = 5000L
        private const val INTERRUPT_JOIN_TIMEOUT_MS = 500L
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Persist arena close errors independently of thread termination and socket cleanup.
    @Suppress("TooGenericExceptionCaught")
    private fun closeArenaOnce(arena: NativeArena): Throwable? {
        if (!arenaCloseState.compareAndSet(ArenaCloseState.Open, ArenaCloseState.Closing)) return null
        return try {
            startupHooks.closeArena(arena)
            arenaCloseState.set(ArenaCloseState.Closed(SeccompCleanupOutcome.Complete))
            null
        } catch (failure: Exception) {
            arenaCloseState.set(ArenaCloseState.Closed(SeccompCleanupOutcome.Incomplete(listOf(failure), emptyList())))
            failure
        } catch (failure: Error) {
            arenaCloseState.set(
                ArenaCloseState.Closed(
                    SeccompCleanupOutcome.Incomplete(
                        listOf(IllegalStateException("Profiler listener arena cleanup aborted", failure)),
                        emptyList(),
                    ),
                ),
            )
            throw failure
        }
    }

    /**
     * Starts the background listener and collector threads transactionally.
     */
    fun start(reportStartup: ListenerStartupReporter) {
        check(drainLifecycle == DrainLifecycle.RUNNING) { "Listener is already closed" }

        val coordinator = StartupCoordinator(reportStartup)
        val arenaRef = AtomicReference<NativeArena?>()
        var readerStarted = false
        ResourceRetirement.runWithFailureRollback(
            action = {
                val allocatedArena = startupHooks.openArena().also { arenaRef.set(it) }
                val inputStream = startupHooks.createInputStream(socketFd, allocatedArena, native.memory)

                val startedWorker =
                    startupHooks.startThread("trace-listener-${socketFd.value}") {
                        runReaderWorker(inputStream, allocatedArena, coordinator::report)
                    }
                runtimeRef.updateAndGet { it.copy(worker = startedWorker) }
                readerStarted = true

                val startedCollector =
                    startupHooks.startThread("trace-collector-${socketFd.value}") {
                        runCollectorWorker()
                    }
                runtimeRef.updateAndGet { it.copy(collector = startedCollector) }
                if (coordinator.markSettled()) {
                    reportStartup(SeccompListenerStartup.Ready)
                }
            },
            rollback = { startupFailure ->
                coordinator.markFailed()
                attempt { coordinator.report(SeccompListenerStartup.Failed(startupFailure)) }
                val allocatedArena = arenaRef.get()
                if (readerStarted) {
                    attempt { closeWithResult() }
                    if (workerThread?.isAlive != true) {
                        closeArenaIfPresent(allocatedArena)
                    }
                } else {
                    eventQueue.close()
                    closeArenaIfPresent(allocatedArena)
                    val _ = compareAndSetDrain(DrainLifecycle.RUNNING, DrainLifecycle.CLOSED_IMMEDIATE)
                    attempt { closeSocketOnce() }
                }
            },
        )
    }

    private class StartupCoordinator(
        private val reportStartup: ListenerStartupReporter,
    ) {
        private val flags = AtomicInteger(0)

        fun report(status: SeccompListenerStartup) {
            val emit =
                when (status) {
                    is SeccompListenerStartup.Ready -> updateFlagsForReady()
                    is SeccompListenerStartup.Failed -> updateFlagsForFailure()
                }
            if (emit) reportStartup(status)
        }

        private fun updateFlagsForReady(): Boolean {
            while (true) {
                val cur = flags.get()
                if (cur and (FLAG_READY_PENDING or FLAG_FAILED or FLAG_REPORTED) != 0) return false
                val next = if (cur and FLAG_SETTLED != 0) cur or FLAG_REPORTED else cur or FLAG_READY_PENDING
                if (flags.compareAndSet(cur, next)) return next and FLAG_REPORTED != 0
            }
        }

        private fun updateFlagsForFailure(): Boolean {
            while (true) {
                val cur = flags.get()
                if (cur and FLAG_REPORTED != 0) return false
                if (flags.compareAndSet(cur, cur or FLAG_REPORTED)) return true
            }
        }

        fun markSettled(): Boolean {
            while (true) {
                val cur = flags.get()
                if (cur and (FLAG_SETTLED or FLAG_FAILED or FLAG_REPORTED) != 0) return false
                val next = if (cur and FLAG_READY_PENDING != 0) cur or FLAG_REPORTED else cur or FLAG_SETTLED
                if (flags.compareAndSet(cur, next)) return next and FLAG_REPORTED != 0
            }
        }

        fun markFailed() {
            while (true) {
                val cur = flags.get()
                if (cur and FLAG_REPORTED != 0) return
                if (flags.compareAndSet(cur, cur or FLAG_FAILED)) return
            }
        }

        private companion object {
            const val FLAG_SETTLED = 1
            const val FLAG_READY_PENDING = 2
            const val FLAG_REPORTED = 4
            const val FLAG_FAILED = 8
        }
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Preserve worker/cleanup fatal errors after independent arena close and latch countdown.
    @Suppress("TooGenericExceptionCaught")
    private fun runReaderWorker(
        inputStream: InputStream,
        allocatedArena: NativeArena,
        reportOnce: ListenerStartupReporter,
    ) {
        var primaryFailure: Throwable? = null
        try {
            runListenerLoop(inputStream, reportOnce)
        } catch (expectedWorkerFailure: Exception) {
            logger.log(
                java.util.logging.Level.SEVERE,
                "ProfilerTraceListener worker thread crashed",
                expectedWorkerFailure,
            )
        } catch (fatalWorkerFailure: Error) {
            primaryFailure = fatalWorkerFailure
            throw fatalWorkerFailure
        } finally {
            val fatalCleanup = cleanupReaderResources(allocatedArena)
            workerTerminatedLatch.countDown()
            if (primaryFailure == null) {
                primaryFailure = fatalCleanup
            } else if (fatalCleanup != null && fatalCleanup !== primaryFailure) {
                primaryFailure.addSuppressed(fatalCleanup)
            }
        }
        primaryFailure?.let { throw it }
    }

    private fun ResourceRetirement.closeArenaIfPresent(arena: NativeArena?) {
        if (arena != null) {
            attempt { closeArenaOnce(arena)?.let(::record) }
        }
    }

    private fun cleanupReaderResources(allocatedArena: NativeArena): Throwable? {
        val retirement = ResourceRetirement()
        if (compareAndSetDrain(DrainLifecycle.RUNNING, DrainLifecycle.CLOSED_IMMEDIATE)) {
            retirement.attempt { closeSocketOnce() }
        }
        retirement.closeArenaIfPresent(allocatedArena)
        return retirement.finishFailure()
    }

    // SUPPRESSION-RATIONALE: [collector-boundary] Record FAILED outcome and release latch if the background collector thread crashes.
    @Suppress("TooGenericExceptionCaught")
    private fun runCollectorWorker() {
        try {
            while (true) {
                val event = eventQueue.takeOrNull() ?: break
                val jvmFrames = event.jvmStackTrace
                if (evidence != null) {
                    evidence.record(event, jvmFrames)
                } else {
                    accumulatedLogs.add(event)
                    if (jvmFrames != null && stackTracesMap != null) {
                        stackTracesMap
                            .computeIfAbsent(event) {
                                CopyOnWriteArrayList<Array<StackTraceElement>>()
                            }.add(jvmFrames)
                    }
                }
                onEventCollected?.invoke(event)
            }
            runtimeRef.updateAndGet { it.copy(collectionOutcome = CollectionOutcome.DRAINED) }
        } catch (expectedCollectorFailure: Exception) {
            runtimeRef.updateAndGet { it.copy(collectionOutcome = CollectionOutcome.FAILED) }
            logger.log(
                java.util.logging.Level.SEVERE,
                "ProfilerTraceListener collector thread crashed",
                expectedCollectorFailure,
            )
        } finally {
            runtimeRef.updateAndGet {
                if (it.collectionOutcome == CollectionOutcome.COLLECTING) it.copy(collectionOutcome = CollectionOutcome.FAILED) else it
            }
            collectorTerminatedLatch.countDown()
        }
    }

    /**
     * Shuts down the listener using the graceful drain protocol:
     * 1. Sends PASS_THROUGH_COMMAND_BYTE to the daemon so it finishes writing any in-flight events.
     * 2. Waits for the listener thread to drain all remaining events until it sees EOF from the daemon.
     * 3. Only then closes the underlying socket FD.
     *
     * This prevents the race condition where the JVM closes the socket FD while the daemon is
     * still writing the last event (sendTraceEvent → write → EPIPE → event lost).
     */
    override fun retire() {
        closeWithResult().throwIfIncomplete("Profiler trace listener cleanup failed")
    }

    /** Transitions the listener into graceful drain and sends [PASS_THROUGH_COMMAND_BYTE] once. */
    @IgnorableReturnValue
    internal fun requestPassThrough(): Boolean {
        val transitioned = compareAndSetDrain(DrainLifecycle.RUNNING, DrainLifecycle.CLOSING_GRACEFUL)
        if (transitioned) {
            // Ask the daemon to finish the active event. Once its ACK arrives, the daemon
            // continues the syscall, sends the terminal record, and closes this session's socket.
            logCommandWrite(logger, sendCommand(PASS_THROUGH_COMMAND_BYTE))
        }
        return transitioned
    }

    /** Joins reader and collector threads without closing the socket FD; wakes blocked reads via shutdown(SHUT_RDWR) on timeout. */
    internal fun joinThreadsForDrain() {
        if (workerThread == null && collectorThread == null) return
        var workerJoined = false
        var collectorJoined = false
        workerThread?.let {
            workerJoined = joinThreadForDrain(it, "listener", INTERRUPT_JOIN_TIMEOUT_MS, wakeSocket = true)
        }
        collectorThread?.let {
            collectorJoined = joinThreadForDrain(it, "collector", postInterruptJoinMs = null, wakeSocket = false)
        }
        val complete = workerJoined &&
            collectorJoined &&
            collectionOutcome == CollectionOutcome.DRAINED &&
            droppedEvents == 0 &&
            state is TraceListenerState.Drained
        runtimeRef.updateAndGet {
            it.copy(
                drainComplete = complete,
                droppedEvents = if (!collectorJoined) it.droppedEvents + 1 else it.droppedEvents,
            )
        }
    }

    /** Closes the listener socket once and retains any still-alive thread owners. */
    @IgnorableReturnValue
    internal fun finishClose(): SeccompCleanupOutcome {
        try {
            return cleanupOutcome
        } finally {
            closeSocketOnce()
            retainUnfinishedThreads()
        }
    }

    @IgnorableReturnValue
    fun closeWithResult(): SeccompCleanupOutcome {
        val requestDrain = requestPassThrough()
        if (!requestDrain && workerThread == null && collectorThread == null) {
            closeSocketOnce()
            return cleanupOutcome
        }

        logger.fine("Closing ProfilerTraceListener for fd=${socketFd.value}")

        try {
            joinThreadsForDrain()
        } finally {
            // Step 3: Retire the descriptor once and retain unfinished thread owners.
            closeSocketOnce()
            retainUnfinishedThreads()
        }
        return cleanupOutcome
    }

    private fun retainUnfinishedThreads() {
        val current = runtimeRef.get()
        val liveWorker = current.worker?.takeIf { it.isAlive }
        val liveCollector = current.collector?.takeIf { it.isAlive }
        val outcome = if (liveWorker != null || liveCollector != null) {
            SeccompCleanupOutcome.Incomplete(listOf(IllegalStateException("Profiler reader or collector is still physically alive")), emptyList())
        } else {
            SeccompCleanupOutcome.Complete
        }
        runtimeRef.updateAndGet {
            it.copy(
                worker = it.worker?.takeIf { thread -> thread.isAlive },
                collector = it.collector?.takeIf { thread -> thread.isAlive },
                threadCleanupOutcome = outcome,
            )
        }
    }

    /**
     * Instructs the daemon to enter Pass-Through mode. The daemon will stop sending
     * events to this socket and simply loop executing `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
     * for all notifications until the tracee process fully exits.
     * The daemon will close its end of the socket, which sends EOF to our listener thread.
     */
    fun passThrough() = retire()

    private fun joinThreadForDrain(
        thread: Thread,
        label: String,
        postInterruptJoinMs: Long?,
        wakeSocket: Boolean,
    ): Boolean =
        try {
            thread.join(JOIN_TIMEOUT_MS)
            if (thread.isAlive) {
                logger.warning("Trace $label thread for fd=${socketFd.value} did not terminate within $JOIN_TIMEOUT_MS ms")
                if (wakeSocket && socketFd.isLiveForIo()) {
                    val shutdownResult = native.networking.shutdown(socketFd, NativeConstants.SHUT_RDWR)
                    if (shutdownResult is LinuxNative.SyscallResult.Error) {
                        logger.fine("shutdown(SHUT_RDWR) on fd=${socketFd.value} failed: errno=${shutdownResult.errno}")
                    }
                }
                thread.interrupt()
                if (postInterruptJoinMs != null) {
                    thread.join(postInterruptJoinMs)
                }
                false
            } else {
                true
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }

    // SUPPRESSION-RATIONALE: [host-boundary] Report command write failures as TraceCommandWriteResult.Threw to callers.
    @Suppress("TooGenericExceptionCaught")
    private fun sendCommand(commandByte: Byte): TraceCommandWriteResult {
        try {
            val res = ProfilerNativeCommandWriter.writeByte(native.memory, socketFd, commandByte)
            return TraceCommandWriteResult.from(res)
        } catch (expectedCommandFailure: Exception) {
            return TraceCommandWriteResult.Threw(expectedCommandFailure)
        }
    }

    private fun runListenerLoop(
        inputStream: InputStream,
        reportStartup: ListenerStartupReporter,
    ) {
        try {
            // SUPPRESSION-RATIONALE: [ownership-transfer] Wraps the listener-owned socket InputStream; closed when the socket closes.
            @Suppress("MissingUseCall")
            val dis = openTraceStream(inputStream, reportStartup)
            while (true) {
                advanceListener(TraceListenerEvent.AwaitEvent)
                val decoded = readEventOrStop(dis) ?: break

                advanceListener(TraceListenerEvent.EventRead(decoded.event))
                processEvent(decoded.event, decoded.diagnosticRecord)
            }
        } catch (e: java.io.IOException) {
            logger.log(java.util.logging.Level.WARNING, "Trace listener error", e)
        } finally {
            runtimeRef.updateAndGet { it.copy(state = TraceListenerMachine.evaluate(it.state, TraceListenerEvent.SocketClosed)) }
            eventQueue.close()
        }
    }

    private fun openTraceStream(
        inputStream: InputStream,
        reportStartup: ListenerStartupReporter,
    ): DataInputStream {
        val stream = ResourceRetirement.runWithFailureRollback(
            action = {
                // SUPPRESSION-RATIONALE: [ownership-transfer] Returned to runListenerLoop; underlying socket stream is owned by the listener lifecycle.
                @Suppress("MissingUseCall")
                DataInputStream(BufferedInputStream(inputStream)).also {
                    val ack = it.readByte()
                    if (ack != PROTOCOL_ACK_BYTE) {
                        advanceListener(TraceListenerEvent.HandshakeRejected)
                        throw TraceListenerProtocolException("Invalid handshake ACK from daemon: $ack")
                    }
                    advanceListener(TraceListenerEvent.HandshakeReceived)
                }
            },
            rollback = { failure -> reportStartup(SeccompListenerStartup.Failed(failure)) },
        )
        reportStartup(SeccompListenerStartup.Ready)
        return stream
    }

    private fun readEventOrStop(dis: DataInputStream): DecodedTraceEvent? =
        try {
            readNextEvent(dis)
        } catch (_: java.io.EOFException) {
            null
        } catch (expectedCloseIoFailure: java.io.IOException) {
            if (drainLifecycle != DrainLifecycle.RUNNING && state !is TraceListenerState.ProtocolViolation) {
                logger.log(java.util.logging.Level.FINE, "Trace listener loop interrupted by close", expectedCloseIoFailure)
                null
            } else {
                throw expectedCloseIoFailure
            }
        }

    private fun readNextEvent(dis: DataInputStream): DecodedTraceEvent? {
        val tidValue = dis.readInt()
        if (tidValue == TraceStreamEndWire.MARKER) {
            readTerminal(dis)
            return null
        }
        advanceListener(TraceListenerEvent.HeaderRead(tidValue))
        val decoded = TraceEventDecoder.decodeBody(dis, tidValue)
        val eventResult = when (decoded) {
            is TraceEventDecodeResult.ProtocolViolation -> {
                // A complete TID header identifies an outstanding notification. Settle it before
                // rejecting the frame, just as processEvent settles accepted events in its finally.
                runtimeRef.updateAndGet { it.copy(droppedEvents = it.droppedEvents + 1) }
                sendAck()
                throw java.io.IOException(decoded.reason)
            }
            is TraceEventDecodeResult.Event -> decoded
        }
        val diagnosticRecord = BenchmarkRawSyscallDiagnostics.record(tidValue, eventResult.event.syscallName, eventResult.rawArguments)
        advanceListener(TraceListenerEvent.SyscallRead(tidValue, eventResult.syscallNameLength))
        advanceListener(TraceListenerEvent.ArgumentsRead(tidValue, eventResult.event.syscallName, eventResult.argumentCount))
        // NOTE: This protocol is strictly synchronous. The daemon suspends the tracee thread
        // in kernel space using seccomp and awaits an ACK from this listener thread. While the
        // tracee thread is suspended in the kernel, we can safely and reliably capture its JVM
        // stack trace (via captureStackTrace) without the thread moving past the active syscall frame.
        // Once the stack trace is captured, we send the ACK to unblock the tracee.
        return DecodedTraceEvent(eventResult.event, diagnosticRecord)
    }

    private fun readTerminal(dis: DataInputStream) {
        val reason = try {
            TraceStreamEndWire.read(dis)
        } catch (_: java.io.IOException) {
            advanceListener(TraceListenerEvent.ProtocolRejected("Truncated trace terminal record"))
            return
        } catch (_: IllegalArgumentException) {
            advanceListener(TraceListenerEvent.ProtocolRejected("Invalid trace terminal record"))
            return
        }
        advanceListener(TraceListenerEvent.DrainConfirmed(reason, drainLifecycle == DrainLifecycle.CLOSING_GRACEFUL))
    }

    private fun advanceListener(event: TraceListenerEvent) {
        val updated = runtimeRef.updateAndGet { current ->
            val next = TraceListenerMachine.evaluate(current.state, event)
            if (next is TraceListenerState.ProtocolViolation) {
                current.copy(state = next, droppedEvents = current.droppedEvents + 1, drainComplete = false)
            } else {
                current.copy(state = next)
            }
        }
        val next = updated.state
        if (next is TraceListenerState.ProtocolViolation) {
            throw TraceListenerProtocolException(next.reason)
        }
    }

    internal fun processEvent(
        event: TraceEvent,
        diagnosticRecord: BenchmarkRawSyscallDiagnostics.Record?,
    ) {
        ResourceRetirement.runWithCleanup(
            action = { processAndQueueEvent(event, diagnosticRecord) },
            cleanup = {
                attempt {
                    sendAck()
                    BenchmarkRawSyscallDiagnostics.activeCapture()?.listenerAcknowledged(diagnosticRecord)
                }
            },
        )
    }

    private fun processAndQueueEvent(
        event: TraceEvent,
        diagnosticRecord: BenchmarkRawSyscallDiagnostics.Record?,
    ) {
        val stackCaptureEnabled = if (evidence != null) evidence.captureStackTraces else stackTracesMap != null
        val dedupEnabled = BenchmarkRawSyscallDiagnostics.activeCapture() == null
        var stackCaptureNanos = 0L

        if (stackCaptureEnabled) {
            val stackStarted = System.nanoTime()
            event.jvmStackTrace = captureStackTrace(event)
            stackCaptureNanos = System.nanoTime() - stackStarted
            if (dedupEnabled && shouldDeduplicateTraceEvent(event, pathCache, maxDedupEntries, logger)) {
                return
            }
        } else if (dedupEnabled && shouldDeduplicateTraceEvent(event, pathCache, maxDedupEntries, logger)) {
            return
        }

        if (event is TraceEvent.Generic &&
            (event.syscallName.equals("CONNECT", ignoreCase = true) || event.syscallName.equals("BIND", ignoreCase = true)) &&
            event.connectResolution is ConnectResolution.Resolved
        ) {
            val protocolStarted = System.nanoTime()
            event.transportProtocol = TraceAttributionHelpers.inspectLocalConnectProtocol(native, event.args.getOrNull(0)?.toInt())
            stackCaptureNanos += System.nanoTime() - protocolStarted
        }
        val queueStarted = System.nanoTime()
        val _ = eventQueue.offer(event)
        BenchmarkRawSyscallDiagnostics.activeCapture()?.listenerProcessed(
            diagnosticRecord,
            stackCaptureNanos,
            System.nanoTime() - queueStarted,
        )
    }

    private fun sendAck() {
        val result = sendCommand(PROTOCOL_ACK_BYTE)
        val failure = when (result) {
            TraceCommandWriteResult.Written -> return
            is TraceCommandWriteResult.NativeFailure -> java.io.IOException("Profiler ACK failed: errno=${result.errno}")
            is TraceCommandWriteResult.ShortWrite -> java.io.IOException("Profiler ACK incomplete: bytes=${result.bytes}")
            is TraceCommandWriteResult.Threw -> java.io.IOException("Profiler ACK write threw", result.cause)
        }
        runtimeRef.updateAndGet { it.copy(ackWriteFailure = result, droppedEvents = it.droppedEvents + 1, drainComplete = false) }
        // The daemon is still waiting for this ACK. Closing immediately exposes failure even if
        // another complete frame is buffered locally; no subsequent frame may be processed.
        closeSocketOnce()
        val cleanup = cleanupOutcome
        if (cleanup is SeccompCleanupOutcome.Incomplete) cleanup.failures.forEach(failure::addSuppressed)
        throw failure
    }

    private fun captureStackTrace(event: TraceEvent): Array<StackTraceElement>? {
        val stackCaptureEnabled = if (evidence != null) evidence.captureStackTraces else stackTracesMap != null
        if (!stackCaptureEnabled || event.tid.value == 0) {
            return null
        }
        val tracked = threadFor(event.tid)
        if (tracked != null) {
            return tracked.stackTrace
        }
        val hostExe = io.mazewall.profiler.api.ProfilerAckPreload.hostExecutablePath
        val isExternalDescendant =
            event.openerExecutableInternal != null &&
                hostExe != null &&
                event.openerExecutableInternal != hostExe
        val fallback =
            if (isExternalDescendant) {
                null
            } else {
                arrayOf(StackTraceElement("<untracked_descendant_thread>", "run", null, -1))
            }
        return when (event) {
            is TraceEvent.Exec ->
                TraceAttributionHelpers.findProcessForkAndExecStack()
                    ?: arrayOf(StackTraceElement("<untracked_descendant_thread>", "run", null, -1))
            is TraceEvent.Generic,
            is TraceEvent.Open,
            is TraceEvent.Mmap,
            is TraceEvent.Socket,
            is TraceEvent.FsMutation,
            -> fallback
        }
    }
}

private fun logCommandWrite(
    logger: Logger,
    result: TraceCommandWriteResult,
) {
    when (result) {
        TraceCommandWriteResult.Written -> Unit
        is TraceCommandWriteResult.NativeFailure -> logger.fine("Failed to send pass-through command: errno=${result.errno}")
        is TraceCommandWriteResult.ShortWrite -> logger.fine("Failed to send pass-through command: bytes=${result.bytes}")
        is TraceCommandWriteResult.Threw -> logger.fine("Failed to send pass-through command: ${result.cause.javaClass.simpleName}")
    }
}

private data class DecodedTraceEvent(
    val event: TraceEvent,
    val diagnosticRecord: BenchmarkRawSyscallDiagnostics.Record?,
)

internal sealed interface TraceCommandWriteResult {
    data object Written : TraceCommandWriteResult

    data class NativeFailure(
        val errno: Int,
    ) : TraceCommandWriteResult

    data class Threw(
        val cause: Exception,
    ) : TraceCommandWriteResult

    data class ShortWrite(
        val bytes: Long,
    ) : TraceCommandWriteResult

    companion object {
        fun from(result: LinuxNative.SyscallResult<Long, *>): TraceCommandWriteResult =
            when (result) {
                is LinuxNative.SyscallResult.Success -> if (result.value == 1L) Written else ShortWrite(result.value)
                is LinuxNative.SyscallResult.Error -> NativeFailure(result.errno)
            }
    }
}
