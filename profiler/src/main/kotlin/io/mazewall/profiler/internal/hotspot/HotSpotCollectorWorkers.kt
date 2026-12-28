@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.process.ProcessLauncher
import java.util.EnumSet
import java.util.concurrent.CopyOnWriteArrayList

private const val POLL_MILLIS = 5L

/** Retains every acquired process/thread/pipe until actual joins and checked stream retirement. */
internal class HotSpotCollectorWorkers(
    private val launcher: ProcessLauncher,
    private val limits: HotSpotReplayLimits,
    private val callbacks: HotSpotCollectorCallbacks,
    private val schema: ULong = 2uL,
) {
    private enum class PipeStream { INPUT, ERROR, OUTPUT }

    private sealed interface ProcessLifecycle {
        class NotLaunched(
            var abortWanted: Boolean = false,
        ) : ProcessLifecycle

        class Launched(
            val process: Process,
            var stopStarted: Boolean = false,
            var abortStarted: Boolean = false,
        ) : ProcessLifecycle
    }

    private val stateLock = Any()
    private var lifecycle: ProcessLifecycle = ProcessLifecycle.NotLaunched()
    private val closedStreams = EnumSet.noneOf(PipeStream::class.java)
    private var retirement: Thread? = null
    private var retirementStarting = false
    private var retired = false
    private val leases = CopyOnWriteArrayList<Thread>()

    val released: Boolean get() = synchronized(stateLock) { retired } && joined()

    fun launch(argv: List<String>) {
        worker("launch") {
            val acquired = launcher.startProcess(argv, redirectErrorStream = false)
            val shouldAbort =
                synchronized(stateLock) {
                    val abortWanted = (lifecycle as? ProcessLifecycle.NotLaunched)?.abortWanted == true
                    lifecycle = ProcessLifecycle.Launched(acquired)
                    abortWanted
                }
            worker("stdout") {
                val receipt = HotSpotWireReader(limits, schema).read(acquired.inputStream, callbacks::record)
                callbacks.wireReceipt(receipt)
                callbacks.event(HotSpotSessionEvent.StdoutEnded)
            }
            worker("stderr") {
                val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                var count = acquired.errorStream.read(buffer)
                while (count != -1) {
                    callbacks.diagnostics(buffer, count)
                    count = acquired.errorStream.read(buffer)
                }
                callbacks.event(HotSpotSessionEvent.StderrJoined)
            }
            worker("exit") { callbacks.event(HotSpotSessionEvent.ProcessExited(acquired.waitFor())) }
            if (shouldAbort) abort()
        }
        worker("timer") {
            while (callbacks.timerActive()) {
                callbacks.pulse()
                Thread.sleep(POLL_MILLIS)
            }
        }
    }

    fun requestStop() {
        val toStop =
            synchronized(stateLock) {
                val current = lifecycle
                check(current is ProcessLifecycle.Launched) { "Stop before child ownership" }
                if (current.stopStarted) {
                    null
                } else {
                    current.stopStarted = true
                    current.process
                }
            } ?: return
        worker("control") {
            toStop.outputStream.write("stop\n".toByteArray(Charsets.US_ASCII))
            toStop.outputStream.flush()
        }
    }

    fun abort() {
        val toAbort =
            synchronized(stateLock) {
                when (val current = lifecycle) {
                    is ProcessLifecycle.NotLaunched -> {
                        current.abortWanted = true
                        null
                    }
                    is ProcessLifecycle.Launched -> {
                        if (current.abortStarted) {
                            null
                        } else {
                            current.abortStarted = true
                            current.process
                        }
                    }
                }
            } ?: return
        worker("abort") { if (toAbort.isAlive) toAbort.destroyForcibly() }
    }

    fun tryRetire(retry: Boolean = false) {
        if (!joined()) return
        val target: Process?
        val canStart =
            synchronized(stateLock) {
                val previous = retirement
                if (retired || retirementStarting || (previous != null && (!retry || previous.isAlive))) {
                    target = null
                    false
                } else {
                    val acquired = (lifecycle as? ProcessLifecycle.Launched)?.process
                    if (acquired?.isAlive == true) {
                        target = null
                        false
                    } else {
                        target = acquired
                        retirementStarting = true
                        true
                    }
                }
            }
        if (!canStart) return
        try {
            val retireThread =
                worker("retire") {
                    if (target != null) {
                        closeOwned(PipeStream.INPUT) { target.inputStream.close() }
                        closeOwned(PipeStream.ERROR) { target.errorStream.close() }
                        closeOwned(PipeStream.OUTPUT) { target.outputStream.close() }
                    }
                    synchronized(stateLock) {
                        retired = target == null || closedStreams.size == PipeStream.entries.size
                    }
                }
            synchronized(stateLock) { retirement = retireThread }
        } finally {
            synchronized(stateLock) { retirementStarting = false }
        }
    }

    private fun closeOwned(
        stream: PipeStream,
        close: () -> Unit,
    ) {
        if (synchronized(stateLock) { stream in closedStreams }) return
        val streamRetirement = ResourceRetirement()
        streamRetirement.attempt {
            close()
            synchronized(stateLock) { closedStreams.add(stream) }
        }
        streamRetirement.finishFailure()?.let { failure ->
            callbacks.event(HotSpotSessionEvent.Failure(failure))
        }
    }

    private fun joined(): Boolean =
        leases.all { thread ->
        if (thread.state == Thread.State.NEW || thread.isAlive) {
            false
        } else {
            thread.join()
            true
        }
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Never hide worker failure or its live child/pipe leases, including fatal errors.
    @Suppress("TooGenericExceptionCaught")
    @IgnorableReturnValue
    private fun worker(
        role: String,
        action: () -> Unit,
    ): Thread {
        val thread = Thread.ofPlatform().daemon(true).name("mazewall-hotspot-$role").unstarted {
            try {
                action()
            } catch (failure: Error) {
                callbacks.event(HotSpotSessionEvent.Failure(failure))
                throw failure
            } catch (failure: Exception) {
                callbacks.event(HotSpotSessionEvent.Failure(failure))
            }
        }
        thread.start()
        leases.add(thread)
        return thread
    }
}
