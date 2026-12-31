package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.subprocess.ChildStdio
import dev.mazewall.platform.subprocess.InheritedChildLaunchSpec
import dev.mazewall.platform.subprocess.InheritedFdChildProcess
import dev.mazewall.platform.subprocess.NativeChildHandle
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import java.io.EOFException
import java.io.IOException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Transport abstraction for one persistent remote-memory reader helper child. */
internal interface PreparationChild : Retireable {
    fun sendAndReceive(request: ProfilerPreparationProtocol.Request): SyscallEvent<SyscallEventState.Resolved>

    fun signalKill()

    fun awaitExit(timeoutMillis: Long): Int?

    fun isAlive(): Boolean
}

/**
 * Owns a bounded set of persistent reader processes. Only these children execute remote-memory reads.
 * Reactor cancellation kills a child's process without waiting; its worker reaps before replenishing.
 * An unconfirmed reap fails the pool closed: retained children never become replacement capacity.
 * Closing the pool outside the reactor waits boundedly and reports any incomplete cleanup.
 */
internal class ProfilerPreparationPool(
    private val parallelism: Int = 4,
    capacity: Int = 64,
    private val launch: () -> PreparationChild = ::launchPreparationChild,
) : ProfilerPreparation,
    Retireable {
    private val workers = ThreadPoolExecutor(
        parallelism,
        parallelism,
        0,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(capacity),
        { runnable -> Thread(runnable, "profiler-preparation").apply { isDaemon = true } },
    )
    private val children = ConcurrentHashMap.newKeySet<PreparationChild>()
    private val jobs = ConcurrentHashMap.newKeySet<Job>()
    private val localChild = ThreadLocal<PreparationChild>()
    private val cleanupFailures = ConcurrentLinkedQueue<Throwable>()
    private val poolFailure = AtomicReference<Throwable?>()
    private val sealedNoReplenish = AtomicBoolean(false)

    /** Marks the prewarmed pool closed to new child spawns (Option A daemon self-confinement). */
    fun sealNoReplenish() {
        sealedNoReplenish.set(true)
    }

    fun prewarm() {
        val barrier = CountDownLatch(parallelism)
        val completed = CountDownLatch(parallelism)
        val failures = ConcurrentLinkedQueue<Throwable>()
        val warmup = SeccompNotification(0L, 1, 0, Arch.current()[Syscall.GETPID], LongArray(WARMUP_ARG_COUNT))
        val request = ProfilerPreparationProtocol.Request(warmup, "GETPID")
        repeat(parallelism) {
            workers.execute {
                try {
                    prewarmWorker(barrier, request, failures)
                } finally {
                    completed.countDown()
                }
            }
        }
        val finished = completed.await(PREWARM_SECONDS, TimeUnit.SECONDS)
        if (!finished || failures.isNotEmpty()) {
            throw IOException(
                if (!finished) "Profiler preparation prewarm timed out" else "Profiler preparation prewarm failed",
                failures.peek(),
            )
        }
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Prewarm must reap failed worker children on all exception/error paths before propagating.
    @Suppress("TooGenericExceptionCaught")
    private fun prewarmWorker(
        barrier: CountDownLatch,
        request: ProfilerPreparationProtocol.Request,
        failures: ConcurrentLinkedQueue<Throwable>,
    ) {
        var child: PreparationChild? = null
        try {
            barrier.countDown()
            check(barrier.await(PREWARM_SECONDS, TimeUnit.SECONDS)) { "Profiler preparation prewarm barrier timed out" }
            val existingChild = localChild.get()
            child = existingChild ?: launch().also { launched ->
                children.add(launched)
                localChild.set(launched)
            }
            val _ = child.sendAndReceive(request)
        } catch (failure: Exception) {
            failures.add(failure)
            localChild.remove()
            child?.let { reap(it, failure) }
        } catch (failure: Error) {
            failures.add(failure)
            localChild.remove()
            child?.let { reap(it, failure) }
            throw failure
        }
    }

    override fun submit(
        notification: SeccompNotification,
        syscallName: String,
    ): ProfilerPreparationJob {
        val job = Job(ProfilerPreparationProtocol.Request(notification.copy(args = notification.args.copyOf()), syscallName))
        jobs.add(job)
        poolFailure.get()?.let {
            job.reject(it)
            return job
        }
        try {
            workers.execute(job)
        } catch (failure: RejectedExecutionException) {
            jobs.remove(job)
            job.result.completeExceptionally(failure)
        }
        return job
    }

    override fun retire() {
        val retirement = ResourceRetirement()
        retirement.attempt { workers.shutdown() }
        retirement.attempt { jobs.forEach(Job::retire) }
        retirement.attempt { children.forEach(PreparationChild::signalKill) }
        try {
            if (!workers.awaitTermination(CLOSE_SECONDS, TimeUnit.SECONDS)) {
                workers.shutdownNow()
                cleanupFailures.add(IOException("Profiler preparation workers did not terminate"))
            }
        } catch (failure: InterruptedException) {
            workers.shutdownNow()
            Thread.currentThread().interrupt()
            retirement.record(IOException("Interrupted closing profiler preparation pool", failure))
        } finally {
            for (child in ArrayList(children)) {
                retirement.attempt { reap(child) }
            }
        }
        if (cleanupFailures.isNotEmpty()) {
            var merged: Throwable? = null
            for (failure in cleanupFailures) {
                merged = CleanupFailures.merge(merged, failure)
            }
            val primary = merged
            if (primary is Error) {
                retirement.record(primary)
            } else {
                retirement.record(IOException("Profiler preparation cleanup failed").also { ex -> cleanupFailures.forEach(ex::addSuppressed) })
            }
        }
        retirement.finish()
    }

    private inner class Job(
        private val request: ProfilerPreparationProtocol.Request,
    ) : Runnable,
        ProfilerPreparationJob {
        override val result = CompletableFuture<SyscallEvent<SyscallEventState.Resolved>>()
        private val cancellation = CancellationException("Profiler preparation cancelled")
        private var active: PreparationChild? = null

        fun reject(failure: Throwable) {
            synchronized(this) {
                result.completeExceptionally(RejectedExecutionException("Profiler preparation pool has unreaped resources", failure))
                active?.signalKill()
            }
            workers.remove(this)
            jobs.remove(this)
        }

        override fun retire() {
            synchronized(this) {
                result.completeExceptionally(cancellation)
                active?.signalKill()
            }
            workers.remove(this)
            jobs.remove(this)
        }

        // SUPPRESSION-RATIONALE: [worker-boundary] Complete the request and retire the process on all failure paths; fatal identity is rethrown.
        @Suppress("TooGenericExceptionCaught")
        override fun run() {
            if (result.isDone) return
            poolFailure.get()?.let {
                reject(it)
                return
            }
            var child: PreparationChild? = null
            var primary: Throwable? = null
            try {
                val existingChild = localChild.get()
                child = existingChild ?: run {
                    if (sealedNoReplenish.get()) {
                        val exhausted = IOException("Profiler preparation pool exhausted after daemon seal; restart daemon")
                        failPool(exhausted)
                        throw exhausted
                    }
                    launch().also { launched ->
                        children.add(launched)
                        localChild.set(launched)
                    }
                }
                synchronized(this) {
                    if (result.isDone) {
                        child.signalKill()
                        return
                    }
                    active = child
                }
                val event = child.sendAndReceive(request)
                synchronized(this) {
                    active = null // Stale cancellation cannot kill the next job's process.
                    result.complete(event)
                }
            } catch (failure: Exception) {
                primary = failure
                if (!result.completeExceptionally(failure)) cancellation.addSuppressed(failure)
                child?.signalKill()
            } catch (failure: Error) {
                primary = failure
                if (!result.completeExceptionally(failure)) cancellation.addSuppressed(failure)
                child?.signalKill()
                throw failure
            } finally {
                synchronized(this) { active = null }
                if (result.isCancelled || result.isCompletedExceptionally) {
                    localChild.remove()
                    child?.let { reap(it, primary) }
                }
                jobs.remove(this)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Unconfirmed cleanup must revoke capacity even for unexpected process API failures.
    @Suppress("TooGenericExceptionCaught")
    private fun reap(
        child: PreparationChild,
        primary: Throwable? = null,
    ) {
        try {
            child.signalKill()
            if (child.awaitExit(CLOSE_SECONDS * MILLIS_PER_SECOND) == null) {
                failPool(IOException("Profiler preparation child did not terminate"))
                return
            }
            try {
                child.retire()
            } catch (failure: IOException) {
                if (primary != null) primary.addSuppressed(failure) else cleanupFailures.add(failure)
            }
            children.remove(child)
        } catch (failure: InterruptedException) {
            Thread.currentThread().interrupt()
            failPool(failure)
        } catch (failure: Exception) {
            failPool(failure)
        } catch (failure: Error) {
            failPool(failure)
            throw failure
        }
    }

    private fun failPool(failure: Throwable) {
        cleanupFailures.add(failure)
        if (poolFailure.compareAndSet(null, failure)) {
            workers.shutdown()
            jobs.forEach { it.reject(failure) }
        }
    }

    companion object {
        private const val CLOSE_SECONDS = 5L
        private const val MILLIS_PER_SECOND = 1000L
        private const val PREWARM_SECONDS = 15L
        private const val WARMUP_ARG_COUNT = 6
    }
}

internal class SeqpacketPreparationChild(
    private val engine: NativeEngine,
    private val handle: NativeChildHandle,
) : PreparationChild {
    override fun sendAndReceive(request: ProfilerPreparationProtocol.Request): SyscallEvent<SyscallEventState.Resolved> {
        val encoded = ProfilerPreparationProtocol.encodeRequest(request)
        SeqpacketSocket.writePacket(engine, handle.controlSocket, encoded)
        val response =
            SeqpacketSocket.recvPacket(
                engine = engine,
                socket = handle.controlSocket,
                maxPayloadBytes = ProfilerPreparationProtocol.MAX_RESPONSE_PACKET_BYTES,
                maxFds = 0,
                rejectAnyAncillary = true,
            ) ?: throw EOFException("Profiler preparation child closed FD 3 control socket")
        return ProfilerPreparationProtocol.decodeResponse(response.payload, request)
    }

    override fun signalKill() {
        handle.signalKill()
    }

    override fun awaitExit(timeoutMillis: Long): Int? = handle.awaitExit(timeoutMillis)

    override fun isAlive(): Boolean = handle.isAlive()

    override fun retire() {
        handle.closeAllStreams()
    }
}

internal fun launchPreparationChild(
    classpath: String? = null,
    extraJvmArgs: List<String> = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS + "-Xint",
): PreparationChild {
    val engine = LinuxNative.snapshot()
    val command =
        JvmChildProcess.commandLine(
            JvmChildSpec(
                ProfilerPreparationMain::class.java.name,
                mainArgs = listOf(ProfilerPreparationMain.FD3_SEQPACKET_ARG),
                classpath = classpath,
                javaAgents = JavaAgentSelection.None,
                extraJvmArgs = extraJvmArgs,
            ),
        )
    val handle =
        InheritedFdChildProcess.spawnSeqpacket(
            engine = engine,
            poller = SubprocessEpollPoller.shared(),
            spec =
                InheritedChildLaunchSpec(
                    executablePath = command[0],
                    argv = command,
                    stderr = ChildStdio.DevNull,
                ),
        )
    return SeqpacketPreparationChild(engine, handle)
}
