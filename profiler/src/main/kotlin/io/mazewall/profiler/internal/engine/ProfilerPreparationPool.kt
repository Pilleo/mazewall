package io.mazewall.profiler.internal.engine

import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.PathResolutionCause
import io.mazewall.profiler.api.PathResolutionFailure
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.SyscallEventState
import io.mazewall.profiler.api.combinePathResolution
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Owns a bounded set of persistent reader processes. Only these children execute remote-memory reads.
 * Reactor cancellation kills a child's process without waiting; its worker reaps before replenishing.
 * An unconfirmed reap fails the pool closed: retained children never become replacement capacity.
 * Closing the pool outside the reactor waits boundedly and reports any incomplete cleanup.
 */
internal class ProfilerPreparationPool(
    private val parallelism: Int = 4,
    capacity: Int = 64,
    private val launch: () -> Process = ::launchPreparationChild,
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
    private val children = ConcurrentHashMap.newKeySet<Process>()
    private val jobs = ConcurrentHashMap.newKeySet<Job>()
    private val localChild = ThreadLocal<Child>()
    private val cleanupFailures = java.util.concurrent.ConcurrentLinkedQueue<Throwable>()
    private val poolFailure = java.util.concurrent.atomic
        .AtomicReference<Throwable?>()
    private val sealedNoReplenish =
        java.util.concurrent.atomic
            .AtomicBoolean(false)

    /** Marks the prewarmed pool closed to new child spawns (Option A daemon self-confinement). */
    fun sealNoReplenish() {
        sealedNoReplenish.set(true)
    }

    fun prewarm() {
        val barrier = CountDownLatch(parallelism)
        val completed = CountDownLatch(parallelism)
        val failures = ConcurrentLinkedQueue<Throwable>()
        val warmup = SeccompNotification(0L, 1, 0, Arch.current().getpid, LongArray(WARMUP_ARG_COUNT))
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
        var child: Child? = null
        try {
            barrier.countDown()
            check(barrier.await(PREWARM_SECONDS, TimeUnit.SECONDS)) { "Profiler preparation prewarm barrier timed out" }
            val existingChild = localChild.get()
            child = existingChild ?: run {
                val launched = launch().also(children::add)
                io.mazewall.platform.fd.ResourceRetirement
                    .runWithRollback(
                        action = { Child(launched).also(localChild::set) },
                        rollback = { reap(launched) },
                    )
            }
            ProfilerPreparationProtocol.writeRequest(child.output, request)
            val _ = ProfilerPreparationProtocol.readResponse(child.input, request)
        } catch (failure: Exception) {
            failures.add(failure)
            localChild.remove()
            child?.process?.let { reap(it, failure) }
        } catch (failure: Error) {
            failures.add(failure)
            localChild.remove()
            child?.process?.let { reap(it, failure) }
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
        val retirement = io.mazewall.platform.fd
            .ResourceRetirement()
        retirement.attempt { workers.shutdown() }
        retirement.attempt { jobs.forEach(Job::retire) }
        retirement.attempt { children.forEach { it.toHandle().destroyForcibly() } }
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
                merged = io.mazewall.platform.fd.CleanupFailures
                    .merge(merged, failure)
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
        private val cancellation = java.util.concurrent.CancellationException("Profiler preparation cancelled")
        private var active: Child? = null

        fun reject(failure: Throwable) {
            synchronized(this) {
                result.completeExceptionally(RejectedExecutionException("Profiler preparation pool has unreaped resources", failure))
                active?.process?.toHandle()?.destroyForcibly()
            }
            workers.remove(this)
            jobs.remove(this)
        }

        override fun retire() {
            synchronized(this) {
                result.completeExceptionally(cancellation)
                // Process.destroyForcibly also closes pipe streams and can wait for a concurrent read.
                // ProcessHandle only signals: the reactor must never join a blocked reader here.
                active?.process?.toHandle()?.destroyForcibly()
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
            var child: Child? = null
            var primary: Throwable? = null
            try {
                val existingChild = localChild.get()
                child = existingChild ?: run {
                    if (sealedNoReplenish.get()) {
                        val exhausted = IOException("Profiler preparation pool exhausted after daemon seal; restart daemon")
                        failPool(exhausted)
                        throw exhausted
                    }
                    val launched = launch().also(children::add)
                    io.mazewall.platform.fd.ResourceRetirement
                        .runWithRollback(
                            action = { Child(launched).also(localChild::set) },
                            rollback = { reap(launched) },
                        )
                }
                synchronized(this) {
                    if (result.isDone) {
                        child.process.toHandle().destroyForcibly()
                        return
                    }
                    active = child
                }
                ProfilerPreparationProtocol.writeRequest(child.output, request)
                val event = ProfilerPreparationProtocol.readResponse(child.input, request)
                synchronized(this) {
                    active = null // Stale cancellation cannot kill the next job's process.
                    result.complete(event)
                }
            } catch (failure: Exception) {
                primary = failure
                if (!result.completeExceptionally(failure)) cancellation.addSuppressed(failure)
                child?.process?.toHandle()?.destroyForcibly()
            } catch (failure: Error) {
                primary = failure
                if (!result.completeExceptionally(failure)) cancellation.addSuppressed(failure)
                child?.process?.toHandle()?.destroyForcibly()
                throw failure
            } finally {
                synchronized(this) { active = null }
                if (result.isCancelled || result.isCompletedExceptionally) {
                    localChild.remove()
                    child?.process?.let { reap(it, primary) }
                }
                jobs.remove(this)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Unconfirmed cleanup must revoke capacity even for unexpected process API failures.
    @Suppress("TooGenericExceptionCaught")
    private fun reap(
        process: Process,
        primary: Throwable? = null,
    ) {
        try {
            process.toHandle().destroyForcibly()
            if (!process.waitFor(CLOSE_SECONDS, TimeUnit.SECONDS)) {
                failPool(IOException("Profiler preparation child did not terminate"))
                return
            }
            for (stream in listOf(process.inputStream, process.outputStream, process.errorStream)) {
                try {
                    stream.close()
                } catch (failure: IOException) {
                    // Cancellation may leave buffered request bytes: preserve its failed flush on
                    // the original I/O failure, not as a claim that a reaped child is still alive.
                    if (primary != null) primary.addSuppressed(failure) else cleanupFailures.add(failure)
                }
            }
            children.remove(process)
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

    private class Child(
        val process: Process,
    ) {
        val input = DataInputStream(process.inputStream)
        val output = DataOutputStream(process.outputStream)
    }

    companion object {
        private const val CLOSE_SECONDS = 5L
        private const val PREWARM_SECONDS = 15L
        private const val WARMUP_ARG_COUNT = 6
    }
}

private fun launchPreparationChild(): Process {
    val command =
        JvmChildProcess.commandLine(
            JvmChildSpec(
                ProfilerPreparationMain::class.java.name,
                javaAgents = JavaAgentSelection.None,
                extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS + "-Xint",
            ),
        )
    return ProcessBuilder(command)
        .apply {
        JvmChildProcess.stripInheritedJvmOptions(environment())
        redirectError(ProcessBuilder.Redirect.DISCARD)
    }.start()
}
