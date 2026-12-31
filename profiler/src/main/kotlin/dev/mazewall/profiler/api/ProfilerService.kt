package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.diagnostics.validateNotVirtual
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.platform.syscall.SyscallGroups
import dev.mazewall.profiler.ffi.ProfilerNativeCommandWriter
import dev.mazewall.profiler.internal.TraceListenerMachine
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Explicitly bounded worker execution and post-closure grace periods. */
internal data class ProfilerExecutionLimits(
    val workerTimeoutMillis: Long = DEFAULT_WORKER_TIMEOUT_MILLIS,
    val workerGraceMillis: Long = DEFAULT_WORKER_GRACE_MILLIS,
) {
    init {
        require(workerTimeoutMillis > 0) { "workerTimeoutMillis must be positive" }
        require(workerGraceMillis > 0) { "workerGraceMillis must be positive" }
    }

    internal companion object {
        const val DEFAULT_WORKER_TIMEOUT_MILLIS = 60_000L
        const val DEFAULT_WORKER_GRACE_MILLIS = 5_000L
        val DEFAULT = ProfilerExecutionLimits()
    }
}

/** Owns the dependencies and active sessions of one independently usable profiler runtime. */
internal class ProfilerService(
    private val runtime: ProfilerRuntime,
) {
    private val sessions = ConcurrentHashMap.newKeySet<ProfilerSession>()

    internal fun activeSessions(): Set<ProfilerSession> = LinkedHashSet(sessions)

    private val survivingWorkers = ConcurrentHashMap.newKeySet<Thread>()
    private val cleanupLock = Any()

    internal fun survivingWorkers(): Set<Thread> {
        survivingWorkers.removeIf { !it.isAlive }
        return LinkedHashSet(survivingWorkers)
    }

    fun openSession(
        policy: PolicyDefinition<*> = defaultProfilingFloor(),
        processWide: Boolean = false,
        captureStackTraces: Boolean = true,
    ): ProfilerSession {
        validateStackCaptureRuntimeBoundary(
            captureStackTraces = captureStackTraces,
            jvmInputArguments = runtime.jvmInputArguments(),
            bypassRoots = runtime.loaderBypassRoots(),
        )
        ProfilerNativeCommandWriter.preload()
        TraceListenerMachine.preload()
        ProfilerAckPreload.ensureLoaded()
        val context = runtime.daemonManager().getOrSpawnSharedDaemon()
        val lease = context.lifetime.acquire()
        return ResourceRetirement.runWithRollback(
            {
                ProfilerSession(runtime, context, policy, processWide, captureStackTraces) { session ->
                    if (session.cleanupOutcome == SeccompCleanupOutcome.Complete) {
                        sessions.remove(session)
                        lease.close()
                    }
                }.also(sessions::add)
            },
            lease::close,
        )
    }

    fun <T> profile(
        processWide: Boolean = false,
        captureStackTraces: Boolean = true,
        block: () -> T,
    ): ProfilingResult<T> = profile(processWide, captureStackTraces, ProfilerExecutionLimits.DEFAULT, block)

    // SUPPRESSION-RATIONALE: [worker-boundary] Transfer every workload failure and cleanly retire interrupted workers.
    @Suppress("TooGenericExceptionCaught")
    fun <T> profile(
        processWide: Boolean = false,
        captureStackTraces: Boolean = true,
        limits: ProfilerExecutionLimits,
        block: () -> T,
    ): ProfilingResult<T> {
        validateNotVirtual()
        val session = openSession(processWide = processWide, captureStackTraces = captureStackTraces)
        val result = AtomicReference<T>()
        val failure = AtomicReference<Throwable>()
        val worker = startWorkerThread(session, result, failure, block)
        try {
            worker.join(limits.workerTimeoutMillis)
        } catch (interrupted: InterruptedException) {
            retireWorker(
                worker = worker,
                session = session,
                failure = failure,
                limits = limits,
                primaryFailure = interrupted,
                restoreCallerInterrupt = true,
            )
        } catch (waitError: Error) {
            retireWorker(
                worker = worker,
                session = session,
                failure = failure,
                limits = limits,
                primaryFailure = waitError,
                restoreCallerInterrupt = false,
            )
        }
        if (worker.isAlive) {
            retireWorker(
                worker = worker,
                session = session,
                failure = failure,
                limits = limits,
                primaryFailure =
                    IllegalStateException(
                        "Profiler worker '${worker.name}' did not terminate within ${limits.workerTimeoutMillis}ms",
                    ),
                restoreCallerInterrupt = false,
            )
        }
        failure.get()?.let { workerFailure ->
            throw retireSessionQuietly(session, workerFailure)
        }
        session.retire()
        return session.result(result.get())
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Transfer every workload failure and cleanly retire interrupted workers.
    @Suppress("TooGenericExceptionCaught")
    private fun <T> startWorkerThread(
        session: ProfilerSession,
        result: AtomicReference<T>,
        failure: AtomicReference<Throwable>,
        block: () -> T,
    ): Thread =
        try {
            Thread {
                try {
                    session.installOnCurrentThread()
                    result.set(block())
                } catch (workerFailure: Exception) {
                    failure.set(workerFailure)
                } catch (workerFailure: Error) {
                    failure.set(workerFailure)
                    throw workerFailure
                } finally {
                    survivingWorkers.remove(Thread.currentThread())
                }
            }.apply {
                name = "mazewall-profiler-worker"
                start()
            }
        } catch (startupFailure: Throwable) {
            throw retireSessionQuietly(session, startupFailure)
        }

    private fun retireSessionQuietly(
        session: ProfilerSession,
        primaryFailure: Throwable,
        incompleteMessage: String = "Profiler session cleanup was incomplete",
    ): Throwable {
        val cleanup = ResourceRetirement()
        var outcome = session.cleanupOutcome
        cleanup.attempt { outcome = session.closeWithResult() }
        var merged = primaryFailure
        cleanup.finishFailure()?.let { cleanupFailure ->
            merged = dev.mazewall.platform.fd.CleanupFailures
                .merge(merged, cleanupFailure)
        }
        val settledOutcome = outcome
        if (settledOutcome is SeccompCleanupOutcome.Incomplete) {
            if (settledOutcome.failures.isEmpty()) {
                merged.addSuppressed(IllegalStateException(incompleteMessage))
            } else {
                settledOutcome.failures.forEach { cleanupFailure ->
                    merged = dev.mazewall.platform.fd.CleanupFailures
                        .merge(merged, cleanupFailure)
                }
            }
        }
        return merged
    }

    private fun retireWorker(
        worker: Thread,
        session: ProfilerSession,
        failure: AtomicReference<Throwable>,
        limits: ProfilerExecutionLimits,
        primaryFailure: Throwable,
        restoreCallerInterrupt: Boolean,
    ): Nothing {
        val mergedPrimary =
            retireSessionQuietly(
                session = session,
                primaryFailure = primaryFailure,
                incompleteMessage = "Profiler session cleanup was incomplete during worker retirement",
            )
        worker.interrupt()
        val interruptedDuringGrace = joinWithGrace(worker, limits.workerGraceMillis)
        if (worker.isAlive) {
            survivingWorkers.add(worker)
            mergedPrimary.addSuppressed(
                IllegalStateException(
                    "Profiler worker '${worker.name}' remained alive after ${limits.workerGraceMillis}ms grace",
                ),
            )
        } else {
            survivingWorkers.remove(worker)
        }
        var finalPrimary = mergedPrimary
        failure.get()?.let { workerFailure ->
            finalPrimary = dev.mazewall.platform.fd.CleanupFailures
                .merge(finalPrimary, workerFailure)
        }
        if (restoreCallerInterrupt || interruptedDuringGrace) {
            Thread.currentThread().interrupt()
        }
        throw finalPrimary
    }

    private fun joinWithGrace(
        worker: Thread,
        graceMillis: Long,
    ): Boolean {
        var interruptedDuringGrace = false
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(graceMillis)
        while (worker.isAlive) {
            val remainingNanos = deadlineNanos - System.nanoTime()
            if (remainingNanos <= 0L) break
            val waitMillis = ((remainingNanos + NANOS_PER_MILLI - 1L) / NANOS_PER_MILLI).coerceAtLeast(1L)
            try {
                worker.join(waitMillis)
            } catch (_: InterruptedException) {
                interruptedDuringGrace = true
            }
        }
        return interruptedDuringGrace
    }

    fun wrap(
        delegate: ExecutorService,
        captureStackTraces: Boolean = true,
        vararg policies: Policy<*, Uncompiled>,
    ): ProfiledExecutor {
        val policy = if (policies.isEmpty()) defaultProfilingFloor() else PolicyDefinition.combine(policies = policies.map { it.definition }.toTypedArray())
        return ProfiledExecutor(delegate, openSession(policy, captureStackTraces = captureStackTraces))
    }

    /** Closing sessions leaves the daemon serving permanent kernel filters in pass-through mode. */
    fun shutdown() {
        val closing = synchronized(cleanupLock) { ArrayList(sessions) }
        val settledOutcome: SeccompCleanupOutcome
        try {
            closing.forEach { it.closeWithResult() }
        } finally {
            settledOutcome =
                synchronized(cleanupLock) {
                    survivingWorkers.removeIf { !it.isAlive }
                    val survivorOutcomes =
                        survivingWorkers
                            .filter { it.isAlive }
                            .map { worker ->
                                SeccompCleanupOutcome.Incomplete(
                                    listOf(
                                        IllegalStateException(
                                            "Profiler worker '${worker.name}' is still alive at service shutdown",
                                        ),
                                    ),
                                    emptyList(),
                                )
                            }
                    // A session publishes its aborted outcome before the same fatal error escapes.
                    val outcome =
                        profilerCleanupOutcome(
                            closing.map { it.cleanupOutcome } + survivorOutcomes,
                            closing.flatMap { it.retryableOwnership() },
                        )
                    cleanupOutcome = outcome
                    outcome
                }
        }
        settledOutcome.throwIfIncomplete("Profiler service cleanup failed")
    }

    internal fun stopDaemonForTest() {
        val manager = synchronized(cleanupLock) { runtime.daemonManager() }
        manager.stop()
    }

    @Volatile
    var cleanupOutcome: SeccompCleanupOutcome = SeccompCleanupOutcome.Complete
        private set
}

private const val NANOS_PER_MILLI = 1_000_000L

private const val BOOT_CLASSPATH_APPEND_PREFIX = "-Xbootclasspath/a:"

internal fun validateStackCaptureRuntimeBoundary(
    captureStackTraces: Boolean,
    jvmInputArguments: List<String>,
    bypassRoots: List<Path>,
) {
    if (!captureStackTraces) return
    for (entry in appendedBootClasspathEntries(jvmInputArguments)) {
        val resolved = resolveBootClasspathPath(entry)
        if (Files.isDirectory(resolved) && bypassRoots.none { resolved.startsWith(it) }) {
            throw UnsupportedOperationException(
                "Synchronous profiler stack capture is unsupported with appended -Xbootclasspath/a directory " +
                    "'$resolved' outside JVM loader bypass roots; re-run with captureStackTraces = false or " +
                    "remove the directory from -Xbootclasspath/a:.",
            )
        }
    }
}

private const val HEXADECIMAL_RADIX = 16
private const val UNICODE_ESCAPE_DIGITS = 4

internal fun kotlinStringLiteral(value: String): String =
    buildString {
        append('"')
        for (character in value) {
            when (character) {
                '\\', '"', '$' -> append('\\').append(character)
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                '\b' -> append("\\b")
                else -> {
                    if (character.isISOControl() || character in '\u2028'..'\u2029') {
                        append("\\u").append(character.code.toString(HEXADECIMAL_RADIX).padStart(UNICODE_ESCAPE_DIGITS, '0'))
                    } else {
                        append(character)
                    }
                }
            }
        }
        append('"')
    }

internal fun defaultProfilingFloor(): PolicyDefinition<PolicyScope.ProcessWideSafe> =
    ProcessPolicyBuilder
        .denyList()
        .blockNetwork()
        .blockProcessCreation()
        .apply {
            for (sys in SyscallGroups.FS_OPEN) block(sys)
            for (sys in SyscallGroups.FS_MUTATE_PATH) block(sys)
            block(
                Syscall.READLINK,
                Syscall.READLINKAT,
                Syscall.FTRUNCATE,
                Syscall.FCHMOD,
                Syscall.FSETXATTR,
                Syscall.FREMOVEXATTR,
            )
        }.build()
        .definition

private fun appendedBootClasspathEntries(jvmInputArguments: List<String>): Sequence<String> =
    jvmInputArguments
        .asSequence()
        .filter { it.startsWith(BOOT_CLASSPATH_APPEND_PREFIX) }
        .flatMap { it.substring(BOOT_CLASSPATH_APPEND_PREFIX.length).splitToSequence(File.pathSeparator) }
        .filter { it.isNotBlank() }

private fun resolveBootClasspathPath(entry: String): Path =
    try {
        val path = Path.of(entry)
        if (Files.exists(path)) path.toRealPath() else path
    } catch (failure: java.nio.file.InvalidPathException) {
        throw UnsupportedOperationException(
            "Synchronous profiler stack capture rejected unresolvable -Xbootclasspath/a entry '$entry'.",
            failure,
        )
    } catch (failure: java.io.IOException) {
        throw UnsupportedOperationException(
            "Synchronous profiler stack capture rejected unreadable -Xbootclasspath/a entry '$entry'.",
            failure,
        )
    } catch (failure: SecurityException) {
        throw UnsupportedOperationException(
            "Synchronous profiler stack capture rejected inaccessible -Xbootclasspath/a entry '$entry'.",
            failure,
        )
    }
