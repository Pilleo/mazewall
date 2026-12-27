@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.engine

import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.subprocess.ListenerFdSlot
import io.mazewall.enforcer.subprocess.SubprocessObservedLauncher
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.EbpfCapability
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.SandboxedProcessOutcome
import io.mazewall.profiler.api.SubprocessIoUringMode
import io.mazewall.profiler.api.SubprocessProfileOptions
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Coordinates ephemeral `USER_NOTIF` subprocess launch, live event collection,
 * bounded stdio pumping, timeout enforcement, and `BillOfBehavior`/`ProfilingCoverage` assembly.
 */
internal object SubprocessProfileRunner {
    private const val IO_CHUNK_BYTES = 8192
    private const val KILL_EXIT_WAIT_MS = 2000L
    private const val SPAWNER_JOIN_MS = 5000L
    private const val STOP_JOIN_MS = 2000L
    private const val IO_JOIN_MS = 2000L
    private val runCounter = AtomicLong(0L)

    fun run(
        spec: ProcessSandboxSpec,
        options: SubprocessProfileOptions,
    ): ProfilingResult<SandboxedProcessOutcome> = runInternal(spec, options, stackSlotReader = null)

    internal fun runWithStackSlot(
        spec: ProcessSandboxSpec,
        options: SubprocessProfileOptions,
        bootstrapPath: Path,
    ): ProfilingResult<SandboxedProcessOutcome> {
        val engine = LinuxNative.snapshot()
        val reader = JvmtiStackSlotReader(bootstrapPath, EngineBackedMemoryReader(TraceeMemoryReader.captured(engine)))
        return runInternal(spec, options, stackSlotReader = reader, providedEngine = engine)
    }

    private fun runInternal(
        spec: ProcessSandboxSpec,
        options: SubprocessProfileOptions,
        stackSlotReader: JvmtiStackSlotReader?,
        providedEngine: io.mazewall.platform.engine.NativeEngine? = null,
    ): ProfilingResult<SandboxedProcessOutcome> {
        val arch = Arch.current()
        val engine = providedEngine ?: LinuxNative.snapshot()
        val filterProgram = SubprocessUserNotifFilter.compile(arch)
        val collector =
            SubprocessUserNotifCollector(
                engine = engine,
                arch = arch,
                maxObservations = options.maxObservations,
                ioUringMode = options.ioUringMode,
                stackSlotReader = stackSlotReader,
            )
        val listenerSlot = ListenerFdSlot()
        val collectionRef = AtomicReference<SubprocessCollectionResult?>()
        var collectorThread: Thread? = null
        var spawnerThread: Thread? = null
        var stdinThread: Thread? = null
        var stdoutThread: Thread? = null
        var stderrThread: Thread? = null
        var launchedProcess: Process? = null
        val stdoutState = StreamCaptureState()
        val stderrState = StreamCaptureState()

        try {
            val runId = runCounter.incrementAndGet()
            val startedCollector =
                Thread
                    .ofPlatform()
                    .name("mazewall-profile-notif-$runId")
                    .daemon(true)
                    .start {
                        try {
                            val claimed = listenerSlot.awaitAndClaim() ?: return@start
                            val (notifFd, spawnerTid) = claimed
                            collectionRef.set(
                                collector.collect(
                                    notifFd = notifFd,
                                    spawnerTid = spawnerTid,
                                    onReady = listenerSlot::signalCollectorReady,
                                ),
                            )
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                        } finally {
                            listenerSlot.signalCollectorReady()
                        }
                    }
            collectorThread = startedCollector
            val launch =
                SubprocessObservedLauncher.startWithUserNotif(
                    spec = spec,
                    filterProgram = filterProgram,
                    listenerSlot = listenerSlot,
                    engine = engine,
                    arch = arch,
                )

            val process = launch.process
            spawnerThread = launch.spawnerThread
            launchedProcess = process
            stdinThread = startStdinWriter(spec, options.stdinBytes, process.outputStream, runId)
            stdoutThread = startStreamReader(process.inputStream, options.maxOutputBytes, stdoutState, "stdout", runId)
            stderrThread = startStreamReader(process.errorStream, options.maxOutputBytes, stderrState, "stderr", runId)

            val finishedInTime = process.waitFor(options.timeout.toMillis(), TimeUnit.MILLISECONDS)
            val timedOut = !finishedInTime
            if (timedOut) {
                process.destroyForcibly()
                process.waitFor(KILL_EXIT_WAIT_MS, TimeUnit.MILLISECONDS)
            }

            launch.spawnerThread.join(SPAWNER_JOIN_MS)
            stdinThread?.join(IO_JOIN_MS)
            stdoutThread.join(IO_JOIN_MS)
            stderrThread.join(IO_JOIN_MS)

            var drainGraceExpired = false
            startedCollector.join(options.postExitDrainGrace.toMillis())
            if (startedCollector.isAlive) {
                drainGraceExpired = true
                collector.requestStop()
                startedCollector.join(STOP_JOIN_MS)
            }

            val collection = collectionRef.get() ?: SubprocessCollectionResult(emptyList(), 0, false, 0, false, emptyList())
            val exitCode = if (timedOut || process.isAlive) null else process.exitValue()
            val outcome =
                SandboxedProcessOutcome(
                    exitCode = exitCode,
                    timedOut = timedOut,
                    stdout = stdoutState.bytes(),
                    stderr = stderrState.bytes(),
                    stdoutTruncated = stdoutState.truncated,
                    stderrTruncated = stderrState.truncated,
                )
            return buildResult(outcome, options, collection, timedOut, drainGraceExpired)
        } finally {
            cleanupAfterRun(engine, listenerSlot, collector, collectorThread, spawnerThread, stdinThread, stdoutThread, stderrThread, launchedProcess)
        }
    }

    private fun cleanupAfterRun(
        engine: io.mazewall.platform.engine.NativeEngine,
        listenerSlot: ListenerFdSlot,
        collector: SubprocessUserNotifCollector,
        collectorThread: Thread?,
        spawnerThread: Thread?,
        stdinThread: Thread?,
        stdoutThread: Thread?,
        stderrThread: Thread?,
        launchedProcess: Process?,
    ) {
        val cleanup =
            io.mazewall.platform.fd
                .ResourceRetirement()
        cleanup.attempt { stdinThread?.interrupt() }
        cleanup.attempt { listenerSlot.abortAndCloseIfUnclaimed(engine) }
        if (collectorThread != null && collectorThread.isAlive) {
            cleanup.attempt { collector.requestStop() }
            cleanup.attempt { joinUninterruptibly(collectorThread, STOP_JOIN_MS) }
        }
        if (launchedProcess != null && launchedProcess.isAlive) {
            cleanup.attempt { launchedProcess.destroyForcibly() }
            cleanup.attempt { waitUninterruptibly(launchedProcess, KILL_EXIT_WAIT_MS) }
        }
        cleanup.attempt { launchedProcess?.outputStream?.close() }
        cleanup.attempt { launchedProcess?.inputStream?.close() }
        cleanup.attempt { launchedProcess?.errorStream?.close() }
        spawnerThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, SPAWNER_JOIN_MS) } }
        stdinThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, IO_JOIN_MS) } }
        stdoutThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, IO_JOIN_MS) } }
        stderrThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, IO_JOIN_MS) } }
        if (collectorThread == null || !collectorThread.isAlive) {
            cleanup.attempt { collector.retire() }
        }
        cleanup.finish()
    }

    private fun joinUninterruptibly(
        thread: Thread,
        timeoutMs: Long,
    ) {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        var interrupted = Thread.interrupted()
        try {
            while (thread.isAlive) {
                val remainingMs = ((deadlineNanos - System.nanoTime()) / 1_000_000L).coerceAtLeast(0L)
                if (remainingMs <= 0L) break
                try {
                    thread.join(remainingMs)
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    private fun waitUninterruptibly(
        process: Process,
        timeoutMs: Long,
    ) {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        var interrupted = Thread.interrupted()
        try {
            while (process.isAlive) {
                val remainingMs = ((deadlineNanos - System.nanoTime()) / 1_000_000L).coerceAtLeast(0L)
                if (remainingMs <= 0L) break
                try {
                    process.waitFor(remainingMs, TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    private fun startStdinWriter(
        spec: ProcessSandboxSpec,
        stdinBytes: ByteArray,
        outputStream: OutputStream,
        runId: Long,
    ): Thread? {
        if (spec.stdinRedirect.type() != Redirect.Type.PIPE) return null
        return Thread
            .ofPlatform()
            .name("mazewall-profile-stdin-$runId")
            .daemon(true)
            .start {
                try {
                    outputStream.use { stream ->
                        if (stdinBytes.isNotEmpty()) {
                            stream.write(stdinBytes)
                            stream.flush()
                        }
                    }
                } catch (_: IOException) {
                    // Child may close stdin early before reading all input.
                }
            }
    }

    private fun startStreamReader(
        inputStream: InputStream,
        maxOutputBytes: Int,
        state: StreamCaptureState,
        label: String,
        runId: Long,
    ): Thread =
        Thread
            .ofPlatform()
            .name("mazewall-profile-$label-$runId")
            .daemon(true)
            .start {
                val buffer = ByteArray(IO_CHUNK_BYTES)
                try {
                    inputStream.use { stream ->
                        while (true) {
                            val read = stream.read(buffer)
                            if (read < 0) break
                            state.append(buffer, read, maxOutputBytes)
                        }
                    }
                } catch (_: IOException) {
                    // Stream closed during teardown.
                }
            }

    private fun buildResult(
        outcome: SandboxedProcessOutcome,
        options: SubprocessProfileOptions,
        collection: SubprocessCollectionResult,
        timedOut: Boolean,
        drainGraceExpired: Boolean,
    ): ProfilingResult<SandboxedProcessOutcome> {
        val extraWarnings = buildList {
            addAll(collection.warnings)
            if (timedOut) {
                add("profiled subprocess timed out after ${options.timeout}; evidence is incomplete")
            }
            if (drainGraceExpired) {
                add("USER_NOTIF collector exceeded post-exit drain grace (${options.postExitDrainGrace})")
            }
        }
        val bob =
            BobCompiler
                .compileObservations(collection.observations, allowIncompleteOpenFlags = true)
                .withStackProfile(collection.stackProfile)
        val environment =
            ProfileEnvironment(
                kernelRelease = io.mazewall.profiler.internal
                    .readKernelRelease(),
                ebpfLoad = EbpfCapability.probe(),
                landlockAbi = if (Platform.isLinux) Platform.featureSnapshot.matrix.landlockAbiVersion else null,
                ioUringDisabled = options.ioUringMode == SubprocessIoUringMode.DENY,
            )
        val drainComplete = collection.drainComplete && !timedOut && !drainGraceExpired && !collection.truncatedByLimit
        val coverage =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "explicit SUBPROCESS_USER_NOTIF (${options.ioUringMode} io_uring)",
                observations = collection.observations,
                droppedEvents = collection.droppedEvents,
                drainComplete = drainComplete,
                environment = environment,
                deniedIoUringAttempts = collection.deniedIoUringAttempts,
                extraWarnings = extraWarnings,
            )
        return ProfilingResult(
            value = outcome,
            behavior = bob,
            stackProfile = collection.stackProfile,
            coverage = coverage,
            observations = collection.observations,
        )
    }

    private class StreamCaptureState {
        private val out = ByteArrayOutputStream()

        @Volatile
        var truncated: Boolean = false
            private set

        fun append(
            chunk: ByteArray,
            len: Int,
            maxBytes: Int,
        ) {
            val remaining = maxBytes - out.size()
            if (remaining > 0) {
                val toWrite = minOf(len, remaining)
                out.write(chunk, 0, toWrite)
                if (len > remaining) truncated = true
            } else if (len > 0) {
                truncated = true
            }
        }

        fun bytes(): ByteArray = out.toByteArray()
    }
}
