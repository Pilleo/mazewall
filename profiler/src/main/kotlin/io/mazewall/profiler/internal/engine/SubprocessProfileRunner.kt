@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.engine

import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.subprocess.ListenerFdSlot
import io.mazewall.enforcer.subprocess.SubprocessObservedLauncher
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.subprocess.UninterruptibleWait
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.EbpfCapability
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.SandboxedProcessOutcome
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.SubprocessIoUringMode
import io.mazewall.profiler.api.SubprocessProfileOptions
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import io.mazewall.profiler.internal.stackslot.StackSlotClassFileLineResolver
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Comparator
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
    private const val TEMP_DIR_PERMS = "rwx------"
    private val runCounter = AtomicLong(0L)

    fun run(
        spec: ProcessSandboxSpec,
        options: SubprocessProfileOptions,
    ): ProfilingResult<SandboxedProcessOutcome> {
        val agentPath = options.jvmtiStackSlotAgent ?: return runInternal(spec, options, stackSlotSession = null)
        val engine = LinuxNative.snapshot()
        val tempDir =
            Files.createTempDirectory(
                "mazewall-stack-slot-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(TEMP_DIR_PERMS)),
            )
        var lineResolver: StackSlotClassFileLineResolver? = null
        try {
            val bootstrapPath = tempDir.resolve("bootstrap.mwss")
            val realAgent = agentPath.toRealPath()
            val agentArg = "-agentpath:$realAgent=bootstrap=$bootstrapPath"
            val effectiveSpec = spec.withPrependedArg(agentArg)
            val reader =
                JvmtiStackSlotReader(
                    bootstrapPath = bootstrapPath,
                    memoryReader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine)),
                    nativeEngine = engine,
                )
            lineResolver =
                if (options.jvmtiStackSlotClasspath.isNotEmpty()) {
                    StackSlotClassFileLineResolver(options.jvmtiStackSlotClasspath)
                } else {
                    null
                }
            return runInternal(
                spec = effectiveSpec,
                options = options,
                stackSlotSession = StackSlotSession(reader, lineResolver),
                providedEngine = engine,
            )
        } finally {
            var closeFailure: Throwable? = null
            try {
                lineResolver?.close()
            } catch (ex: IOException) {
                closeFailure = ex
            }
            deleteDirectoryQuietly(tempDir)
            if (closeFailure != null) throw closeFailure
        }
    }

    private data class StackSlotSession(
        val reader: JvmtiStackSlotReader,
        val lineResolver: StackSlotClassFileLineResolver?,
    )

    private fun runInternal(
        spec: ProcessSandboxSpec,
        options: SubprocessProfileOptions,
        stackSlotSession: StackSlotSession?,
        providedEngine: NativeEngine? = null,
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
                stackSlotReader = stackSlotSession?.reader,
                lineResolver = stackSlotSession?.lineResolver,
            )
        val listenerSlot = ListenerFdSlot()
        val collectionRef = AtomicReference<SubprocessCollectionResult?>()
        val collectorFailureRef = AtomicReference<Throwable?>()
        var collectorThread: Thread? = null
        var spawnerThread: Thread? = null
        var stdinThread: Thread? = null
        var stdoutThread: Thread? = null
        var stderrThread: Thread? = null
        var launchedProcess: Process? = null
        val stdoutState = StreamCaptureState()
        val stderrState = StreamCaptureState()
        var primaryFailure: Throwable? = null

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
                        } catch (failure: Throwable) {
                            collectorFailureRef.compareAndSet(null, failure)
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
            if (stackSlotSession != null) {
                val targetPid = process.pid().toInt()
                val starttime = JvmtiStackSlotReader.readProcStarttimeTicks(targetPid)
                stackSlotSession.reader.bindTargetProcess(targetPid, starttime)
            }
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

            collectorFailureRef.get()?.let { failure ->
                primaryFailure = failure
                throw failure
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
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            var cleanupFailure: Throwable? = null
            try {
                cleanupAfterRun(engine, listenerSlot, collector, collectorThread, spawnerThread, stdinThread, stdoutThread, stderrThread, launchedProcess)
            } catch (ex: Throwable) {
                cleanupFailure = ex
            }
            val collectorFailure = collectorFailureRef.get()
            if (collectorFailure != null && primaryFailure == null) {
                if (cleanupFailure != null) collectorFailure.addSuppressed(cleanupFailure)
                throw collectorFailure
            }
            if (cleanupFailure != null) {
                val active = primaryFailure
                if (active != null) active.addSuppressed(cleanupFailure) else throw cleanupFailure
            }
        }
    }

    private fun deleteDirectoryQuietly(dir: Path) {
        try {
            if (!Files.exists(dir)) return
            Files.walk(dir).use { stream ->
                stream
                    .sorted(Comparator.reverseOrder())
                    .forEach { path ->
                        try {
                            Files.deleteIfExists(path)
                        } catch (_: IOException) {
                            // Best-effort cleanup of ephemeral stack-slot directory.
                        }
                    }
            }
        } catch (_: IOException) {
            // Best-effort cleanup of ephemeral stack-slot directory.
        }
    }

    private fun cleanupAfterRun(
        engine: NativeEngine,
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
        val _ =
            UninterruptibleWait.awaitBounded(timeoutMs) { remainingNanos ->
                val remainingMs = (remainingNanos / 1_000_000L).coerceAtLeast(1L)
                thread.join(remainingMs)
                !thread.isAlive
            }
    }

    private fun waitUninterruptibly(
        process: Process,
        timeoutMs: Long,
    ) {
        val _ =
            UninterruptibleWait.awaitBounded(timeoutMs) { remainingNanos ->
                val remainingMs = (remainingNanos / 1_000_000L).coerceAtLeast(1L)
                process.waitFor(remainingMs, TimeUnit.MILLISECONDS)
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
                kernelRelease =
                    io.mazewall.profiler.internal
                        .readKernelRelease(),
                ebpfLoad = EbpfCapability.probe(),
                landlockAbi = if (Platform.isLinux) Platform.featureSnapshot.matrix.landlockAbiVersion else null,
                ioUringDisabled = options.ioUringMode == SubprocessIoUringMode.DENY,
            )
        val drainComplete = collection.drainComplete && !timedOut && !drainGraceExpired && !collection.truncatedByLimit
        val stacks = if (collection.stackProfile.isNotEmpty()) StackAttribution.CAPTURED else StackAttribution.SKIPPED
        val coverage =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "explicit SUBPROCESS_USER_NOTIF (${options.ioUringMode} io_uring)",
                observations = collection.observations,
                droppedEvents = collection.droppedEvents,
                drainComplete = drainComplete,
                environment = environment,
                deniedIoUringAttempts = collection.deniedIoUringAttempts,
                extraWarnings = extraWarnings,
                stacks = stacks,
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
