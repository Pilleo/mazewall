@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.internal.engine

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.subprocess.ListenerFdSlot
import dev.mazewall.enforcer.subprocess.SubprocessObservedLauncher
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.subprocess.UninterruptibleWait
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.profiler.api.EbpfCapability
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.SandboxedProcessOutcome
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.SubprocessIoUringMode
import dev.mazewall.profiler.api.SubprocessProfileOptions
import dev.mazewall.profiler.compiler.BobCompiler
import dev.mazewall.profiler.internal.stackslot.JvmtiStackSlotReader
import dev.mazewall.profiler.internal.stackslot.StackSlotClassFileLineResolver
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
        return runWithStackSlotAgent(spec, options, agentPath)
    }

    private fun runWithStackSlotAgent(
        spec: ProcessSandboxSpec,
        options: SubprocessProfileOptions,
        agentPath: Path,
    ): ProfilingResult<SandboxedProcessOutcome> {
        val engine = LinuxNative.snapshot()
        val tempDir =
            Files.createTempDirectory(
                "mazewall-stack-slot-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(TEMP_DIR_PERMS)),
            )
        try {
            val bootstrapPath = tempDir.resolve("bootstrap.mwss")
            val effectiveSpec = spec.withPrependedArg("-agentpath:${agentPath.toRealPath()}=bootstrap=$bootstrapPath")
            val reader =
                JvmtiStackSlotReader(
                    bootstrapPath = bootstrapPath,
                    memoryReader = EngineBackedMemoryReader(TraceeMemoryReader.captured(engine)),
                    nativeEngine = engine,
                )
            return StackSlotClassFileLineResolver(options.jvmtiStackSlotClasspath).use { resolver ->
                val activeResolver = resolver.takeIf { options.jvmtiStackSlotClasspath.isNotEmpty() }
                runInternal(effectiveSpec, options, StackSlotSession(reader, activeResolver), providedEngine = engine)
            }
        } finally {
            deleteDirectoryQuietly(tempDir)
        }
    }

    private data class BoundProcess(
        val pid: Int,
        val starttimeTicks: Long?,
    )

    internal class StackSlotSession(
        val reader: JvmtiStackSlotReader,
        val lineResolver: StackSlotClassFileLineResolver?,
    ) {
        private val bindLock = Any()
        private var boundProcess: BoundProcess? = null

        fun bindByPid(
            targetPid: Int,
            starttimeProvider: (Int) -> Long? = JvmtiStackSlotReader::readProcStarttimeTicks,
        ) {
            if (targetPid <= 0) return
            synchronized(bindLock) {
                if (boundProcess?.starttimeTicks != null) return
                val starttime = starttimeProvider(targetPid)
                if (boundProcess != null && starttime == null) return
                val binding = BoundProcess(targetPid, starttime)
                boundProcess = binding
                reader.bindTargetProcess(binding.pid, binding.starttimeTicks)
            }
        }
    }

    private data class LaunchHandles(
        val collectorThread: Thread? = null,
        val spawnerThread: Thread? = null,
        val stdinThread: Thread? = null,
        val stdoutThread: Thread? = null,
        val stderrThread: Thread? = null,
        val launchedProcess: Process? = null,
    )

    private class RunContext(
        val engine: NativeEngine,
        val collector: SubprocessUserNotifCollector,
        val listenerSlot: ListenerFdSlot,
        val collectionRef: AtomicReference<SubprocessCollectionResult?> = AtomicReference(),
        val collectorFailureRef: AtomicReference<Throwable?> = AtomicReference(),
        val launchedProcessRef: AtomicReference<Process?> = AtomicReference(),
        val stdoutState: StreamCaptureState = StreamCaptureState(),
        val stderrState: StreamCaptureState = StreamCaptureState(),
    ) {
        var handles: LaunchHandles = LaunchHandles()
    }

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
                onInitialChildExec = { tid -> bindStackSlotProcessByPid(stackSlotSession, tid.value) },
            )
        val ctx = RunContext(engine, collector, ListenerFdSlot())
        val result =
            try {
                executeObservedRun(ctx, spec, options, arch, filterProgram, stackSlotSession)
            } finally {
                cleanupAfterRun(ctx)
            }
        ctx.collectorFailureRef.get()?.let { throw it }
        return result
    }

    private fun executeObservedRun(
        ctx: RunContext,
        spec: ProcessSandboxSpec,
        options: SubprocessProfileOptions,
        arch: Arch,
        filterProgram: dev.mazewall.seccomp.BpfProgram<dev.mazewall.seccomp.BpfStatus.Verified>,
        stackSlotSession: StackSlotSession?,
    ): ProfilingResult<SandboxedProcessOutcome> {
        val runId = runCounter.incrementAndGet()
        val startedCollector = startCollectorThread(ctx, runId)
        ctx.handles = ctx.handles.copy(collectorThread = startedCollector)
        val launch =
            SubprocessObservedLauncher.startWithUserNotif(
                spec = spec,
                filterProgram = filterProgram,
                listenerSlot = ctx.listenerSlot,
                engine = ctx.engine,
                arch = arch,
            )
        val process = launch.process
        ctx.launchedProcessRef.set(process)
        ctx.handles = ctx.handles.copy(spawnerThread = launch.spawnerThread, launchedProcess = process)
        if (ctx.collectorFailureRef.get() != null) {
            process.destroyForcibly()
        }
        bindStackSlotProcess(stackSlotSession, process)
        ctx.handles =
            ctx.handles.copy(
                stdinThread = startStdinWriter(spec, options.stdinBytes, process.outputStream, runId),
                stdoutThread = startStreamReader(process.inputStream, options.maxOutputBytes, ctx.stdoutState, "stdout", runId),
                stderrThread = startStreamReader(process.errorStream, options.maxOutputBytes, ctx.stderrState, "stderr", runId),
            )

        val timedOut = awaitProcessExit(process, options)
        joinProcessThreads(ctx, launch.spawnerThread)
        val drainGraceExpired = awaitCollectorDrain(ctx, startedCollector, options)
        ctx.collectorFailureRef.get()?.let { throw it }

        val collection = resolveCollectionResult(ctx.collectionRef, ctx.collector, drainGraceExpired)
        val exitCode = if (timedOut || process.isAlive) null else process.exitValue()
        val stdoutSnapshot = ctx.stdoutState.snapshot()
        val stderrSnapshot = ctx.stderrState.snapshot()
        val outcome =
            SandboxedProcessOutcome(
                exitCode = exitCode,
                timedOut = timedOut,
                stdout = stdoutSnapshot.bytes,
                stderr = stderrSnapshot.bytes,
                stdoutTruncated = stdoutSnapshot.truncated,
                stderrTruncated = stderrSnapshot.truncated,
            )
        return buildResult(outcome, options, collection, timedOut, drainGraceExpired)
    }

    // SUPPRESSION-RATIONALE: [collector-crash-teardown] Collector thread must forcibly terminate the child process on any abnormal failure before signaling ready.
    @Suppress("TooGenericExceptionCaught")
    private fun startCollectorThread(
        ctx: RunContext,
        runId: Long,
    ): Thread =
        Thread
            .ofPlatform()
            .name("mazewall-profile-notif-$runId")
            .daemon(true)
            .uncaughtExceptionHandler { _, failure ->
                onCollectorFailure(ctx.collectorFailureRef, ctx.launchedProcessRef, failure)
            }.start {
                try {
                    val claimed = ctx.listenerSlot.awaitAndClaim() ?: return@start
                    val (notifFd, spawnerTid) = claimed
                    ctx.collectionRef.set(
                        ctx.collector.collect(
                            notifFd = notifFd,
                            spawnerTid = spawnerTid,
                            onReady = ctx.listenerSlot::signalCollectorReady,
                        ),
                    )
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } catch (failure: Throwable) {
                    onCollectorFailure(ctx.collectorFailureRef, ctx.launchedProcessRef, failure)
                    throw failure
                } finally {
                    ctx.listenerSlot.signalCollectorReady()
                }
            }

    internal fun onCollectorFailure(
        failureRef: AtomicReference<Throwable?>,
        launchedProcessRef: AtomicReference<Process?>,
        failure: Throwable,
    ) {
        failureRef.compareAndSet(null, failure)
        launchedProcessRef.get()?.destroyForcibly()
    }

    internal fun resolveCollectionResult(
        collectionRef: AtomicReference<SubprocessCollectionResult?>,
        collector: SubprocessUserNotifCollector,
        drainGraceExpired: Boolean,
    ): SubprocessCollectionResult {
        val finished = collectionRef.get()
        if (finished != null) return finished
        return collector.snapshotPartialResult(drainComplete = false).let { partial ->
            if (drainGraceExpired) partial.copy(drainComplete = false) else partial
        }
    }

    private fun bindStackSlotProcess(
        stackSlotSession: StackSlotSession?,
        process: Process,
    ) {
        bindStackSlotProcessByPid(stackSlotSession, process.pid().toInt())
    }

    private fun bindStackSlotProcessByPid(
        stackSlotSession: StackSlotSession?,
        targetPid: Int,
    ) {
        stackSlotSession?.bindByPid(targetPid)
    }

    private fun awaitProcessExit(
        process: Process,
        options: SubprocessProfileOptions,
    ): Boolean {
        val timedOut = !process.waitFor(options.timeout.toMillis(), TimeUnit.MILLISECONDS)
        if (timedOut) {
            process.destroyForcibly()
            process.waitFor(KILL_EXIT_WAIT_MS, TimeUnit.MILLISECONDS)
        }
        return timedOut
    }

    private fun joinProcessThreads(
        ctx: RunContext,
        spawnerThread: Thread,
    ) {
        val h = ctx.handles
        spawnerThread.join(SPAWNER_JOIN_MS)
        h.stdinThread?.join(IO_JOIN_MS)
        h.stdoutThread?.join(IO_JOIN_MS)
        h.stderrThread?.join(IO_JOIN_MS)
    }

    private fun awaitCollectorDrain(
        ctx: RunContext,
        startedCollector: Thread,
        options: SubprocessProfileOptions,
    ): Boolean {
        startedCollector.join(options.postExitDrainGrace.toMillis())
        if (!startedCollector.isAlive) return false
        ctx.collector.requestStop()
        startedCollector.join(STOP_JOIN_MS)
        return true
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

    private fun cleanupAfterRun(ctx: RunContext) {
        val h = ctx.handles
        val cleanup =
            dev.mazewall.platform.fd
                .ResourceRetirement()
        cleanup.attempt { h.stdinThread?.interrupt() }
        cleanup.attempt { ctx.listenerSlot.abortAndCloseIfUnclaimed(ctx.engine) }
        val collectorThread = h.collectorThread
        if (collectorThread != null && collectorThread.isAlive) {
            cleanup.attempt { ctx.collector.requestStop() }
            cleanup.attempt { joinUninterruptibly(collectorThread, STOP_JOIN_MS) }
        }
        val launchedProcess = h.launchedProcess
        if (launchedProcess != null && launchedProcess.isAlive) {
            cleanup.attempt { launchedProcess.destroyForcibly() }
            cleanup.attempt { waitUninterruptibly(launchedProcess, KILL_EXIT_WAIT_MS) }
        }
        cleanup.attempt { launchedProcess?.outputStream?.close() }
        cleanup.attempt { launchedProcess?.inputStream?.close() }
        cleanup.attempt { launchedProcess?.errorStream?.close() }
        h.spawnerThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, SPAWNER_JOIN_MS) } }
        h.stdinThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, IO_JOIN_MS) } }
        h.stdoutThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, IO_JOIN_MS) } }
        h.stderrThread?.takeIf(Thread::isAlive)?.let { t -> cleanup.attempt { joinUninterruptibly(t, IO_JOIN_MS) } }
        if (collectorThread == null || !collectorThread.isAlive) {
            cleanup.attempt { ctx.collector.retire() }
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

    internal fun buildResult(
        outcome: SandboxedProcessOutcome,
        options: SubprocessProfileOptions,
        collection: SubprocessCollectionResult,
        timedOut: Boolean,
        drainGraceExpired: Boolean,
    ): ProfilingResult<SandboxedProcessOutcome> {
        val extraWarnings = buildList {
            addAll(collection.warnings)
            if (collection.stackOriginCounts.tornOrUnavailable > 0) {
                add(
                    "JVMTI stack-slot capture degraded: torn_or_unavailable=${collection.stackOriginCounts.tornOrUnavailable}; " +
                        "Java stack attribution is incomplete",
                )
            }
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
                    dev.mazewall.profiler.internal
                        .readKernelRelease(),
                ebpfLoad = EbpfCapability.probe(),
                landlockAbi = if (Platform.isLinux) Platform.featureSnapshot.matrix.landlockAbiVersion else null,
                ioUringDisabled = options.ioUringMode == SubprocessIoUringMode.DENY,
            )
        val missingBootstrap =
            options.jvmtiStackSlotAgent != null &&
                collection.warnings.any { it.contains("bootstrap file was never published") }
        val stackSlotHealthy =
            (collection.saturationStats?.hasOverflow() != true) &&
                (collection.stackOriginCounts.tornOrUnavailable == 0) &&
                !missingBootstrap
        val drainComplete =
            collection.drainComplete &&
                !timedOut &&
                !drainGraceExpired &&
                !collection.truncatedByLimit &&
                stackSlotHealthy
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

    internal class StreamCaptureSnapshot(
        val bytes: ByteArray,
        val truncated: Boolean,
    )

    internal class StreamCaptureState {
        private val out = ByteArrayOutputStream()
        private var truncated: Boolean = false

        @Synchronized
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

        @Synchronized
        fun snapshot(): StreamCaptureSnapshot = StreamCaptureSnapshot(out.toByteArray(), truncated)
    }
}
