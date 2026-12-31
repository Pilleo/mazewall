package dev.mazewall.profiler.collector

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.process.snapshotDescendants
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.TraceableWorkload
import dev.mazewall.profiler.compiler.StraceLogParser
import dev.mazewall.profiler.internal.ProfilerSyscallCatalog
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Locale
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.LockSupport

/**
 * Descendant `strace -ff` collector (tooling-only). Emits [ProfileObservation]s only.
 *
 * Parent-child ptrace is allowed under Yama `ptrace_scope=1`. `io_uring` syscalls are traced
 * solely to mark visibility as [IoUringVisibility.BLIND] (destinations remain unobserved).
 */
internal class StraceCollector(
    private val workloadClass: Class<out TraceableWorkload>? = null,
    private val recordedLog: Path? = null,
) : ProfileCollector {
    internal companion object {
        internal const val STRACE_TRACE_FILTER: String = "trace=file,network,io_uring_setup,io_uring_enter,io_uring_register"
        private const val TRACE_FILE_PREFIX = "trace"
        const val WORKLOAD_TIMEOUT_SECONDS = 60L
        val workloadTimeout: Duration = Duration.ofSeconds(WORKLOAD_TIMEOUT_SECONDS)

        internal fun buildStraceCommand(
            outputPrefix: Path,
            workloadClassName: String,
        ): List<String> =
            listOf(
                "strace",
                "-ff",
                "-e",
                STRACE_TRACE_FILTER,
                "-o",
                outputPrefix.toAbsolutePath().toString(),
                System.getProperty("java.home") + "/bin/java",
                "-cp",
                System.getProperty("java.class.path"),
                "dev.mazewall.profiler.strace.StraceWorkloadRunner",
                workloadClassName,
            )

        /** Streams `strace -ff` per-thread trace files line-by-line into [StraceLogParser]. */
        internal fun parsePerThreadTraceLogs(
            logDir: Path,
            prefix: String = TRACE_FILE_PREFIX,
        ): StraceLogParser.StraceParseResult {
            if (!Files.isDirectory(logDir)) return StraceLogParser.StraceParseResult(emptyList(), 0)
            val filePrefix = "$prefix."
            val threadFiles =
                Files.list(logDir).use { entries ->
                    entries
                        .toList()
                        .mapNotNull { parseThreadTraceFile(it, filePrefix) }
                        .sortedBy { it.first }
                }
            val observations = mutableListOf<ProfileObservation>()
            var dropped = 0
            for ((tid, file) in threadFiles) {
                val parsed = parseSingleThreadFile(tid, file)
                observations += parsed.observations
                dropped += parsed.droppedRecords
            }
            return StraceLogParser.StraceParseResult(observations, dropped)
        }

        private fun parseThreadTraceFile(
            path: Path,
            filePrefix: String,
        ): Pair<Int, Path>? {
            val name = path.fileName.toString()
            if (!Files.isRegularFile(path) || !name.startsWith(filePrefix)) return null
            val tid = name.removePrefix(filePrefix).toIntOrNull()
            return tid?.let { it to path }
        }

        private fun parseSingleThreadFile(
            tid: Int,
            file: Path,
        ): StraceLogParser.StraceParseResult =
            Files.newBufferedReader(file).use { reader ->
                val prefixedLines =
                    reader
                        .lineSequence()
                        .mapNotNull { raw ->
                            val trimmed = raw.trim()
                            when {
                                trimmed.isEmpty() -> null
                                trimmed.startsWith("+++") || trimmed.startsWith("---") -> trimmed
                                else -> "$tid $trimmed"
                            }
                        }
                StraceLogParser.parseLines(prefixedLines)
            }

        internal fun hasUringSyscall(obs: ProfileObservation): Boolean =
            obs is ProfileObservation.Syscall &&
                obs.name.uppercase(Locale.ROOT) in ProfilerSyscallCatalog.IO_URING_SYSCALLS

        private fun deleteDirectoryTree(dir: Path) {
            if (!Files.exists(dir)) return
            Files.walk(dir).use { walk ->
                for (path in walk.sorted(java.util.Comparator.reverseOrder())) {
                    Files.deleteIfExists(path)
                }
            }
        }
    }

    override val source: ObservationSource = ObservationSource.STRACE
    private var collectedDrain: CollectorDrain? = null

    override fun start() {
        val parsed =
            when {
                recordedLog != null ->
                    Files.newBufferedReader(recordedLog).use { reader ->
                        StraceLogParser.parseLines(reader.lineSequence())
                    }
                workloadClass != null -> spawnAndParse(workloadClass)
                else -> throw IllegalArgumentException("StraceCollector needs a workload class or a recorded log")
            }
        val ioUring =
            if (parsed.observations.any(::hasUringSyscall)) {
                IoUringVisibility.BLIND
            } else {
                IoUringVisibility.UNSEEN
            }
        collectedDrain =
            CollectorDrain(
                observations = parsed.observations,
                droppedEvents = parsed.droppedRecords,
                drainComplete = true,
                ioUring = ioUring,
            )
    }

    override fun drain(): CollectorDrain = checkNotNull(collectedDrain) { "StraceCollector.start() was not called" }

    override fun retire() {
        collectedDrain = null
    }

    private fun spawnAndParse(workloadClass: Class<out TraceableWorkload>): StraceLogParser.StraceParseResult =
        executeTraceSession(StraceProcessTree::terminate) { tempLogDir, tempOut, tempErr, registerProcess ->
            val cmd = buildStraceCommand(tempLogDir.resolve(TRACE_FILE_PREFIX), workloadClass.name)
            val ownedProcess = StraceProcessTree.start(cmd, tempOut, tempErr)
            registerProcess(ownedProcess)
            StraceProcessTree.await(ownedProcess, workloadTimeout, "child strace process")
            val exitCode = ownedProcess.process.exitValue()
            check(exitCode == 0) {
                "Child JVM failed with exit code $exitCode. Stdout: ${Files.readString(tempOut)}, Stderr: ${Files.readString(tempErr)}"
            }
            parsePerThreadTraceLogs(tempLogDir)
        }

    internal fun <T> executeTraceSession(
        terminateProcess: (OwnedStraceProcess) -> Unit = StraceProcessTree::terminate,
        block: (tempLogDir: Path, tempOut: Path, tempErr: Path, registerProcess: (OwnedStraceProcess) -> Unit) -> T,
    ): T {
        var tempLogDir: Path? = null
        var tempOut: Path? = null
        var tempErr: Path? = null
        var ownedProcess: OwnedStraceProcess? = null
        return ResourceRetirement.runWithCleanup(
            action = {
                val logDir = Files.createTempDirectory("strace_prof_").also { tempLogDir = it }
                val out = Files.createTempFile("strace_prof_", ".out").also { tempOut = it }
                val err = Files.createTempFile("strace_prof_", ".err").also { tempErr = it }
                block(logDir, out, err) { ownedProcess = it }
            },
            cleanup = {
                attempt { ownedProcess?.let(terminateProcess) }
                tempLogDir?.let { dir ->
                    attempt { deleteDirectoryTree(dir) }
                }
                listOfNotNull(tempOut, tempErr).forEach { file ->
                    attempt { Files.deleteIfExists(file) }
                }
            },
        )
    }
}

/** Owns a child strace process together with its verified isolated process group ID. */
internal data class OwnedStraceProcess(
    val process: Process,
    val pgid: Int?,
)

/** Owns cancellation and bounded reaping for a spawned strace process tree. */
internal object StraceProcessTree {
    private const val PGID_SETTLE_TIMEOUT_NANOS = 500_000_000L
    private const val POLL_STEP_NANOS = 200_000L
    private const val GROUP_POLL_STEP_NANOS = 5_000_000L
    private val reapTimeout = Duration.ofSeconds(2)

    fun start(
        command: List<String>,
        redirectOut: Path? = null,
        redirectErr: Path? = null,
        native: NativeEngine = LinuxNative.snapshot(),
    ): OwnedStraceProcess {
        val setsid = resolveSetsidBinary()
        val builder = ProcessBuilder(listOf(setsid, "--") + command)
        builder.redirectInput(Path.of("/dev/null").toFile())
        builder.redirectOutput(redirectOut?.let { ProcessBuilder.Redirect.to(it.toFile()) } ?: ProcessBuilder.Redirect.DISCARD)
        builder.redirectError(redirectErr?.let { ProcessBuilder.Redirect.to(it.toFile()) } ?: ProcessBuilder.Redirect.DISCARD)
        val process = builder.start()
        val childPid = process.pid().toInt()
        val callerPgid = readProcessGroup(native.process.getpgrp())
        val verifiedPgid = awaitOwnedPgid(process, childPid, callerPgid, native)
        return OwnedStraceProcess(process, verifiedPgid)
    }

    @Throws(InterruptedException::class)
    fun await(
        owned: OwnedStraceProcess,
        timeout: Duration,
        description: String,
    ) {
        try {
            if (!owned.process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                terminate(owned)
                error("$description timed out after ${timeout.toSeconds()}s")
            }
        } catch (interrupted: InterruptedException) {
            val retirement = ResourceRetirement()
            retirement.record(interrupted)
            retirement.attempt { terminate(owned) }
            throw checkNotNull(retirement.finishFailure())
        }
    }

    @Throws(InterruptedException::class)
    fun await(
        process: Process,
        timeout: Duration,
        description: String,
    ) {
        await(OwnedStraceProcess(process, null), timeout, description)
    }

    fun terminate(process: Process) {
        terminate(OwnedStraceProcess(process, null))
    }

    fun terminate(
        owned: OwnedStraceProcess,
        native: NativeEngine = LinuxNative.snapshot(),
        timeout: Duration = reapTimeout,
    ) {
        val interruption = CleanupInterruption(Thread.interrupted())
        val callerPgid = readProcessGroup(native.process.getpgrp())
        val ownedPgid = owned.pgid?.takeIf { it > 0 && it != callerPgid }
        val initialHandles = snapshotTree(owned.process)
        try {
            initialHandles.filter(ProcessHandle::isAlive).forEach(ProcessHandle::destroy)
            ownedPgid?.let { pgid -> native.process.kill(-pgid, NativeConstants.SIGTERM) }
            awaitGroupAndHandles(owned, ownedPgid, initialHandles, timeout, native, interruption)

            if (hasLivingTargets(owned, ownedPgid, initialHandles, native)) {
                val killStart = System.nanoTime()
                val killTimeoutNanos = timeout.toNanos()
                val killDeadline = killStart + killTimeoutNanos
                var liveHandles = initialHandles
                do {
                    liveHandles = (snapshotTree(owned.process) + liveHandles).distinct()
                    liveHandles.filter(ProcessHandle::isAlive).forEach(ProcessHandle::destroyForcibly)
                    ownedPgid?.let { pgid -> native.process.kill(-pgid, NativeConstants.SIGKILL) }
                    awaitStep(owned, ownedPgid, liveHandles, killDeadline, native, interruption)
                } while (hasLivingTargets(owned, ownedPgid, liveHandles, native) && System.nanoTime() - killStart < killTimeoutNanos)
            }

            awaitProcess(owned.process, timeout, interruption)
            check(!owned.process.isAlive && !isGroupAlive(native, ownedPgid)) {
                "Strace process group ${ownedPgid ?: owned.process.pid()} did not retire within ${timeout.toMillis()}ms"
            }
        } finally {
            if (interruption.seen) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun resolveSetsidBinary(): String {
        val usrBin = Path.of("/usr/bin/setsid")
        if (Files.isExecutable(usrBin)) return usrBin.toString()
        val bin = Path.of("/bin/setsid")
        if (Files.isExecutable(bin)) return bin.toString()
        return "setsid"
    }

    private fun awaitOwnedPgid(
        process: Process,
        childPid: Int,
        callerPgid: Int?,
        native: NativeEngine,
    ): Int? {
        if (callerPgid == null || childPid <= 0 || childPid == callerPgid) return null
        val startNanos = System.nanoTime()
        var verified: Int? = null
        while (verified == null) {
            val matches =
                readProcessGroup(native.process.getpgid(childPid)) == childPid ||
                    process
                        .toHandle()
                        .descendants()
                        .anyMatch { descendant -> readProcessGroup(native.process.getpgid(descendant.pid().toInt())) == childPid }
            if (matches || (!process.isAlive && isGroupAlive(native, childPid))) {
                verified = childPid
            } else if (!process.isAlive || System.nanoTime() - startNanos >= PGID_SETTLE_TIMEOUT_NANOS) {
                break
            } else {
                LockSupport.parkNanos(POLL_STEP_NANOS)
            }
        }
        return verified
    }

    private fun snapshotTree(process: Process): List<ProcessHandle> {
        val root = process.toHandle()
        return root.snapshotDescendants().asReversed() + root
    }

    private fun readProcessGroup(result: LinuxNative.SyscallResult<Long, *>): Int? {
        return (result as? LinuxNative.SyscallResult.Success)?.value?.toInt()
    }

    private fun isGroupAlive(
        native: NativeEngine,
        ownedPgid: Int?,
    ): Boolean {
        val pgid = ownedPgid ?: return false
        return when (val probe = native.process.kill(-pgid, 0)) {
            is LinuxNative.SyscallResult.Success -> true
            is LinuxNative.SyscallResult.Error -> probe.errno != NativeConstants.ESRCH
        }
    }

    private fun hasLivingTargets(
        owned: OwnedStraceProcess,
        ownedPgid: Int?,
        handles: List<ProcessHandle>,
        native: NativeEngine,
    ): Boolean {
        return owned.process.isAlive || handles.any(ProcessHandle::isAlive) || isGroupAlive(native, ownedPgid)
    }

    private fun awaitGroupAndHandles(
        owned: OwnedStraceProcess,
        ownedPgid: Int?,
        handles: List<ProcessHandle>,
        timeout: Duration,
        native: NativeEngine,
        interruption: CleanupInterruption,
    ) {
        val deadline = System.nanoTime() + timeout.toNanos()
        awaitEach(handles, timeout, interruption)
        while (hasLivingTargets(owned, ownedPgid, handles, native) && System.nanoTime() < deadline) {
            awaitStep(owned, ownedPgid, handles, deadline, native, interruption)
        }
    }

    private fun awaitStep(
        owned: OwnedStraceProcess,
        ownedPgid: Int?,
        handles: List<ProcessHandle>,
        deadline: Long,
        native: NativeEngine,
        interruption: CleanupInterruption,
    ) {
        awaitEach(handles, Duration.ofMillis(1), interruption)
        val remaining = deadline - System.nanoTime()
        if (remaining > 0L && hasLivingTargets(owned, ownedPgid, handles, native)) {
            val parkNanos = minOf(remaining, GROUP_POLL_STEP_NANOS)
            LockSupport.parkNanos(parkNanos)
            if (Thread.interrupted()) {
                interruption.seen = true
            }
        }
    }

    private fun awaitEach(
        handles: List<ProcessHandle>,
        timeout: Duration,
        interruption: CleanupInterruption,
    ) {
        val deadline = System.nanoTime() + timeout.toNanos()
        handles.forEach { awaitHandle(it, deadline, interruption) }
    }

    private fun awaitHandle(
        handle: ProcessHandle,
        deadline: Long,
        interruption: CleanupInterruption,
    ) {
        while (handle.isAlive) {
            val remaining = deadline - System.nanoTime()
            if (remaining <= 0) return
            val waitResult =
                try {
                    handle.onExit().get(remaining, TimeUnit.NANOSECONDS)
                    true
                } catch (_: InterruptedException) {
                    interruption.seen = true
                    true
                } catch (_: TimeoutException) {
                    false
                } catch (_: ExecutionException) {
                    false
                }
            if (!waitResult) return
        }
    }

    private fun awaitProcess(
        process: Process,
        timeout: Duration,
        interruption: CleanupInterruption,
    ) {
        val deadline = System.nanoTime() + timeout.toNanos()
        while (process.isAlive) {
            val remaining = deadline - System.nanoTime()
            if (remaining <= 0) return
            try {
                if (!process.waitFor(remaining, TimeUnit.NANOSECONDS)) return
            } catch (_: InterruptedException) {
                interruption.seen = true
            }
        }
    }

    private class CleanupInterruption(
        var seen: Boolean,
    )
}
