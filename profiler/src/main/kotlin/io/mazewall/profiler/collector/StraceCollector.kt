package io.mazewall.profiler.collector

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.native.LinuxNative
import io.mazewall.platform.native.NativeEngine
import io.mazewall.platform.process.snapshotDescendants
import io.mazewall.profiler.api.IoUringVisibility
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.TraceableWorkload
import io.mazewall.profiler.compiler.StraceLogParser
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.LockSupport

/**
 * Descendant `strace -f` collector. Emits [ProfileObservation]s only.
 *
 * Parent-child ptrace is allowed under Yama `ptrace_scope=1`. This is not an
 * `io_uring` tracer.
 */
internal class StraceCollector(
    private val workloadClass: Class<out TraceableWorkload>? = null,
    private val recordedLog: Path? = null,
) : ProfileCollector {
    private companion object {
        const val WORKLOAD_TIMEOUT_SECONDS = 60L
        val workloadTimeout: Duration = Duration.ofSeconds(WORKLOAD_TIMEOUT_SECONDS)
    }

    override val source: ObservationSource = ObservationSource.STRACE
    private var logText: String? = null

    override fun start() {
        logText = when {
            recordedLog != null -> Files.readString(recordedLog)
            workloadClass != null -> spawnAndRead(workloadClass)
            else -> throw IllegalArgumentException("StraceCollector needs a workload class or a recorded log")
        }
    }

    override fun drain(): CollectorDrain {
        val text = checkNotNull(logText) { "StraceCollector.start() was not called" }
        val parseResult = StraceLogParser.parseWithStats(text)
        val observations = parseResult.observations
        val ioUring = if (observations.any { hasUring(it) }) {
            IoUringVisibility.BLIND
        } else {
            IoUringVisibility.UNSEEN
        }
        return CollectorDrain(
            observations = observations,
            droppedEvents = parseResult.droppedRecords,
            drainComplete = true,
            ioUring = ioUring,
        )
    }

    override fun close() {
        logText = null
    }

    private fun hasUring(obs: ProfileObservation): Boolean =
        obs is ProfileObservation.Syscall &&
            obs.name in setOf("IO_URING_SETUP", "IO_URING_ENTER", "IO_URING_REGISTER")

    @Suppress("ThrowingExceptionFromFinally", "TooGenericExceptionCaught")
    private fun spawnAndRead(workloadClass: Class<out TraceableWorkload>): String {
        var tempLog: Path? = null
        var tempOut: Path? = null
        var tempErr: Path? = null
        var ownedProcess: OwnedStraceProcess? = null
        var primary: Throwable? = null
        try {
            tempLog = Files.createTempFile("strace_prof_", ".log")
            tempOut = Files.createTempFile("strace_prof_", ".out")
            tempErr = Files.createTempFile("strace_prof_", ".err")
            val cmd = listOf(
                "strace",
                "-f",
                "-e",
                "trace=file,network",
                "-o",
                checkNotNull(tempLog).toAbsolutePath().toString(),
                System.getProperty("java.home") + "/bin/java",
                "-cp",
                System.getProperty("java.class.path"),
                "io.mazewall.profiler.strace.StraceWorkloadRunner",
                workloadClass.name,
            )
            ownedProcess = StraceProcessTree.start(cmd, tempOut, tempErr)
            StraceProcessTree.await(ownedProcess, workloadTimeout, "child strace process")
            val exitCode = ownedProcess.process.exitValue()
            if (exitCode != 0) {
                throw IllegalStateException(
                    "Child JVM failed with exit code $exitCode. Stdout: ${Files.readString(checkNotNull(tempOut))}, Stderr: ${Files.readString(checkNotNull(tempErr))}",
                )
            }
            return checkNotNull(tempLog).let { log -> if (Files.exists(log)) Files.readString(log) else "" }
        } catch (failure: Throwable) {
            primary = failure
            throw failure
        } finally {
            runCatching { ownedProcess?.let(StraceProcessTree::terminate) }
                .onFailure { cleanup -> primary?.addSuppressed(cleanup) ?: throw cleanup }
            listOfNotNull(tempLog, tempOut, tempErr).forEach { file ->
                runCatching { Files.deleteIfExists(file) }
                    .onFailure { cleanup -> primary?.addSuppressed(cleanup) ?: throw cleanup }
            }
        }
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
        redirectOut?.let { builder.redirectOutput(it.toFile()) }
        redirectErr?.let { builder.redirectError(it.toFile()) }
        val process = builder.start()
        val childPid = process.pid().toInt()
        val callerPgid = readProcessGroup(native.process.getpgrp())
        val verifiedPgid = awaitOwnedPgid(process, childPid, callerPgid, native)
        return OwnedStraceProcess(process, verifiedPgid)
    }

    // Preserve InterruptedException as the primary failure when forced retirement also throws.
    @Suppress("TooGenericExceptionCaught")
    @Throws(InterruptedException::class)
    fun await(
        owned: OwnedStraceProcess,
        timeout: Duration,
        description: String,
    ) {
        try {
            if (!owned.process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                terminate(owned)
                throw IllegalStateException("$description timed out after ${timeout.toSeconds()}s")
            }
        } catch (interrupted: InterruptedException) {
            try {
                terminate(owned)
            } catch (cleanup: Throwable) {
                interrupted.addSuppressed(cleanup)
            }
            Thread.currentThread().interrupt()
            throw interrupted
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
                val killDeadline = System.nanoTime() + timeout.toNanos()
                do {
                    val liveHandles = (snapshotTree(owned.process) + initialHandles).distinct()
                    liveHandles.filter(ProcessHandle::isAlive).forEach(ProcessHandle::destroyForcibly)
                    ownedPgid?.let { pgid -> native.process.kill(-pgid, NativeConstants.SIGKILL) }
                    awaitStep(owned, ownedPgid, liveHandles, killDeadline, native, interruption)
                } while (hasLivingTargets(owned, ownedPgid, emptyList(), native) && System.nanoTime() < killDeadline)
            }

            awaitProcess(owned.process, timeout, interruption)
            if (owned.process.isAlive || isGroupAlive(native, ownedPgid)) {
                throw IllegalStateException(
                    "Strace process group ${ownedPgid ?: owned.process.pid()} did not retire within ${timeout.toMillis()}ms",
                )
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
        val deadline = System.nanoTime() + PGID_SETTLE_TIMEOUT_NANOS
        while (true) {
            val observed = readProcessGroup(native.process.getpgid(childPid))
            if (observed == childPid) return childPid
            val descendantMatches =
                process
                    .toHandle()
                    .descendants()
                    .anyMatch { descendant -> readProcessGroup(native.process.getpgid(descendant.pid().toInt())) == childPid }
            if (descendantMatches) return childPid
            if (!process.isAlive) {
                return if (isGroupAlive(native, childPid)) childPid else null
            }
            if (System.nanoTime() >= deadline) return null
            LockSupport.parkNanos(POLL_STEP_NANOS)
        }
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
        handles.forEach { handle ->
            while (handle.isAlive) {
                val remaining = deadline - System.nanoTime()
                if (remaining <= 0) return@forEach
                try {
                    handle.onExit().get(remaining, TimeUnit.NANOSECONDS)
                } catch (_: InterruptedException) {
                    interruption.seen = true
                } catch (_: TimeoutException) {
                    return@forEach
                } catch (_: ExecutionException) {
                    return@forEach
                }
            }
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
