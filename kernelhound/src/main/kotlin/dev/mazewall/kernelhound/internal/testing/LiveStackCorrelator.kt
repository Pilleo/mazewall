package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Syscall
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Reads OS thread names (`/proc/self/task/<tid>/comm`) and captures bounded Java stack traces
 * on a dedicated bypass-registered daemon thread so frozen `seccomp_unotify` targets reveal exact call sites.
 */
internal object LiveStackCorrelator {
    internal const val LINUX_COMM_MAX_LEN = 15
    private const val DEFAULT_CAPTURE_TIMEOUT_MS = 50L
    private const val SAMPLE_QUEUE_CAPACITY = 256
    private const val SAMPLER_THREAD_NAME = "mazewall-test-stack-sampler"
    private const val CARRIER_MARKER = "/runnable@"
    private const val MAX_CARRIER_STOP_CHARS = " ,"
    private val queue = ArrayBlockingQueue<SampleRequest>(SAMPLE_QUEUE_CAPACITY)
    private val lifecycleLock = Any()
    private val bypassedHousekeepingTids: MutableSet<Int> =
        java.util.concurrent.ConcurrentHashMap
            .newKeySet()
    private val jvmHousekeepingCommRegex =
        Regex(
            "^(G1.*|GC Thread.*|ZGC.*|Shenandoah.*|C1 Compiler.*|C2 Compiler.*|VM Thread.*|VM Periodic Ta.*|" +
                "Service Thread.*|Monitor Deflat.*|JFR.*|Reference Handl.*|Finalizer|Common-Cleaner.*|" +
                "Signal Dispatch.*|Notification Th.*|Attach Listener.*|MasterPoller|Read-Poller(-[0-9]+)?|Write-Poller(-[0-9]+)?|" +
                "mazewall-subpro.*|mazewall-test-d.*)$",
        )

    private var state: SamplerState = SamplerState.Idle

    internal fun isHousekeepingComm(comm: String): Boolean = jvmHousekeepingCommRegex.matches(comm)

    internal fun samplerQueueSize(): Int = queue.size

    internal fun currentSamplerTidForTest(): Int = synchronized(lifecycleLock) { (state as? SamplerState.Running)?.tid ?: -1 }

    internal fun resetForTest() {
        stopSamplerForShutdown()
    }

    fun readOsThreadComm(tid: Int): String? {
        val comm = readRawTaskComm(tid)
        if (comm != null && isHousekeepingComm(comm) && bypassedHousekeepingTids.add(tid)) {
            TestProfilerRuntime.registerBypassTid(tid, enabled = true)
        }
        return comm
    }

    fun discoverJvmHousekeepingTids(): Set<Int> {
        val discovered = LinkedHashSet<Int>()
        try {
            Files.list(Path.of("/proc/self/task")).use { entries ->
                entries.forEach { entry ->
                    val tid = entry.fileName?.toString()?.toIntOrNull() ?: return@forEach
                    val comm = readRawTaskComm(tid) ?: return@forEach
                    if (isHousekeepingComm(comm)) {
                        bypassedHousekeepingTids.add(tid)
                        discovered.add(tid)
                    }
                }
            }
        } catch (_: IOException) {
            return discovered
        } catch (_: SecurityException) {
            return discovered
        }
        return discovered
    }

    /** Extracts the carrier platform thread name from HotSpot's `VirtualThread.toString()` when mounted. */
    fun parseCarrierName(virtualThreadToString: String): String? {
        val markerIdx = virtualThreadToString.indexOf(CARRIER_MARKER)
        if (markerIdx < 0) return null
        val start = markerIdx + CARRIER_MARKER.length
        var end = start
        while (end < virtualThreadToString.length && virtualThreadToString[end] !in MAX_CARRIER_STOP_CHARS) {
            end++
        }
        return if (end > start) virtualThreadToString.substring(start, end) else null
    }

    fun ensureSamplerStarted(): Int =
        startSamplerInternal(
            tidProvider = {
                LinuxNative
                    .snapshot()
                    .process
                    .gettid()
                    .value
            },
            onBeforeTake = null,
        )

    internal fun startSamplerWithTidProvider(tidProvider: () -> Int): Int = startSamplerInternal(tidProvider, onBeforeTake = null)

    internal fun startSamplerForTest(
        tidProvider: () -> Int,
        onBeforeTake: (() -> Unit)? = null,
    ): Int = startSamplerInternal(tidProvider, onBeforeTake)

    fun captureStackTrace(
        target: Thread?,
        timeoutMs: Long = DEFAULT_CAPTURE_TIMEOUT_MS,
    ): List<StackTraceElement> {
        if (target == null) return emptyList()
        val req = SampleRequest(target, CompletableFuture())
        val outcome =
            synchronized(lifecycleLock) {
                when (val current = state) {
                    is SamplerState.ShuttingDown -> EnqueueOutcome.DROP
                    SamplerState.Idle -> EnqueueOutcome.FALLBACK_DIRECT
                    is SamplerState.Starting -> EnqueueOutcome.FALLBACK_DIRECT
                    is SamplerState.Running ->
                        when {
                            !current.thread.isAlive || current.tid <= 0 -> EnqueueOutcome.FALLBACK_DIRECT
                            queue.offer(req) -> EnqueueOutcome.QUEUED
                            else -> EnqueueOutcome.DROP
                        }
                }
            }
        return when (outcome) {
            EnqueueOutcome.FALLBACK_DIRECT -> target.stackTrace.toList()
            EnqueueOutcome.DROP -> emptyList()
            EnqueueOutcome.QUEUED -> awaitSampleResult(queue, req, timeoutMs)
        }
    }

    internal class ResolvedUnregisteredThread(
        val thread: Thread,
        val stackTrace: List<StackTraceElement>,
    )

    internal sealed interface UnregisteredThreadResolution {
        data class Unique(
            val resolved: ResolvedUnregisteredThread,
        ) : UnregisteredThreadResolution

        data class AmbiguousPool(
            val candidates: List<ResolvedUnregisteredThread>,
        ) : UnregisteredThreadResolution

        data object Unresolved : UnregisteredThreadResolution
    }

    /**
     * Resolves a unique live platform [Thread] whose name equals [osThreadName] without triggering a
     * stop-the-world safepoint (`Thread.getAllStackTraces`). Returns `null` if [osThreadName] is blank,
     * potentially truncated by Linux's 15-char `/proc/self/task/<tid>/comm` limit, or matches != 1 thread.
     */
    internal fun findUniqueUnregisteredPlatformThread(
        osThreadName: String?,
        excludedThreads: Set<Thread> = emptySet(),
        trappedSyscall: Syscall? = null,
        excludedThreadNames: Set<String> = emptySet(),
    ): Thread? {
        if (osThreadName.isNullOrBlank() || osThreadName.length >= LINUX_COMM_MAX_LEN) return null
        return findUniquePlatformThreadByExactName(osThreadName, excludedThreads, excludedThreadNames, trappedSyscall)
    }

    /**
     * Resolves an unregistered live platform thread by its exact full Java name (bypassing Linux's
     * 15-char `comm` gate when [ActiveTaskRegistry] already validated the full carrier name).
     */
    internal fun resolvePlatformThreadByExactName(
        fullThreadName: String,
        excludedThreads: Set<Thread> = emptySet(),
        captureStack: Boolean = true,
        trappedSyscall: Syscall? = null,
    ): ResolvedUnregisteredThread? {
        if (fullThreadName.isBlank()) return null
        val thread = findUniquePlatformThreadByExactName(fullThreadName, excludedThreads, emptySet(), trappedSyscall) ?: return null
        val stack = if (captureStack) captureStackTrace(thread) else emptyList()
        return ResolvedUnregisteredThread(thread, stack)
    }

    /**
     * Resolves an unregistered live platform thread and optionally captures its stack trace.
     *
     * For non-truncated names (`< 15` chars), requires an exact unique name match.
     * For Linux 15-char truncated `comm` values (`== 15` chars, e.g. `reactor-http-ep`), matches alive
     * unbound platform threads whose name starts with [osThreadName]; when multiple pool workers share the
     * prefix, samples their stacks and disambiguates using [trappedSyscall], thread state, and native/FFM frames.
     */
    internal fun resolveUnregisteredPlatformThread(
        osThreadName: String?,
        excludedThreads: Set<Thread> = emptySet(),
        captureStack: Boolean = true,
        trappedSyscall: Syscall? = null,
        excludedThreadNames: Set<String> = emptySet(),
    ): ResolvedUnregisteredThread? =
        when (val outcome = resolveUnregisteredPlatformThreadOutcome(osThreadName, excludedThreads, captureStack, trappedSyscall, excludedThreadNames)) {
            is UnregisteredThreadResolution.Unique -> outcome.resolved
            is UnregisteredThreadResolution.AmbiguousPool,
            UnregisteredThreadResolution.Unresolved,
            -> null
        }

    /**
     * Checks without stack sampling whether any alive unbound platform thread whose name starts with
     * [osName] matches [regex]. Used to avoid dropping custom full-name regexes on 15-char Linux `comm`.
     */
    internal fun hasMatchingUnboundThreadPrefix(
        osName: String,
        regex: Regex,
        excludeThreads: Set<Thread> = emptySet(),
        excludedThreadNames: Set<String> = emptySet(),
    ): Boolean {
        if (osName.isBlank()) return false
        val root = rootThreadGroup() ?: return false
        val threads = snapshotPlatformThreads(root)
        return threads.any { candidate ->
            candidate != null &&
                isEligibleUnregisteredPlatformThread(candidate, excludeThreads, excludedThreadNames) &&
                candidate.name.startsWith(osName) &&
                regex.matches(candidate.name)
        }
    }

    /**
     * Returns `true` iff at least one alive unbound platform thread shares [osName] and every such
     * eligible thread matches [includeRegex] without matching [excludeRegex]. Used to fail closed
     * when concurrent activity prevents Phase 2 from picking a single worker on a 15-char pool.
     */
    internal fun allUnboundPrefixThreadsMonitored(
        osName: String,
        includeRegex: Regex,
        excludeRegex: Regex,
        excludeThreads: Set<Thread> = emptySet(),
        excludedThreadNames: Set<String> = emptySet(),
    ): Boolean {
        val root = if (osName.isNotBlank()) rootThreadGroup() else null
        if (root == null) return false
        var matchedAny = false
        for (candidate in snapshotPlatformThreads(root)) {
            if (candidate == null ||
                !isEligibleUnregisteredPlatformThread(candidate, excludeThreads, excludedThreadNames) ||
                !candidate.name.startsWith(osName)
            ) {
                continue
            }
            if (!includeRegex.matches(candidate.name) || excludeRegex.matches(candidate.name)) {
                return false
            }
            matchedAny = true
        }
        return matchedAny
    }

    internal fun isThreadStateEligible(
        state: Thread.State,
        trappedSyscall: Syscall? = null,
    ): Boolean = LiveStackFrameClassifier.checkThreadStateEligible(state, trappedSyscall)

    internal fun isIdlePlatformWaitFrame(
        top: StackTraceElement,
        trappedSyscall: Syscall? = null,
    ): Boolean = LiveStackFrameClassifier.checkIdlePlatformWaitFrame(top, trappedSyscall)

    internal fun selectUniqueActiveCandidate(
        candidates: List<ResolvedUnregisteredThread>,
        trappedSyscall: Syscall? = null,
    ): ResolvedUnregisteredThread? =
        when (val outcome = selectActiveCandidateOutcome(candidates, trappedSyscall, allowAmbiguousPool = false)) {
            is UnregisteredThreadResolution.Unique -> outcome.resolved
            is UnregisteredThreadResolution.AmbiguousPool,
            UnregisteredThreadResolution.Unresolved,
            -> null
        }

    internal fun selectActiveCandidateOutcome(
        candidates: List<ResolvedUnregisteredThread>,
        trappedSyscall: Syscall? = null,
        allowAmbiguousPool: Boolean = true,
    ): UnregisteredThreadResolution {
        val nonIdle =
            candidates.filter { cand ->
                val effectiveTop = LiveStackFrameClassifier.effectiveSyscallEntryFrame(cand.stackTrace)
                effectiveTop != null && !isIdlePlatformWaitFrame(effectiveTop, trappedSyscall)
            }
        val familyMatches = nonIdle.filter { LiveStackFrameClassifier.matchesSyscallNativeFamily(it.stackTrace[0], trappedSyscall) }
        val compatibleNonIdle = nonIdle.filterNot { LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(it.stackTrace[0], trappedSyscall) }
        val nativeMatches =
            compatibleNonIdle.filter {
                it.stackTrace[0].isNativeMethod || LiveStackFrameClassifier.isInFfmDowncall(it.stackTrace)
            }
        val unique =
            when {
                familyMatches.size == 1 -> familyMatches[0]
                familyMatches.size > 1 -> null
                nativeMatches.size == 1 -> nativeMatches[0]
                nativeMatches.size > 1 -> null
                compatibleNonIdle.size == 1 -> compatibleNonIdle[0]
                else -> null
            }
        return when {
            unique != null -> UnregisteredThreadResolution.Unique(unique)
            allowAmbiguousPool && compatibleNonIdle.size >= 2 -> UnregisteredThreadResolution.AmbiguousPool(compatibleNonIdle)
            else -> UnregisteredThreadResolution.Unresolved
        }
    }

    fun stopSamplerForShutdown() {
        val toJoin: Thread?
        val inFlightFuture: CompletableFuture<Int>?
        val drained: List<SampleRequest>
        val shutdownToken: SamplerState.ShuttingDown
        var existingShutdown: CompletableFuture<Unit>? = null
        synchronized(lifecycleLock) {
            val current = state
            if (current is SamplerState.ShuttingDown) {
                existingShutdown = current.done
                toJoin = null
                inFlightFuture = null
                shutdownToken = current
                drained = emptyList()
            } else {
                toJoin = (current as? SamplerState.Starting)?.thread ?: (current as? SamplerState.Running)?.thread
                inFlightFuture = (current as? SamplerState.Starting)?.ready
                shutdownToken = SamplerState.ShuttingDown()
                state = shutdownToken
                drained = drainQueueLocked(queue)
            }
        }
        if (existingShutdown != null) {
            awaitShutdownQuietly(existingShutdown)
            return
        }
        inFlightFuture?.cancel(false)
        cancelRequests(drained)
        try {
            if (toJoin != null) {
                toJoin.interrupt()
                try {
                    toJoin.join(SAMPLER_JOIN_TIMEOUT_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        } finally {
            val trailing: List<SampleRequest>
            synchronized(lifecycleLock) {
                trailing = drainQueueLocked(queue)
                bypassedHousekeepingTids.clear()
                if (state === shutdownToken) {
                    state = SamplerState.Idle
                }
            }
            cancelRequests(trailing)
            shutdownToken.done.complete(Unit)
        }
    }

    private fun startSamplerInternal(
        tidProvider: () -> Int,
        onBeforeTake: (() -> Unit)?,
    ): Int {
        val readyToAwait: CompletableFuture<Int> =
            synchronized(lifecycleLock) {
                when (val current = state) {
                    is SamplerState.ShuttingDown -> error("LiveStackCorrelator sampler is shutting down")
                    is SamplerState.Running ->
                        if (current.thread.isAlive && current.tid > 0) {
                            return current.tid
                        } else {
                            spawnSamplerLocked(tidProvider, onBeforeTake)
                        }
                    is SamplerState.Starting ->
                        if (current.thread.isAlive) {
                            current.ready
                        } else {
                            spawnSamplerLocked(tidProvider, onBeforeTake)
                        }
                    SamplerState.Idle -> spawnSamplerLocked(tidProvider, onBeforeTake)
                }
            }
        return awaitSamplerReady(readyToAwait)
    }

    private fun spawnSamplerLocked(
        tidProvider: () -> Int,
        onBeforeTake: (() -> Unit)?,
    ): CompletableFuture<Int> {
        val ready = CompletableFuture<Int>()
        val thread =
            Thread
                .ofPlatform()
                .daemon(true)
                .inheritInheritableThreadLocals(false)
                .name(SAMPLER_THREAD_NAME)
                .unstarted { runSamplerLoop(ready, tidProvider, onBeforeTake) }
        state = SamplerState.Starting(thread, ready)
        var started = false
        try {
            thread.start()
            started = true
        } finally {
            if (!started) {
                val _ = clearAttemptLocked(ready)
            }
        }
        return ready
    }

    private fun awaitSamplerReady(readyToAwait: CompletableFuture<Int>): Int =
        try {
            readyToAwait.get(SAMPLER_START_TIMEOUT_SEC, TimeUnit.SECONDS)
        } catch (t: TimeoutException) {
            clearFailedAttempt(readyToAwait, interruptThread = true)
            throw t
        } catch (t: InterruptedException) {
            Thread.currentThread().interrupt()
            throw t
        } catch (t: ExecutionException) {
            clearFailedAttempt(readyToAwait, interruptThread = false)
            throw t
        } catch (t: CancellationException) {
            clearFailedAttempt(readyToAwait, interruptThread = false)
            throw t
        }

    private fun clearAttemptLocked(failedFuture: CompletableFuture<Int>): Pair<Thread, List<SampleRequest>>? {
        val current = state
        return if (current is SamplerState.Starting && current.ready === failedFuture) {
            state = SamplerState.Idle
            current.thread to drainQueueLocked(queue)
        } else {
            null
        }
    }

    private fun clearFailedAttempt(
        failedFuture: CompletableFuture<Int>,
        interruptThread: Boolean,
    ) {
        val cleared = synchronized(lifecycleLock) { clearAttemptLocked(failedFuture) }
        if (cleared != null) {
            if (interruptThread) cleared.first.interrupt()
            cancelRequests(cleared.second)
        }
    }

    private fun runSamplerLoop(
        ready: CompletableFuture<Int>,
        tidProvider: () -> Int,
        onBeforeTake: (() -> Unit)?,
    ) {
        val current = Thread.currentThread()
        try {
            val tid = resolveSamplerTidOrFail(ready, tidProvider) ?: return
            if (!transitionToRunning(current, ready, tid)) {
                ready.cancel(false)
                return
            }
            ready.complete(tid)
            drainSamplerQueue(queue, onBeforeTake)
        } finally {
            cancelRequests(releaseSamplerOwnership(current))
        }
    }

    private fun resolveSamplerTidOrFail(
        ready: CompletableFuture<Int>,
        tidProvider: () -> Int,
    ): Int? {
        var tid = -1
        val failure = FailureBoundary.captureThrowable { tid = tidProvider() }
        if (failure != null) {
            clearFailedAttempt(ready, interruptThread = false)
            ready.completeExceptionally(failure)
            if (failure is Error) throw failure
            return null
        }
        if (tid <= 0) {
            clearFailedAttempt(ready, interruptThread = false)
            ready.completeExceptionally(IllegalStateException("Invalid sampler tid: $tid"))
            return null
        }
        return tid
    }

    private fun transitionToRunning(
        current: Thread,
        ready: CompletableFuture<Int>,
        tid: Int,
    ): Boolean =
        synchronized(lifecycleLock) {
            val cur = state
            if (cur is SamplerState.Starting && cur.thread === current && cur.ready === ready) {
                state = SamplerState.Running(current, tid)
                true
            } else {
                false
            }
        }

    private fun releaseSamplerOwnership(current: Thread): List<SampleRequest> =
        synchronized(lifecycleLock) {
            val owner =
                when (val cur = state) {
                    is SamplerState.Starting -> cur.thread
                    is SamplerState.Running -> cur.thread
                    SamplerState.Idle, is SamplerState.ShuttingDown -> null
                }
            if (owner === current) {
                state = SamplerState.Idle
                drainQueueLocked(queue)
            } else {
                emptyList()
            }
        }
}

private fun awaitShutdownQuietly(done: CompletableFuture<Unit>) {
    try {
        done.get(SAMPLER_JOIN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    } catch (_: TimeoutException) {
        // Bounded wait; do not clobber the owning shutdown caller's state.
    } catch (_: ExecutionException) {
        // Primary shutdown caller already observed its own failure.
    }
}

private fun drainQueueLocked(queue: ArrayBlockingQueue<SampleRequest>): List<SampleRequest> {
    if (queue.isEmpty()) return emptyList()
    val drained = ArrayList<SampleRequest>(queue.size)
    queue.drainTo(drained)
    return drained
}

private fun cancelRequests(requests: List<SampleRequest>) {
    for (pending in requests) pending.result.cancel(false)
}

private fun awaitSampleResult(
    queue: ArrayBlockingQueue<SampleRequest>,
    req: SampleRequest,
    timeoutMs: Long,
): List<StackTraceElement> =
    try {
        req.result.get(timeoutMs, TimeUnit.MILLISECONDS)
    } catch (_: TimeoutException) {
        queue.remove(req)
        req.result.cancel(false)
        emptyList()
    } catch (_: InterruptedException) {
        queue.remove(req)
        req.result.cancel(false)
        Thread.currentThread().interrupt()
        emptyList()
    } catch (_: CancellationException) {
        emptyList()
    } catch (_: ExecutionException) {
        emptyList()
    }

private fun drainSamplerQueue(
    queue: ArrayBlockingQueue<SampleRequest>,
    onBeforeTake: (() -> Unit)?,
) {
    while (!Thread.currentThread().isInterrupted) {
        val req =
            try {
                onBeforeTake?.invoke()
                if (Thread.currentThread().isInterrupted) break
                queue.take()
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        if (!req.result.isDone) req.result.complete(req.target.stackTrace.toList())
    }
}

private sealed interface SamplerState {
    data object Idle : SamplerState

    class ShuttingDown(
        val done: CompletableFuture<Unit> = CompletableFuture(),
    ) : SamplerState

    class Starting(
        val thread: Thread,
        val ready: CompletableFuture<Int>,
    ) : SamplerState

    class Running(
        val thread: Thread,
        val tid: Int,
    ) : SamplerState
}

private enum class EnqueueOutcome { FALLBACK_DIRECT, QUEUED, DROP }

private class SampleRequest(
    val target: Thread,
    val result: CompletableFuture<List<StackTraceElement>>,
)

private fun readRawTaskComm(tid: Int): String? {
    if (tid <= 0 || !TestSupervisorLauncher.isLinuxOs()) return null
    val native = LinuxNative.snapshot()
    return NativeArena.ofConfined().use { arena ->
        val pathSeg = arena.allocateFrom("/proc/self/task/$tid/comm")
        val openRes = native.fileSystem.open(pathSeg, OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC), 0)
        if (openRes !is LinuxNative.SyscallResult.Success) return@use null
        val fd = openRes.getFdOrThrow("open /proc/self/task/$tid/comm", FileDescriptorRole.Generic)
        try {
            val buf = arena.allocate(COMM_READ_BYTES)
            val readRes = native.memory.read(fd, buf, COMM_READ_BYTES)
            if (readRes !is LinuxNative.SyscallResult.Success || readRes.value <= 0L) return@use null
            val len = readRes.value.toInt().coerceAtMost(COMM_READ_BYTES.toInt())
            val bytes = ByteArray(len)
            ManagedSegment.copy(buf, 0L, bytes, 0, len)
            String(bytes, StandardCharsets.UTF_8).trim().ifEmpty { null }
        } finally {
            if (fd.isLiveForIo()) fd.close(native.fileSystem)
        }
    }
}

private fun findUniquePlatformThreadByExactName(
    fullName: String,
    excludedThreads: Set<Thread>,
    excludedThreadNames: Set<String>,
    trappedSyscall: Syscall?,
): Thread? {
    val root = rootThreadGroup() ?: return null
    val threads = snapshotPlatformThreads(root)
    var matched: Thread? = null
    var duplicate = false
    for (candidate in threads) {
        if (matchesExactNameCandidate(candidate, fullName, excludedThreads, excludedThreadNames, trappedSyscall)) {
            if (matched != null && matched !== candidate) {
                duplicate = true
                break
            }
            matched = candidate
        }
    }
    return if (duplicate) null else matched
}

internal fun resolveUnregisteredPlatformThreadOutcome(
    osThreadName: String?,
    excludedThreads: Set<Thread> = emptySet(),
    captureStack: Boolean = true,
    trappedSyscall: Syscall? = null,
    excludedThreadNames: Set<String> = emptySet(),
): LiveStackCorrelator.UnregisteredThreadResolution {
    if (osThreadName.isNullOrBlank()) return LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
    return if (osThreadName.length < LiveStackCorrelator.LINUX_COMM_MAX_LEN) {
        val thread =
            LiveStackCorrelator.findUniqueUnregisteredPlatformThread(
                osThreadName = osThreadName,
                excludedThreads = excludedThreads,
                trappedSyscall = trappedSyscall,
                excludedThreadNames = excludedThreadNames,
            ) ?: return LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
        val stack = if (captureStack) LiveStackCorrelator.captureStackTrace(thread) else emptyList()
        LiveStackCorrelator.UnregisteredThreadResolution.Unique(LiveStackCorrelator.ResolvedUnregisteredThread(thread, stack))
    } else if (osThreadName.length == LiveStackCorrelator.LINUX_COMM_MAX_LEN) {
        resolveTruncatedCommPlatformThreadOutcome(osThreadName, excludedThreads, excludedThreadNames, captureStack, trappedSyscall)
    } else {
        LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
    }
}

private fun resolveTruncatedCommPlatformThreadOutcome(
    osThreadName: String,
    excludedThreads: Set<Thread>,
    excludedThreadNames: Set<String>,
    captureStack: Boolean,
    trappedSyscall: Syscall?,
): LiveStackCorrelator.UnregisteredThreadResolution {
    val root = rootThreadGroup() ?: return LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
    val threads = snapshotPlatformThreads(root)
    val candidates = ArrayList<Thread>()
    for (candidate in threads) {
        if (candidate != null &&
            isEligibleUnregisteredPlatformThread(candidate, excludedThreads, excludedThreadNames) &&
            candidate.name.startsWith(osThreadName) &&
            (trappedSyscall == null || LiveStackFrameClassifier.checkThreadStateEligible(candidate.state, trappedSyscall))
        ) {
            candidates += candidate
        }
    }
    return when {
        candidates.isEmpty() -> LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
        candidates.size == 1 -> {
            val single = candidates[0]
            val stack = if (captureStack) LiveStackCorrelator.captureStackTrace(single) else emptyList()
            LiveStackCorrelator.UnregisteredThreadResolution.Unique(LiveStackCorrelator.ResolvedUnregisteredThread(single, stack))
        }
        !captureStack -> LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
        else -> disambiguateActivePlatformThreadOutcome(candidates, trappedSyscall)
    }
}

internal fun disambiguateActivePlatformThreadOutcome(
    candidates: List<Thread>,
    trappedSyscall: Syscall?,
    stackSampler: (Thread) -> List<StackTraceElement> = LiveStackCorrelator::captureStackTrace,
): LiveStackCorrelator.UnregisteredThreadResolution {
    val eligible = ArrayList<LiveStackCorrelator.ResolvedUnregisteredThread>()
    for (candidate in candidates) {
        if (!LiveStackFrameClassifier.checkThreadStateEligible(candidate.state, trappedSyscall)) continue
        val stack = stackSampler(candidate)
        // Pigeonhole soundness: if any eligible candidate failed stack capture, never claim AmbiguousPool or Unique over the remainder.
        if (stack.isEmpty()) return LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
        val effectiveTop = LiveStackFrameClassifier.effectiveSyscallEntryFrame(stack)
        if (effectiveTop != null && !LiveStackFrameClassifier.checkIdlePlatformWaitFrame(effectiveTop, trappedSyscall)) {
            eligible += LiveStackCorrelator.ResolvedUnregisteredThread(candidate, stack)
        }
    }
    return LiveStackCorrelator.selectActiveCandidateOutcome(eligible, trappedSyscall, allowAmbiguousPool = true)
}

private fun matchesExactNameCandidate(
    candidate: Thread?,
    osThreadName: String,
    excludedThreads: Set<Thread>,
    excludedThreadNames: Set<String>,
    trappedSyscall: Syscall?,
): Boolean =
    candidate != null &&
        isEligibleUnregisteredPlatformThread(candidate, excludedThreads, excludedThreadNames) &&
        candidate.name == osThreadName &&
        (trappedSyscall == null || LiveStackFrameClassifier.checkThreadStateEligible(candidate.state, trappedSyscall))

private fun isEligibleUnregisteredPlatformThread(
    candidate: Thread,
    excludedThreads: Set<Thread>,
    excludedThreadNames: Set<String>,
): Boolean =
    !candidate.isVirtual &&
        candidate.isAlive &&
        candidate !in excludedThreads &&
        candidate.name !in excludedThreadNames

private fun rootThreadGroup(): ThreadGroup? {
    var group: ThreadGroup = Thread.currentThread().threadGroup ?: return null
    while (true) {
        group = group.parent ?: break
    }
    return group
}

private fun snapshotPlatformThreads(root: ThreadGroup): Array<Thread?> {
    var capacity = (root.activeCount() + THREAD_ENUM_SLACK).coerceAtLeast(MIN_THREAD_ENUM_CAPACITY)
    var threads = arrayOfNulls<Thread>(capacity)
    var count = root.enumerate(threads, true)
    var attempt = 1
    while (count >= threads.size && attempt < MAX_ENUM_ATTEMPTS) {
        capacity *= 2
        threads = arrayOfNulls(capacity)
        count = root.enumerate(threads, true)
        attempt++
    }
    return if (count < threads.size) threads.copyOf(count) else emptyArray()
}

private const val COMM_READ_BYTES = 32L
private const val MIN_THREAD_ENUM_CAPACITY = 32
private const val THREAD_ENUM_SLACK = 16
private const val MAX_ENUM_ATTEMPTS = 4
private const val SAMPLER_START_TIMEOUT_SEC = 5L
private const val SAMPLER_JOIN_TIMEOUT_MS = 1_000L
