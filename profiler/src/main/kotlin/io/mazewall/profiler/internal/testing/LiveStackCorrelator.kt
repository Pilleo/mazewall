package io.mazewall.profiler.internal.testing

import io.mazewall.platform.engine.LinuxNative
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Reads OS thread names (`/proc/self/task/<tid>/comm`) and captures bounded Java stack traces
 * on a dedicated bypass-registered daemon thread so frozen `seccomp_unotify` targets reveal exact call sites.
 */
internal object LiveStackCorrelator {
    private const val DEFAULT_CAPTURE_TIMEOUT_MS = 50L
    private const val CARRIER_MARKER = "/runnable@"
    private const val MAX_CARRIER_STOP_CHARS = " ,"
    private val queue = LinkedBlockingQueue<SampleRequest>()
    private val lifecycleLock = Any()
    private val bypassedHousekeepingTids: MutableSet<Int> =
        java.util.concurrent.ConcurrentHashMap
            .newKeySet()
    private val jvmHousekeepingCommRegex =
        Regex(
            "^(G1.*|GC Thread.*|ZGC.*|Shenandoah.*|C1 Compiler.*|C2 Compiler.*|VM Thread.*|" +
                "Service Thread.*|Monitor Deflat.*|JFR.*|Reference Handl.*|Finalizer|Common-Cleaner.*|" +
                "Signal Dispatch.*|Notification Th.*|Attach Listener.*)$",
        )

    @Volatile
    private var samplerThread: Thread? = null

    @Volatile
    private var samplerTid: Int = -1

    fun readOsThreadComm(tid: Int): String? {
        val comm = readRawTaskComm(tid)
        if (comm != null && jvmHousekeepingCommRegex.matches(comm) && bypassedHousekeepingTids.add(tid)) {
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
                    if (jvmHousekeepingCommRegex.matches(comm)) {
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

    private fun readRawTaskComm(tid: Int): String? {
        if (tid <= 0) return null
        return try {
            Files.readString(Path.of("/proc/self/task/$tid/comm")).trim().ifEmpty { null }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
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

    fun ensureSamplerStarted(): Int {
        val readyToAwait: CompletableFuture<Int>
        val cached =
            synchronized(lifecycleLock) {
                val existing = samplerThread
                if (existing != null && existing.isAlive && samplerTid > 0) {
                    return samplerTid
                }
                val ready = CompletableFuture<Int>()
                val thread =
                    Thread
                        .ofPlatform()
                        .daemon(true)
                        .inheritInheritableThreadLocals(false)
                        .name("mazewall-test-stack-sampler")
                        .start { runSamplerLoop(ready) }
                samplerThread = thread
                readyToAwait = ready
                -1
            }
        if (cached > 0) return cached
        val tid = readyToAwait.get(SAMPLER_START_TIMEOUT_SEC, TimeUnit.SECONDS)
        samplerTid = tid
        return tid
    }

    fun captureStackTrace(
        target: Thread?,
        timeoutMs: Long = DEFAULT_CAPTURE_TIMEOUT_MS,
    ): List<StackTraceElement> {
        if (target == null) return emptyList()
        val activeSampler = samplerThread
        if (activeSampler == null || !activeSampler.isAlive) {
            return target.stackTrace.toList()
        }
        val req = SampleRequest(target, CompletableFuture())
        queue.offer(req)
        return try {
            req.result.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            emptyList()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            emptyList()
        } catch (_: ExecutionException) {
            emptyList()
        }
    }

    internal class ResolvedUnregisteredThread(
        val thread: Thread,
        val stackTrace: List<StackTraceElement>,
    )

    /**
     * Resolves a unique live platform [Thread] whose name equals [osThreadName] without triggering a
     * stop-the-world safepoint (`Thread.getAllStackTraces`). Returns `null` if [osThreadName] is blank,
     * potentially truncated by Linux's 15-char `/proc/self/task/<tid>/comm` limit, or matches != 1 thread.
     */
    internal fun findUniqueUnregisteredPlatformThread(
        osThreadName: String?,
        excludedThreads: Set<Thread> = emptySet(),
    ): Thread? {
        if (osThreadName.isNullOrBlank() || osThreadName.length >= LINUX_COMM_MAX_LEN) return null
        val root = rootThreadGroup() ?: return null
        val threads = snapshotPlatformThreads(root)
        var matched: Thread? = null
        var duplicate = false
        for (candidate in threads) {
            if (candidate != null && isEligibleUnregisteredPlatformThread(candidate, excludedThreads) && candidate.name == osThreadName) {
                if (matched != null && matched !== candidate) {
                    duplicate = true
                    break
                }
                matched = candidate
            }
        }
        return if (duplicate) null else matched
    }

    /**
     * Resolves an unregistered live platform thread and optionally captures its stack trace.
     *
     * For non-truncated names (`< 15` chars), requires an exact unique name match.
     * For Linux 15-char truncated `comm` values (`== 15` chars, e.g. `reactor-http-ep`), matches alive
     * unbound platform threads whose name starts with [osThreadName]; when multiple pool workers share the
     * prefix, samples their stacks and picks the unique thread NOT parked in an idle wait/selector frame.
     */
    internal fun resolveUnregisteredPlatformThread(
        osThreadName: String?,
        excludedThreads: Set<Thread> = emptySet(),
        captureStack: Boolean = true,
    ): ResolvedUnregisteredThread? {
        if (osThreadName.isNullOrBlank()) return null
        return if (osThreadName.length < LINUX_COMM_MAX_LEN) {
            val thread = findUniqueUnregisteredPlatformThread(osThreadName, excludedThreads) ?: return null
            val stack = if (captureStack) captureStackTrace(thread) else emptyList()
            ResolvedUnregisteredThread(thread, stack)
        } else if (osThreadName.length == LINUX_COMM_MAX_LEN) {
            resolveTruncatedCommPlatformThread(osThreadName, excludedThreads, captureStack)
        } else {
            null
        }
    }

    fun stopSamplerForShutdown() {
        val toJoin: Thread?
        synchronized(lifecycleLock) {
            toJoin = samplerThread
            samplerThread = null
            samplerTid = -1
        }
        if (toJoin != null) {
            toJoin.interrupt()
            try {
                toJoin.join(SAMPLER_JOIN_TIMEOUT_MS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        bypassedHousekeepingTids.clear()
        queue.clear()
    }

    private fun resolveTruncatedCommPlatformThread(
        osThreadName: String,
        excludedThreads: Set<Thread>,
        captureStack: Boolean,
    ): ResolvedUnregisteredThread? {
        val root = rootThreadGroup() ?: return null
        val threads = snapshotPlatformThreads(root)
        val candidates = ArrayList<Thread>()
        for (candidate in threads) {
            if (candidate != null && isEligibleUnregisteredPlatformThread(candidate, excludedThreads) && candidate.name.startsWith(osThreadName)) {
                candidates += candidate
            }
        }
        return when {
            candidates.isEmpty() -> null
            candidates.size == 1 -> {
                val single = candidates[0]
                val stack = if (captureStack) captureStackTrace(single) else emptyList()
                ResolvedUnregisteredThread(single, stack)
            }
            !captureStack -> null
            else -> disambiguateActivePlatformThread(candidates)
        }
    }

    private fun disambiguateActivePlatformThread(candidates: List<Thread>): ResolvedUnregisteredThread? {
        var active: ResolvedUnregisteredThread? = null
        var ambiguous = false
        for (candidate in candidates) {
            val stack = captureStackTrace(candidate)
            val top = stack.firstOrNull()
            if (top != null && !isIdlePlatformWaitFrame(top)) {
                if (active != null) {
                    ambiguous = true
                    break
                }
                active = ResolvedUnregisteredThread(candidate, stack)
            }
        }
        return if (ambiguous) null else active
    }

    private fun isEligibleUnregisteredPlatformThread(
        candidate: Thread,
        excludedThreads: Set<Thread>,
    ): Boolean = !candidate.isVirtual && candidate.isAlive && candidate !in excludedThreads

    private fun isIdlePlatformWaitFrame(top: StackTraceElement): Boolean = top.methodName in IDLE_PLATFORM_WAIT_METHODS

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

    private fun runSamplerLoop(ready: CompletableFuture<Int>) {
        val tid =
            LinuxNative
                .snapshot()
                .process
                .gettid()
                .value
        ready.complete(tid)
        while (!Thread.currentThread().isInterrupted) {
            val req =
                try {
                    queue.take()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            req.result.complete(req.target.stackTrace.toList())
        }
    }

    private class SampleRequest(
        val target: Thread,
        val result: CompletableFuture<List<StackTraceElement>>,
    )

    private val IDLE_PLATFORM_WAIT_METHODS =
        setOf(
            "epollWait",
            "epollWait0",
            "poll",
            "poll0",
            "kevent",
            "park",
            "wait",
            "wait0",
            "sleep0",
        )

    private const val LINUX_COMM_MAX_LEN = 15
    private const val MIN_THREAD_ENUM_CAPACITY = 32
    private const val THREAD_ENUM_SLACK = 16
    private const val MAX_ENUM_ATTEMPTS = 4
    private const val SAMPLER_START_TIMEOUT_SEC = 5L
    private const val SAMPLER_JOIN_TIMEOUT_MS = 1_000L
}
