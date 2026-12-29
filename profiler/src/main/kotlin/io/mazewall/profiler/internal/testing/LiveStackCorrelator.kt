package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.syscall.Syscall
import java.io.IOException
import java.nio.charset.StandardCharsets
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
                "Signal Dispatch.*|Notification Th.*|Attach Listener.*|MasterPoller|Read-Poller|Write-Poller|" +
                "mazewall-subpro.*|mazewall-test-d.*)$",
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
            req.result.cancel(false)
            emptyList()
        } catch (_: InterruptedException) {
            req.result.cancel(false)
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
     * prefix, samples their stacks and disambiguates using [trappedSyscall], thread state, and native frames.
     */
    internal fun resolveUnregisteredPlatformThread(
        osThreadName: String?,
        excludedThreads: Set<Thread> = emptySet(),
        captureStack: Boolean = true,
        trappedSyscall: Syscall? = null,
        excludedThreadNames: Set<String> = emptySet(),
    ): ResolvedUnregisteredThread? {
        if (osThreadName.isNullOrBlank()) return null
        return if (osThreadName.length < LINUX_COMM_MAX_LEN) {
            val thread =
                findUniqueUnregisteredPlatformThread(
                    osThreadName = osThreadName,
                    excludedThreads = excludedThreads,
                    trappedSyscall = trappedSyscall,
                    excludedThreadNames = excludedThreadNames,
                ) ?: return null
            val stack = if (captureStack) captureStackTrace(thread) else emptyList()
            ResolvedUnregisteredThread(thread, stack)
        } else if (osThreadName.length == LINUX_COMM_MAX_LEN) {
            resolveTruncatedCommPlatformThread(osThreadName, excludedThreads, excludedThreadNames, captureStack, trappedSyscall)
        } else {
            null
        }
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
    ): Boolean =
        when (state) {
            Thread.State.RUNNABLE -> true
            Thread.State.TIMED_WAITING -> trappedSyscall in SLEEP_SYSCALLS || trappedSyscall in FUTEX_SYSCALLS
            Thread.State.WAITING,
            Thread.State.BLOCKED,
            -> trappedSyscall in FUTEX_SYSCALLS
            Thread.State.NEW,
            Thread.State.TERMINATED,
            -> false
        }

    internal fun isIdlePlatformWaitFrame(
        top: StackTraceElement,
        trappedSyscall: Syscall? = null,
    ): Boolean {
        val frameKey = top.className to top.methodName
        return when {
            frameKey in ALWAYS_IDLE_SELECTOR_FRAMES -> true
            frameKey in FUTEX_WAIT_FRAMES -> trappedSyscall !in FUTEX_SYSCALLS
            frameKey in THREAD_SLEEP_FRAMES -> trappedSyscall !in SLEEP_SYSCALLS
            frameKey in NET_POLL_FRAMES -> trappedSyscall !in POLL_SYSCALLS
            else -> false
        }
    }

    internal fun selectUniqueActiveCandidate(
        candidates: List<ResolvedUnregisteredThread>,
        trappedSyscall: Syscall? = null,
    ): ResolvedUnregisteredThread? {
        val nonIdle =
            candidates.filter { cand ->
                val top = cand.stackTrace.firstOrNull()
                top != null && !isIdlePlatformWaitFrame(top, trappedSyscall)
            }
        val familyMatches = nonIdle.filter { matchesSyscallNativeFamily(it.stackTrace[0], trappedSyscall) }
        val nativeMatches = nonIdle.filter { it.stackTrace[0].isNativeMethod }
        return when {
            familyMatches.size == 1 -> familyMatches[0]
            familyMatches.size > 1 -> null
            nativeMatches.size == 1 -> nativeMatches[0]
            nativeMatches.size > 1 -> null
            nonIdle.size == 1 -> nonIdle[0]
            else -> null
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

    private fun resolveTruncatedCommPlatformThread(
        osThreadName: String,
        excludedThreads: Set<Thread>,
        excludedThreadNames: Set<String>,
        captureStack: Boolean,
        trappedSyscall: Syscall?,
    ): ResolvedUnregisteredThread? {
        val root = rootThreadGroup() ?: return null
        val threads = snapshotPlatformThreads(root)
        val candidates = ArrayList<Thread>()
        for (candidate in threads) {
            if (candidate != null &&
                isEligibleUnregisteredPlatformThread(candidate, excludedThreads, excludedThreadNames) &&
                candidate.name.startsWith(osThreadName) &&
                (trappedSyscall == null || isThreadStateEligible(candidate.state, trappedSyscall))
            ) {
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
            else -> disambiguateActivePlatformThread(candidates, trappedSyscall)
        }
    }

    private fun disambiguateActivePlatformThread(
        candidates: List<Thread>,
        trappedSyscall: Syscall?,
    ): ResolvedUnregisteredThread? {
        val eligible = ArrayList<ResolvedUnregisteredThread>()
        for (candidate in candidates) {
            if (!isThreadStateEligible(candidate.state, trappedSyscall)) continue
            val stack = captureStackTrace(candidate)
            val top = stack.firstOrNull()
            if (top != null && !isIdlePlatformWaitFrame(top, trappedSyscall)) {
                eligible += ResolvedUnregisteredThread(candidate, stack)
            }
        }
        return selectUniqueActiveCandidate(eligible, trappedSyscall)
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
            (trappedSyscall == null || isThreadStateEligible(candidate.state, trappedSyscall))

    private fun matchesSyscallNativeFamily(
        top: StackTraceElement,
        trappedSyscall: Syscall?,
    ): Boolean {
        if (!top.isNativeMethod || trappedSyscall == null) return false
        val frameKey = top.className to top.methodName
        return when {
            trappedSyscall in SLEEP_SYSCALLS -> frameKey in THREAD_SLEEP_FRAMES
            trappedSyscall in POLL_SYSCALLS -> frameKey in NET_POLL_FRAMES
            trappedSyscall in FUTEX_SYSCALLS -> frameKey in FUTEX_WAIT_FRAMES
            else -> false
        }
    }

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
            if (!req.result.isDone) {
                req.result.complete(req.target.stackTrace.toList())
            }
        }
    }

    private class SampleRequest(
        val target: Thread,
        val result: CompletableFuture<List<StackTraceElement>>,
    )

    private val SLEEP_SYSCALLS =
        setOf(
            Syscall.NANOSLEEP,
            Syscall.CLOCK_NANOSLEEP,
        )

    private val POLL_SYSCALLS =
        setOf(
            Syscall.POLL,
            Syscall.PPOLL,
            Syscall.SELECT,
            Syscall.PSELECT6,
        )

    private val FUTEX_SYSCALLS =
        setOf(
            Syscall.FUTEX,
            Syscall.FUTEX_WAITV,
        )

    private val ALWAYS_IDLE_SELECTOR_FRAMES =
        setOf(
            "sun.nio.ch.EPoll" to "wait",
            "io.netty.channel.epoll.Native" to "epollWait",
            "io.netty.channel.epoll.Native" to "epollWait0",
            "io.netty.channel.epoll.Native" to "epollWaitNow",
            "io.netty.channel.epoll.Native" to "epollBusyWait0",
            "io.netty.channel.kqueue.Native" to "keventWait",
            "io.netty.channel.kqueue.Native" to "kevent",
            "sun.nio.ch.KQueue" to "poll",
        )

    private val FUTEX_WAIT_FRAMES =
        setOf(
            "jdk.internal.misc.Unsafe" to "park",
            "java.lang.Object" to "wait0",
            "java.lang.Object" to "wait",
        )

    private val THREAD_SLEEP_FRAMES =
        setOf(
            "java.lang.Thread" to "sleep0",
            "java.lang.Thread" to "sleepNanos0",
        )

    private val NET_POLL_FRAMES =
        setOf(
            "sun.nio.ch.Net" to "poll",
            "sun.nio.ch.Net" to "poll0",
            "sun.nio.ch.Net" to "pollConnect",
            "sun.nio.ch.PollSelectorImpl" to "poll",
        )

    private const val LINUX_COMM_MAX_LEN = 15
    private const val COMM_READ_BYTES = 32L
    private const val MIN_THREAD_ENUM_CAPACITY = 32
    private const val THREAD_ENUM_SLACK = 16
    private const val MAX_ENUM_ATTEMPTS = 4
    private const val SAMPLER_START_TIMEOUT_SEC = 5L
    private const val SAMPLER_JOIN_TIMEOUT_MS = 1_000L
}
