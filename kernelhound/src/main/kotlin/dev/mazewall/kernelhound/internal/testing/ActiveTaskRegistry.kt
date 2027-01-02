package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Syscall
import java.lang.ref.WeakReference
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal class TaskCorrelation(
    val scopeId: Long,
    val logicalThreadId: Long,
    val threadName: String,
    val isVirtual: Boolean,
    val isTaskActive: Boolean,
    val stackTrace: List<StackTraceElement>,
    val osThreadName: String?,
    val carrierThreadName: String? = null,
    val ambiguousPoolCandidates: List<LiveStackCorrelator.ResolvedUnregisteredThread> = emptyList(),
) {
    fun withoutStackTrace(): TaskCorrelation =
        TaskCorrelation(
            scopeId = scopeId,
            logicalThreadId = logicalThreadId,
            threadName = threadName,
            isVirtual = isVirtual,
            isTaskActive = isTaskActive,
            stackTrace = emptyList(),
            osThreadName = osThreadName,
            carrierThreadName = carrierThreadName,
            ambiguousPoolCandidates = emptyList(),
        )
}

internal class ScopeRegistration(
    val scopeId: Long,
    private val onClose: () -> Unit,
) : AutoCloseable {
    override fun close() {
        onClose()
    }
}

/**
 * Loom-safe registry mapping active scopes and tasks to platform OS `tid`s and mounted `VirtualThread`s.
 *
 * Platform threads cache `gettid()` in a thread-local; Virtual Threads never cache `gettid()` and are
 * attributed while frozen in `seccomp_unotify` using exact `(tid <-> carrierThreadName)` pairing—or
 * single-candidate 15-char prefix caching when `SCORE_NATIVE_SYSCALL` is verified—avoiding sibling confusion.
 */
internal object ActiveTaskRegistry {
    internal val CURRENT_SCOPE_ID: ScopedValue<Long> = ScopedValue.newInstance()

    private const val NO_SCOPE_ID = 0L
    private const val MAX_SCOPE_NESTING_DEPTH = 64
    private val NOOP_CLOSEABLE = AutoCloseable { /* no-op for non-positive scopeId */ }

    private val nextScopeId = AtomicLong(1L)
    private val activeVirtualCount = AtomicInteger(0)
    private val scopes = ConcurrentHashMap<Long, ScopeState>()
    private val scopeStackLock = Any()
    private val activeScopeStack = ArrayDeque<Long>()
    private val platformBindings = ConcurrentHashMap<Int, ThreadEntry>()
    private val virtualBindings = ConcurrentHashMap<Long, ThreadEntry>()
    private val carriers = CarrierDirectory()
    private val platformTidCache: ThreadLocal<Int?> = ThreadLocal()
    private val localStack: ThreadLocal<ArrayDeque<ThreadEntry>> = ThreadLocal.withInitial { ArrayDeque() }

    fun openScope(): ScopeRegistration {
        val parentScopeId = currentThreadEnclosingScopeId() ?: NO_SCOPE_ID
        val scopeId = nextScopeId.getAndIncrement()
        val openerId = Thread.currentThread().threadId()
        val state = ScopeState(parentScopeId, openerId)
        synchronized(scopeStackLock) {
            scopes[scopeId] = state
            if (parentScopeId != NO_SCOPE_ID) {
                scopes[parentScopeId]?.childScopeIds?.add(scopeId)
            }
            activeScopeStack.addLast(scopeId)
        }
        var entered = false
        val ownerToken =
            try {
                enterTask(scopeId).also { entered = true }
            } finally {
                if (!entered) {
                    synchronized(scopeStackLock) {
                        activeScopeStack.removeLastOccurrence(scopeId)
                        scopes.remove(scopeId)
                        if (parentScopeId != NO_SCOPE_ID) {
                            scopes[parentScopeId]?.childScopeIds?.remove(scopeId)
                        }
                    }
                }
            }
        val closed = AtomicBoolean(false)
        return ScopeRegistration(scopeId) {
            if (closed.compareAndSet(false, true)) {
                state.markClosing()
                ownerToken.close()
                synchronized(scopeStackLock) {
                    activeScopeStack.removeLastOccurrence(scopeId)
                }
            }
        }
    }

    internal fun <T> runInScope(block: (scopeId: Long) -> T): T {
        var openedScopeId = NO_SCOPE_ID
        return try {
            openScope().use { registration ->
                openedScopeId = registration.scopeId
                ScopedValue
                    .where(CURRENT_SCOPE_ID, registration.scopeId)
                    .call(ScopedValue.CallableOp<T, Throwable> { block(registration.scopeId) })
            }
        } finally {
            if (openedScopeId != NO_SCOPE_ID) {
                removeScope(openedScopeId)
            }
        }
    }

    internal fun <T> runInTask(
        scopeId: Long,
        block: () -> T,
    ): T =
        if (scopeId <= NO_SCOPE_ID) {
            block()
        } else {
            ScopedValue
                .where(CURRENT_SCOPE_ID, scopeId)
                .call(
                    ScopedValue.CallableOp<T, Throwable> {
                        enterTask(scopeId).use { block() }
                    },
                )
        }

    fun currentScopeId(useGlobalFallback: Boolean = true): Long = currentThreadEnclosingScopeId() ?: if (useGlobalFallback) latestActiveScopeId() else NO_SCOPE_ID

    internal fun isScopeActive(scopeId: Long): Boolean = scopes[scopeId]?.isActive == true

    fun isWithinScope(
        candidateScopeId: Long,
        targetScopeId: Long,
    ): Boolean {
        var matched = candidateScopeId != NO_SCOPE_ID && candidateScopeId == targetScopeId
        var current = if (matched || candidateScopeId == NO_SCOPE_ID || targetScopeId == NO_SCOPE_ID) NO_SCOPE_ID else candidateScopeId
        var depth = 0
        while (!matched && current != NO_SCOPE_ID && depth < MAX_SCOPE_NESTING_DEPTH) {
            val parent = scopes[current]?.parentScopeId ?: NO_SCOPE_ID
            matched = parent == targetScopeId
            current = parent
            depth++
        }
        return matched
    }

    fun isScopeAffiliated(
        scopeId: Long,
        logicalThreadId: Long,
        tid: Int = -1,
    ): Boolean {
        val state = scopes[scopeId] ?: return false
        return logicalThreadId in state.affiliatedThreads || (tid > 0 && tid in state.affiliatedPlatformTids)
    }

    fun isLogicalThreadActiveInScope(
        scopeId: Long,
        logicalThreadId: Long,
    ): Boolean =
        logicalThreadId > 0L &&
            (
                scopes[scopeId]?.let { it.isActive && it.openerLogicalThreadId == logicalThreadId } == true ||
                    virtualBindings[logicalThreadId]?.anyUnclosedInScope(scopeId, ::isWithinScope) == true ||
                    platformBindings.values.any { entry ->
                        entry.binding.logicalThreadId == logicalThreadId && entry.anyUnclosedInScope(scopeId, ::isWithinScope)
                    }
            )

    fun removeScope(scopeId: Long) {
        synchronized(scopeStackLock) {
            activeScopeStack.removeLastOccurrence(scopeId)
            val state = scopes[scopeId] ?: return
            state.markClosed()
            if (!hasLiveAncestor(scopes, state.parentScopeId, { it.isClosed }, { it.parentScopeId })) {
                var top = scopeId
                while (true) {
                    val parentId = scopes[top]?.parentScopeId ?: NO_SCOPE_ID
                    if (parentId == NO_SCOPE_ID || parentId == top || !scopes.containsKey(parentId)) break
                    top = parentId
                }
                val _ = pruneClosedSubtreeLocked(top)
            }
        }
    }

    internal fun currentPlatformTidOrNull(): Int? = if (Thread.currentThread().isVirtual) null else resolvePlatformTid()

    internal fun carrierNamesForOtherTids(tid: Int): Set<String> = carriers.carrierNamesForOtherTids(tid)

    fun enterTask(scopeId: Long = currentScopeId()): AutoCloseable {
        if (scopeId <= NO_SCOPE_ID) return NOOP_CLOSEABLE
        val thread = Thread.currentThread()
        val logicalId = thread.threadId()
        val platformTid = if (thread.isVirtual) null else resolvePlatformTid()
        if (platformTid != null) {
            carriers.record(platformTid, thread.name)
        } else {
            recordVirtualCarrier(thread)
        }
        val stack = localStack.get()
        val previous = ThreadEntry.pruneAndPeekHead(stack)
        val binding = ActiveTaskBinding(scopeId, logicalId, thread.name, thread.isVirtual)
        val entry = ThreadEntry(WeakReference(thread), binding, previous)
        stack.addFirst(entry)
        var sid = scopeId
        var depth = 0
        while (sid != NO_SCOPE_ID && depth < MAX_SCOPE_NESTING_DEPTH) {
            val scopeState = scopes[sid] ?: break
            scopeState.affiliatedThreads.add(logicalId)
            if (platformTid != null) {
                scopeState.affiliatedPlatformTids.add(platformTid)
            }
            sid = scopeState.parentScopeId
            depth++
        }
        registerEntry(platformTid, entry)
        return AutoCloseable {
            if (binding.closed.compareAndSet(false, true)) {
                exitTask(stack, thread, platformTid, entry)
            }
        }
    }

    fun resolveAtFreeze(
        tid: Int,
        osThreadNameOverride: String? = null,
        captureStack: Boolean = true,
        resolveUnregisteredPlatform: Boolean = true,
        trappedSyscall: Syscall? = null,
    ): TaskCorrelation {
        val osName = osThreadNameOverride ?: LiveStackCorrelator.readOsThreadComm(tid)
        val platformMatch = lookupAlivePlatformBinding(tid)
        val chosen = platformMatch ?: matchRunnableVirtualThread(tid, osName, captureStack)
        return if (chosen != null) {
            val thread = chosen.entry.threadRef.get()
            val stack =
                if (!captureStack) {
                    emptyList()
                } else {
                    chosen.preCapturedStack ?: LiveStackCorrelator.captureStackTrace(thread)
                }
            val carrierName = resolveCarrierThreadName(tid, chosen.entry, thread)
            TaskCorrelation(
                scopeId = chosen.entry.binding.scopeId,
                logicalThreadId = chosen.entry.binding.logicalThreadId,
                threadName = chosen.entry.binding.threadName,
                isVirtual = chosen.entry.binding.isVirtual,
                isTaskActive = true,
                stackTrace = stack,
                osThreadName = osName,
                carrierThreadName = carrierName,
            )
        } else {
            buildUnregisteredCorrelation(tid, osName, captureStack, resolveUnregisteredPlatform, trappedSyscall)
        }
    }

    internal fun boundPlatformThreads(): Set<Thread> =
        platformBindings.values.mapNotNullTo(HashSet()) { entry ->
            entry
                .firstUnclosed()
                ?.threadRef
                ?.get()
                ?.takeIf(Thread::isAlive)
        }

    internal object ScopeSpawner {
        fun captureStack(scopeId: Long): List<StackTraceElement> {
            val state = scopes[scopeId] ?: return emptyList()
            val opener = findAliveForLogicalId(state.openerLogicalThreadId, scopeId)
            val target = opener ?: findAnyAliveInScope(scopeId) ?: return emptyList()
            return LiveStackCorrelator.captureStackTrace(target)
        }

        private fun findAliveForLogicalId(
            logicalId: Long,
            scopeId: Long,
        ): Thread? {
            if (logicalId <= 0L) return null
            val virtual =
                virtualBindings[logicalId]
                    ?.takeIf { it.anyUnclosedInScope(scopeId, ::isWithinScope) }
                    ?.threadRef
                    ?.get()
                    ?.takeIf(Thread::isAlive)
            if (virtual != null) return virtual
            return platformBindings.values
                .firstOrNull { it.binding.logicalThreadId == logicalId && it.anyUnclosedInScope(scopeId, ::isWithinScope) }
                ?.threadRef
                ?.get()
                ?.takeIf(Thread::isAlive)
        }

        private fun findAnyAliveInScope(scopeId: Long): Thread? =
            platformBindings.values
                .firstOrNull { it.anyUnclosedInScope(scopeId, ::isWithinScope) }
                ?.threadRef
                ?.get()
                ?.takeIf(Thread::isAlive)
                ?: virtualBindings.values
                    .firstOrNull { it.anyUnclosedInScope(scopeId, ::isWithinScope) }
                    ?.threadRef
                    ?.get()
                    ?.takeIf(Thread::isAlive)
    }

    fun clearForTest() {
        scopes.clear()
        synchronized(scopeStackLock) {
            activeScopeStack.clear()
        }
        platformBindings.clear()
        virtualBindings.clear()
        carriers.clear()
        activeVirtualCount.set(0)
        localStack.get().clear()
    }

    /**
     * Exercises VT carrier-migration scoring types with synthetic candidates and frames so no first-time
     * `<clinit>` or `invokedynamic` runs on `mazewall-test-inspector` under `seccomp_unotify` (issue-174).
     */
    internal fun prewarmCarrierMigrationScoring() {
        val dir = CarrierDirectory()
        dir.record(1, "ForkJoinPool-1-worker-prewarm")
        val _ = dir.recordIfUnmapped(1, "ForkJoinPool-1-worker-prewarm")
        val _ = dir.validatedNameFor(1, "ForkJoinPool-1-")
        val _ = dir.carrierNamesForOtherTids(2)
        dir.evictIfMatches(1, "ForkJoinPool-1-worker-prewarm")
        dir.evictTid(1)
        dir.clear()
        val binding = ActiveTaskBinding(NO_SCOPE_ID, -1L, "prewarm-vt", isVirtual = true)
        val entry = ThreadEntry(WeakReference(Thread.currentThread()), binding, null)
        val candidate = VirtualCandidate("ForkJoinPool-1-worker-prewarm", entry)
        val _ = MatchedThread(entry, null)
        val _ = VirtualCandidatePicker.matchesUnmappedCarrier(candidate, 1, "ForkJoinPool-1-", dir)
        val _ = VirtualCandidatePicker.selectMostActiveCandidate(listOf(candidate), threadOf = { it.threadRef.get() })
        val nativeFrame = StackTraceElement("sun.nio.ch.Net", "poll", "Net.java", -2)
        val _ =
            VirtualCandidatePicker.claimUnmappedCarrierMatch(
                tid = 1,
                osName = "ForkJoinPool-1-",
                candidates = listOf(candidate),
                captureStack = true,
                carriers = dir,
                threadOf = { it.threadRef.get() },
                stackSampler = { _, _ -> listOf(nativeFrame) },
            )
        dir.clear()
        val syntheticFrames =
            listOf(
                StackTraceElement("jdk.internal.vm.Continuation", "yield", "Continuation.java", -2),
                StackTraceElement("java.lang.VirtualThread", "park", "VirtualThread.java", 1),
                StackTraceElement("java.util.concurrent.locks.LockSupport", "parkNanos", "LockSupport.java", 1),
                StackTraceElement("jdk.internal.misc.Unsafe", "park", "Unsafe.java", -2),
                nativeFrame,
                StackTraceElement("com.example.App", "query", "App.kt", 1),
            )
        for (frame in syntheticFrames) {
            val _ = VirtualStackScoring.stackActivityScore(listOf(frame))
        }
        val _ = VirtualStackScoring.stackActivityScore(emptyList())
    }

    private fun currentThreadEnclosingScopeId(): Long? =
        ThreadEntry.pruneAndPeekHead(localStack.get())?.binding?.scopeId
            ?: if (CURRENT_SCOPE_ID.isBound) CURRENT_SCOPE_ID.get() else null

    private fun latestActiveScopeId(): Long = synchronized(scopeStackLock) { activeScopeStack.peekLast() ?: NO_SCOPE_ID }

    private fun pruneClosedSubtreeLocked(rootId: Long): Boolean {
        val state = scopes[rootId] ?: return true
        val iter = state.childScopeIds.iterator()
        while (iter.hasNext()) {
            if (pruneClosedSubtreeLocked(iter.next())) {
                iter.remove()
            }
        }
        val removed = state.isClosed && state.childScopeIds.isEmpty()
        if (removed) {
            scopes.remove(rootId)
        }
        return removed
    }

    private fun lookupAlivePlatformBinding(tid: Int): MatchedThread<ThreadEntry>? {
        val raw = platformBindings[tid] ?: return null
        val entry = raw.firstUnclosed() ?: return null
        val thread = entry.threadRef.get()
        return if (thread != null && thread.isAlive) {
            MatchedThread(entry)
        } else {
            if (platformBindings.remove(tid, raw)) {
                carriers.evictIfMatches(tid, entry.binding.threadName)
            }
            null
        }
    }

    private fun recordVirtualCarrier(thread: Thread) {
        val before = LiveStackCorrelator.parseCarrierName(thread.toString()) ?: return
        val tid = currentOsTid()
        val after = LiveStackCorrelator.parseCarrierName(thread.toString())
        if (before == after) {
            carriers.record(tid, before)
        }
    }

    private fun buildUnregisteredCorrelation(
        tid: Int,
        osName: String?,
        captureStack: Boolean,
        resolveUnregisteredPlatform: Boolean,
        trappedSyscall: Syscall?,
    ): TaskCorrelation {
        val knownCarrier = carriers.validatedNameFor(tid, osName)
        val outcome: LiveStackCorrelator.UnregisteredThreadResolution =
            when {
                !resolveUnregisteredPlatform -> LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
                knownCarrier != null ->
                    LiveStackCorrelator
                        .resolvePlatformThreadByExactName(
                            fullThreadName = knownCarrier,
                            excludedThreads = boundPlatformThreads(),
                            captureStack = captureStack,
                            trappedSyscall = trappedSyscall,
                        )?.let(LiveStackCorrelator.UnregisteredThreadResolution::Unique)
                        ?: LiveStackCorrelator.UnregisteredThreadResolution.Unresolved
                else ->
                    resolveUnregisteredPlatformThreadOutcome(
                        osThreadName = osName,
                        excludedThreads = boundPlatformThreads(),
                        captureStack = captureStack,
                        trappedSyscall = trappedSyscall,
                        excludedThreadNames = carriers.carrierNamesForOtherTids(tid),
                    )
            }
        val resolvedUnique = (outcome as? LiveStackCorrelator.UnregisteredThreadResolution.Unique)?.resolved
        val ambiguousCandidates =
            when (outcome) {
                is LiveStackCorrelator.UnregisteredThreadResolution.AmbiguousPool -> outcome.candidates
                is LiveStackCorrelator.UnregisteredThreadResolution.Unique,
                LiveStackCorrelator.UnregisteredThreadResolution.Unresolved,
                -> emptyList()
            }
        return TaskCorrelation(
            scopeId = latestActiveScopeId(),
            logicalThreadId = resolvedUnique?.thread?.threadId() ?: -1L,
            threadName = knownCarrier ?: resolvedUnique?.thread?.name ?: osName ?: "tid-$tid",
            isVirtual = false,
            isTaskActive = false,
            stackTrace = resolvedUnique?.stackTrace.orEmpty(),
            osThreadName = osName,
            carrierThreadName = knownCarrier,
            ambiguousPoolCandidates = ambiguousCandidates,
        )
    }

    private fun resolveCarrierThreadName(
        tid: Int,
        entry: ThreadEntry,
        thread: Thread?,
    ): String? =
        if (!entry.binding.isVirtual) {
            entry.binding.threadName
        } else {
            thread?.let { LiveStackCorrelator.parseCarrierName(it.toString()) } ?: carriers.nameFor(tid)
        }

    private fun registerEntry(
        platformTid: Int?,
        entry: ThreadEntry,
    ) {
        if (platformTid != null) {
            platformBindings.compute(platformTid) { _, _ -> entry }
        } else {
            virtualBindings.compute(entry.binding.logicalThreadId) { _, existing ->
                if (existing == null) activeVirtualCount.incrementAndGet()
                entry
            }
        }
    }

    private fun exitTask(
        stack: ArrayDeque<ThreadEntry>,
        thread: Thread,
        platformTid: Int?,
        entry: ThreadEntry,
    ) {
        if (Thread.currentThread() === thread) {
            if (platformTid == null) {
                recordVirtualCarrier(thread)
            }
            stack.remove(entry)
            val _ = ThreadEntry.pruneAndPeekHead(stack)
        }
        if (platformTid != null) {
            platformBindings.compute(platformTid) { _, current -> current?.firstUnclosed() }
        } else {
            virtualBindings.compute(entry.binding.logicalThreadId) { _, current ->
                val next = current?.firstUnclosed()
                if (current != null && next == null) {
                    activeVirtualCount.decrementAndGet()
                }
                next
            }
        }
    }

    internal fun carrierDirectoryForTest(): CarrierDirectory = carriers

    internal fun matchCarrierForTest(
        tid: Int,
        osName: String?,
        carrierNames: List<String?>,
        captureStack: Boolean = true,
        stackSampler: (Thread?, Long) -> List<StackTraceElement>,
    ): TaskCorrelation? {
        val candidates =
            carrierNames.mapIndexed { idx, carrierName ->
                val entry =
                    ThreadEntry(WeakReference(Thread.currentThread()), ActiveTaskBinding(1L, 100L + idx, "test-vt-$idx", true), null)
                VirtualCandidate(carrierName, entry)
            }
        val matched = matchRunnableVirtualThread(tid, osName, captureStack, candidates, stackSampler) ?: return null
        val b = matched.entry.binding
        val stack = if (captureStack) matched.preCapturedStack.orEmpty() else emptyList()
        val matchedCarrier = candidates.firstOrNull { it.entry === matched.entry }?.carrierName
        return TaskCorrelation(b.scopeId, b.logicalThreadId, b.threadName, true, true, stack, osName, matchedCarrier)
    }

    private fun matchRunnableVirtualThread(
        tid: Int,
        osName: String?,
        captureStack: Boolean,
        candidatesOverride: List<VirtualCandidate<ThreadEntry>>? = null,
        stackSampler: (Thread?, Long) -> List<StackTraceElement> = LiveStackCorrelator::captureStackTrace,
    ): MatchedThread<ThreadEntry>? {
        if (candidatesOverride == null && activeVirtualCount.get() <= 0) return null
        val runnableCandidates = candidatesOverride ?: collectRunnableVirtualCandidates()
        val knownName = carriers.validatedNameFor(tid, osName)
        return if (knownName != null) {
            runnableCandidates.firstOrNull { it.carrierName == knownName }?.let { MatchedThread(it.entry) }
        } else {
            VirtualCandidatePicker.claimUnmappedCarrierMatch(
                tid = tid,
                osName = osName,
                candidates = runnableCandidates,
                captureStack = captureStack,
                carriers = carriers,
                threadOf = { it.threadRef.get() },
                stackSampler = stackSampler,
            )
        }
    }

    private fun collectRunnableVirtualCandidates(): List<VirtualCandidate<ThreadEntry>> {
        val candidates = ArrayList<VirtualCandidate<ThreadEntry>>()
        for ((key, entry) in virtualBindings.entries) {
            val thread = entry.threadRef.get()
            if (thread == null) {
                if (virtualBindings.remove(key, entry)) {
                    activeVirtualCount.decrementAndGet()
                }
            } else if (thread.state == Thread.State.RUNNABLE) {
                candidates += VirtualCandidate(LiveStackCorrelator.parseCarrierName(thread.toString()), entry)
            }
        }
        return candidates
    }

    private fun resolvePlatformTid(): Int {
        val cached = platformTidCache.get()
        if (cached != null) return cached
        val tid = currentOsTid()
        platformTidCache.set(tid)
        return tid
    }

    internal object VirtualStackScoring {
        const val SCORE_NATIVE_SYSCALL = 3
        private const val SCORE_ACTIVE_FRAME = 2
        private const val SCORE_NATIVE_PARK = 1
        private const val SCORE_IDLE_OR_EMPTY = 0

        fun stackActivityScore(stack: List<StackTraceElement>): Int {
            val top = stack.firstOrNull() ?: return SCORE_IDLE_OR_EMPTY
            return when {
                top.isNativeMethod && !isParkedFrame(top) -> SCORE_NATIVE_SYSCALL
                !isParkedFrame(top) -> SCORE_ACTIVE_FRAME
                top.isNativeMethod -> SCORE_NATIVE_PARK
                else -> SCORE_IDLE_OR_EMPTY
            }
        }

        fun isParkedFrame(frame: StackTraceElement): Boolean =
            when (frame.className) {
                "jdk.internal.vm.Continuation" -> frame.methodName.startsWith("yield") || frame.methodName == "doYield"
                "java.lang.VirtualThread" -> frame.methodName.startsWith("park") || frame.methodName == "yieldContinuation"
                "java.util.concurrent.locks.LockSupport" -> frame.methodName.startsWith("park")
                "jdk.internal.misc.Unsafe" -> frame.methodName == "park"
                else -> false
            }
    }

    internal class CarrierDirectory {
        private val lock = Any()
        private val nameByTid = ConcurrentHashMap<Int, String>()
        private val tidByName = ConcurrentHashMap<String, Int>()

        fun record(
            tid: Int,
            carrierName: String,
        ) {
            synchronized(lock) {
                putLocked(tid, carrierName)
            }
        }

        fun recordIfUnmapped(
            tid: Int,
            carrierName: String,
        ): Boolean =
            synchronized(lock) {
                if (tidByName[carrierName] != null) {
                    false
                } else {
                    putLocked(tid, carrierName)
                    true
                }
            }

        private fun putLocked(
            tid: Int,
            carrierName: String,
        ) {
            val previousName = nameByTid.put(tid, carrierName)
            if (previousName != null && previousName != carrierName) {
                tidByName.remove(previousName, tid)
            }
            val previousTid = tidByName.put(carrierName, tid)
            if (previousTid != null && previousTid != tid) {
                nameByTid.remove(previousTid, carrierName)
            }
        }

        fun evictTid(tid: Int) {
            synchronized(lock) {
                val removedName = nameByTid.remove(tid)
                if (removedName != null) {
                    tidByName.remove(removedName, tid)
                }
            }
        }

        fun evictIfMatches(
            tid: Int,
            expectedName: String,
        ) {
            synchronized(lock) {
                if (nameByTid.remove(tid, expectedName)) {
                    tidByName.remove(expectedName, tid)
                }
            }
        }

        fun nameFor(tid: Int): String? = nameByTid[tid]

        fun tidFor(carrierName: String): Int? = tidByName[carrierName]

        fun validatedNameFor(
            tid: Int,
            osName: String?,
        ): String? {
            val knownName = nameByTid[tid] ?: return null
            val consistent =
                when {
                    osName == null -> true
                    osName.length >= LiveStackCorrelator.LINUX_COMM_MAX_LEN -> knownName.startsWith(osName)
                    else -> knownName == osName
                }
            return if (consistent) {
                knownName
            } else {
                evictIfMatches(tid, knownName)
                null
            }
        }

        fun carrierNamesForOtherTids(tid: Int): Set<String> {
            val result = HashSet<String>()
            for ((mappedTid, name) in nameByTid.entries) {
                if (mappedTid != tid) {
                    result.add(name)
                }
            }
            return result
        }

        fun clear() {
            synchronized(lock) {
                nameByTid.clear()
                tidByName.clear()
            }
        }
    }

    private class ActiveTaskBinding(
        val scopeId: Long,
        val logicalThreadId: Long,
        val threadName: String,
        val isVirtual: Boolean,
        val closed: AtomicBoolean = AtomicBoolean(false),
    )

    private class ThreadEntry(
        val threadRef: WeakReference<Thread>,
        val binding: ActiveTaskBinding,
        val previous: ThreadEntry?,
    ) {
        fun firstUnclosed(): ThreadEntry? {
            var cur: ThreadEntry? = this
            while (cur != null && cur.binding.closed.get()) {
                cur = cur.previous
            }
            return cur
        }

        fun anyUnclosedInScope(
            targetScopeId: Long,
            isWithin: (Long, Long) -> Boolean,
        ): Boolean {
            var cur: ThreadEntry? = this
            while (cur != null) {
                if (!cur.binding.closed.get() && isWithin(cur.binding.scopeId, targetScopeId)) {
                    return true
                }
                cur = cur.previous
            }
            return false
        }

        companion object {
            fun pruneAndPeekHead(stack: ArrayDeque<ThreadEntry>): ThreadEntry? {
                while (true) {
                    val head = stack.peekFirst() ?: return null
                    if (!head.binding.closed.get()) return head
                    stack.removeFirst()
                }
            }
        }
    }

    private class ScopeState(
        val parentScopeId: Long = NO_SCOPE_ID,
        val openerLogicalThreadId: Long = -1L,
    ) {
        val affiliatedThreads: MutableSet<Long> = ConcurrentHashMap.newKeySet()
        val affiliatedPlatformTids: MutableSet<Int> = ConcurrentHashMap.newKeySet()
        val childScopeIds: MutableSet<Long> = ConcurrentHashMap.newKeySet()
        private val lifecycle = AtomicReference<ScopeLifecycle>(ScopeLifecycle.Active)
        val isActive: Boolean get() = lifecycle.get() is ScopeLifecycle.Active
        val isClosed: Boolean get() = lifecycle.get() is ScopeLifecycle.Closed

        fun markClosing() {
            lifecycle.compareAndSet(ScopeLifecycle.Active, ScopeLifecycle.Closing)
        }

        fun markClosed() {
            lifecycle.set(ScopeLifecycle.Closed)
        }
    }
}

private fun currentOsTid(): Int =
    LinuxNative
        .snapshot()
        .process
        .gettid()
        .value
