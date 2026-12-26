package io.mazewall.profiler.internal.testing

import io.mazewall.platform.engine.LinuxNative
import java.lang.ref.WeakReference
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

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
)

internal class ScopeRegistration(
    val scopeId: Long,
    val captureChildTasks: Boolean,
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
 * attributed while frozen in `seccomp_unotify` using exact `(tid <-> carrierThreadName)` pairing so
 * Linux's 15-char `/proc/<tid>/comm` truncation cannot confuse sibling `ForkJoinPool` carriers.
 */
internal object ActiveTaskRegistry {
    private const val NO_SCOPE_ID = 0L
    private val nextScopeId = AtomicLong(1L)
    private val activeVirtualCount = AtomicInteger(0)
    private val scopes = ConcurrentHashMap<Long, ScopeState>()
    private val platformBindings = ConcurrentHashMap<Int, ThreadEntry>()
    private val virtualBindings = ConcurrentHashMap<Long, ThreadEntry>()
    private val carriers = CarrierDirectory()
    private val platformTidCache: ThreadLocal<Int?> = ThreadLocal()
    private val localStack: ThreadLocal<ArrayDeque<ActiveTaskBinding>> = ThreadLocal.withInitial { ArrayDeque() }

    @Volatile
    private var latestActiveScopeId: Long = NO_SCOPE_ID

    fun openScope(captureChildTasks: Boolean = true): ScopeRegistration {
        val scopeId = nextScopeId.getAndIncrement()
        val state = ScopeState(scopeId, captureChildTasks)
        scopes[scopeId] = state
        latestActiveScopeId = scopeId
        val ownerToken = enterTask(scopeId)
        return ScopeRegistration(scopeId, captureChildTasks) {
            ownerToken.close()
            state.active = false
            if (latestActiveScopeId == scopeId) {
                latestActiveScopeId = scopes.values.lastOrNull { it.active }?.scopeId ?: NO_SCOPE_ID
            }
        }
    }

    fun currentScopeId(): Long = localStack.get().peekFirst()?.scopeId ?: latestActiveScopeId

    fun isScopeAffiliated(
        scopeId: Long,
        logicalThreadId: Long,
        tid: Int = -1,
    ): Boolean {
        val state = scopes[scopeId] ?: return false
        return logicalThreadId in state.affiliatedThreads || (tid > 0 && tid in state.affiliatedPlatformTids)
    }

    fun removeScope(scopeId: Long) {
        scopes.remove(scopeId)
    }

    fun enterTask(scopeId: Long = currentScopeId()): AutoCloseable {
        val thread = Thread.currentThread()
        val logicalId = thread.threadId()
        val stack = localStack.get()
        val binding = ActiveTaskBinding(scopeId, logicalId, thread.name, thread.isVirtual)
        stack.addFirst(binding)
        val scopeState = scopes[scopeId]
        scopeState?.affiliatedThreads?.add(logicalId)
        val platformTid = if (thread.isVirtual) null else resolvePlatformTid()
        if (platformTid != null) {
            scopeState?.affiliatedPlatformTids?.add(platformTid)
            carriers.record(platformTid, thread.name)
        } else {
            val carrierName = LiveStackCorrelator.parseCarrierName(thread.toString())
            if (carrierName != null) {
                carriers.record(currentOsTid(), carrierName)
            }
        }
        registerEntry(thread, platformTid, binding)
        return AutoCloseable { exitTask(stack, thread, platformTid, binding) }
    }

    fun resolveAtFreeze(
        tid: Int,
        osThreadNameOverride: String? = null,
        captureStack: Boolean = true,
    ): TaskCorrelation {
        val osName = osThreadNameOverride ?: LiveStackCorrelator.readOsThreadComm(tid)
        val platformMatch = platformBindings[tid]
        val chosen = platformMatch ?: matchRunnableVirtualThread(tid, osName)
        return if (chosen != null) {
            val thread = chosen.threadRef.get()
            val stack = if (captureStack) LiveStackCorrelator.captureStackTrace(thread) else emptyList()
            val carrierName = resolveCarrierThreadName(tid, chosen, thread)
            TaskCorrelation(
                scopeId = chosen.binding.scopeId,
                logicalThreadId = chosen.binding.logicalThreadId,
                threadName = chosen.binding.threadName,
                isVirtual = chosen.binding.isVirtual,
                isTaskActive = true,
                stackTrace = stack,
                osThreadName = osName,
                carrierThreadName = carrierName,
            )
        } else {
            val knownCarrier = carriers.nameFor(tid)
            TaskCorrelation(
                scopeId = latestActiveScopeId,
                logicalThreadId = -1L,
                threadName = knownCarrier ?: osName ?: "tid-$tid",
                isVirtual = false,
                isTaskActive = false,
                stackTrace = emptyList(),
                osThreadName = osName,
                carrierThreadName = knownCarrier,
            )
        }
    }

    fun clearForTest() {
        scopes.clear()
        platformBindings.clear()
        virtualBindings.clear()
        carriers.clear()
        activeVirtualCount.set(0)
        latestActiveScopeId = NO_SCOPE_ID
        localStack.get().clear()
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
        thread: Thread,
        platformTid: Int?,
        binding: ActiveTaskBinding,
    ) {
        val entry = ThreadEntry(WeakReference(thread), binding)
        if (platformTid != null) {
            platformBindings[platformTid] = entry
        } else {
            val prev = virtualBindings.put(binding.logicalThreadId, entry)
            if (prev == null) activeVirtualCount.incrementAndGet()
        }
    }

    private fun exitTask(
        stack: ArrayDeque<ActiveTaskBinding>,
        thread: Thread,
        platformTid: Int?,
        binding: ActiveTaskBinding,
    ) {
        stack.remove(binding)
        val previous = stack.peekFirst()
        if (platformTid != null) {
            if (previous != null) {
                platformBindings[platformTid] = ThreadEntry(WeakReference(thread), previous)
            } else {
                platformBindings.remove(platformTid)
            }
        } else {
            restoreOrRemoveVirtual(thread, binding.logicalThreadId, previous)
        }
    }

    private fun restoreOrRemoveVirtual(
        thread: Thread,
        logicalId: Long,
        previous: ActiveTaskBinding?,
    ) {
        if (previous != null) {
            virtualBindings[logicalId] = ThreadEntry(WeakReference(thread), previous)
        } else if (virtualBindings.remove(logicalId) != null) {
            activeVirtualCount.decrementAndGet()
        }
    }

    private fun matchRunnableVirtualThread(
        tid: Int,
        osName: String?,
    ): ThreadEntry? {
        if (activeVirtualCount.get() <= 0) return null
        val runnableCandidates = collectRunnableVirtualCandidates()
        val knownName = carriers.nameFor(tid)
        return if (knownName != null) {
            runnableCandidates.firstOrNull { it.carrierName == knownName }?.entry
        } else {
            claimUnmappedCarrierMatch(tid, osName, runnableCandidates)
        }
    }

    private fun collectRunnableVirtualCandidates(): List<VirtualCandidate> {
        val candidates = ArrayList<VirtualCandidate>()
        val iter = virtualBindings.entries.iterator()
        while (iter.hasNext()) {
            val mapEntry = iter.next()
            val thread = mapEntry.value.threadRef.get()
            if (thread == null) {
                iter.remove()
                activeVirtualCount.decrementAndGet()
            } else if (thread.state == Thread.State.RUNNABLE) {
                candidates += VirtualCandidate(LiveStackCorrelator.parseCarrierName(thread.toString()), mapEntry.value)
            }
        }
        return candidates
    }

    private fun claimUnmappedCarrierMatch(
        tid: Int,
        osName: String?,
        candidates: List<VirtualCandidate>,
    ): ThreadEntry? {
        val match =
            candidates.firstOrNull { candidate ->
                val carrier = candidate.carrierName
                val prefixOk = osName == null || (carrier != null && (carrier.startsWith(osName) || osName.startsWith(carrier)))
                val mappedTid = carrier?.let { carriers.tidFor(it) }
                carrier != null && prefixOk && (mappedTid == null || mappedTid == tid)
            }
        val matchedCarrier = match?.carrierName
        if (matchedCarrier != null && osName != null && osName == matchedCarrier) {
            carriers.record(tid, matchedCarrier)
        }
        return match?.entry
    }

    private fun resolvePlatformTid(): Int {
        val cached = platformTidCache.get()
        if (cached != null) return cached
        val tid = currentOsTid()
        platformTidCache.set(tid)
        return tid
    }

    private fun currentOsTid(): Int =
        LinuxNative
            .snapshot()
            .process
            .gettid()
            .value

    private class CarrierDirectory {
        private val nameByTid = ConcurrentHashMap<Int, String>()
        private val tidByName = ConcurrentHashMap<String, Int>()

        fun record(
            tid: Int,
            carrierName: String,
        ) {
            nameByTid[tid] = carrierName
            tidByName[carrierName] = tid
        }

        fun nameFor(tid: Int): String? = nameByTid[tid]

        fun tidFor(carrierName: String): Int? = tidByName[carrierName]

        fun clear() {
            nameByTid.clear()
            tidByName.clear()
        }
    }

    private class ActiveTaskBinding(
        val scopeId: Long,
        val logicalThreadId: Long,
        val threadName: String,
        val isVirtual: Boolean,
    )

    private class ThreadEntry(
        val threadRef: WeakReference<Thread>,
        val binding: ActiveTaskBinding,
    )

    private class VirtualCandidate(
        val carrierName: String?,
        val entry: ThreadEntry,
    )

    private class ScopeState(
        val scopeId: Long,
        val captureChildTasks: Boolean,
    ) {
        val affiliatedThreads: MutableSet<Long> = ConcurrentHashMap.newKeySet()
        val affiliatedPlatformTids: MutableSet<Int> = ConcurrentHashMap.newKeySet()

        @Volatile
        var active: Boolean = true
    }
}
